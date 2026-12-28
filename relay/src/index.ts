export interface RateLimiter {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface Env {
  FCM_SERVICE_ACCOUNT_JSON?: string;
  TOKEN_LIMITER: RateLimiter;
  IP_LIMITER: RateLimiter;
}

type PushKind = "fcm" | "apns";
type ApnsEnv = "production" | "sandbox";

interface WakePayload {
  kind: PushKind;
  token: string;
  ttl: number;
  quiet: boolean;
  env?: ApnsEnv;
}

interface ServiceAccount {
  project_id: string;
  client_email: string;
  private_key: string;
}

interface CachedAccessToken {
  accessToken: string;
  projectId: string;
  expiresAtMs: number;
}

const MAX_BODY_BYTES = 8 * 1024;
const UPSTREAM_TIMEOUT_MS = 4_000;
const REQUEST_BUDGET_MS = 8_000;
const OAUTH_TOKEN_URL = "https://oauth2.googleapis.com/token";
const FCM_SCOPE = "https://www.googleapis.com/auth/firebase.messaging";
const FCM_BASE_URL = "https://fcm.googleapis.com";
const ALLOWED_KEYS = new Set(["kind", "token", "ttl", "quiet", "env"]);

let cachedAccess: CachedAccessToken | null = null;

export function resetCacheForTests(): void {
  cachedAccess = null;
}

function noStore(status: number, body?: Record<string, string>): Response {
  const headers: Record<string, string> = { "Cache-Control": "no-store" };
  if (body === undefined) {
    return new Response(null, { status, headers });
  }
  headers["Content-Type"] = "application/json";
  return new Response(JSON.stringify(body), { status, headers });
}

function isPrintableAscii(s: string): boolean {
  if (s.length < 1 || s.length > 4096) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x21 || c > 0x7e) return false;
  }
  return true;
}

function isHexToken(s: string): boolean {
  return s.length >= 64 && s.length <= 256 && /^[0-9a-fA-F]+$/.test(s);
}

function normalizeIpKey(raw: string | null): string {
  if (!raw) return "ip:unknown";
  const ip = raw.trim();
  if (!ip.includes(":")) return `ip:${ip}`;
  // Expand IPv6 enough to take the /64 prefix (first 4 hextets).
  const [left = "", right] = ip.split("::");
  const leftParts = left ? left.split(":") : [];
  const rightParts = right ? right.split(":") : [];
  const missing = right !== undefined ? 8 - (leftParts.length + rightParts.length) : 0;
  if (missing < 0) return `ip:${ip}`;
  const full = [...leftParts, ...Array<string>(missing).fill("0"), ...rightParts];
  if (full.length !== 8) return `ip:${ip}`;
  const prefix = full
    .slice(0, 4)
    .map((h) => h.replace(/^0+/, "") || "0")
    .join(":");
  return `ip:${prefix}::/64`;
}

async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function pemToPkcs8(pem: string): Uint8Array | null {
  const match = pem.match(/-----BEGIN PRIVATE KEY-----([\s\S]+?)-----END PRIVATE KEY-----/);
  if (!match?.[1]) return null;
  const b64 = match[1].replace(/\s+/g, "");
  try {
    const raw = atob(b64);
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function parseServiceAccount(raw: string | undefined): ServiceAccount | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    const project_id = parsed["project_id"];
    const client_email = parsed["client_email"];
    const private_key = parsed["private_key"];
    if (
      typeof project_id !== "string" ||
      !/^[a-z0-9-]+$/.test(project_id) ||
      typeof client_email !== "string" ||
      !client_email.includes("@") ||
      typeof private_key !== "string"
    ) {
      return null;
    }
    return { project_id, client_email, private_key };
  } catch {
    return null;
  }
}

function remainingTimeoutMs(deadlineMs: number): number | null {
  const left = Math.min(UPSTREAM_TIMEOUT_MS, deadlineMs - Date.now());
  return left > 0 ? left : null;
}

async function mintAccessToken(account: ServiceAccount, deadlineMs: number): Promise<CachedAccessToken | null> {
  const timeoutMs = remainingTimeoutMs(deadlineMs);
  if (timeoutMs === null) return null;
  const der = pemToPkcs8(account.private_key);
  if (!der) return null;

  const key = await crypto.subtle.importKey(
    "pkcs8",
    der,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );

  const now = Math.floor(Date.now() / 1000);
  const enc = new TextEncoder();
  const header = base64UrlEncode(enc.encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const claims = base64UrlEncode(
    enc.encode(
      JSON.stringify({
        iss: account.client_email,
        scope: FCM_SCOPE,
        aud: OAUTH_TOKEN_URL,
        iat: now,
        exp: now + 3600,
      }),
    ),
  );
  const signingInput = `${header}.${claims}`;
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(signingInput));
  const assertion = `${signingInput}.${base64UrlEncode(new Uint8Array(sig))}`;

  const body = new URLSearchParams({
    grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
    assertion,
  });
  const res = await fetch(OAUTH_TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) return null;

  const json = (await res.json()) as Record<string, unknown>;
  const accessToken = json["access_token"];
  const expiresIn = typeof json["expires_in"] === "number" ? Math.min(json["expires_in"], 3600) : 0;
  if (typeof accessToken !== "string" || !isPrintableAscii(accessToken)) return null;

  return {
    accessToken,
    projectId: account.project_id,
    expiresAtMs: Date.now() + Math.max(expiresIn - 60, 0) * 1000,
  };
}

async function getAccessToken(account: ServiceAccount, deadlineMs: number): Promise<CachedAccessToken | null> {
  if (cachedAccess && Date.now() < cachedAccess.expiresAtMs && cachedAccess.projectId === account.project_id) {
    return cachedAccess;
  }
  const fresh = await mintAccessToken(account, deadlineMs);
  if (fresh) {
    cachedAccess = fresh;
  }
  return fresh;
}

function fcmErrorCode(body: string): string | null {
  try {
    const parsed = JSON.parse(body) as { error?: { details?: Array<{ errorCode?: unknown }> } };
    const details = parsed.error?.details;
    if (!Array.isArray(details)) return null;
    for (const item of details) {
      if (typeof item?.errorCode === "string") return item.errorCode;
    }
    return null;
  } catch {
    return null;
  }
}

async function sendFcm(payload: WakePayload, account: ServiceAccount): Promise<Response> {
  const deadlineMs = Date.now() + REQUEST_BUDGET_MS;
  const message = JSON.stringify({
    message: {
      token: payload.token,
      data: { keygate: "waiting" },
      android: {
        priority: payload.quiet ? "NORMAL" : "HIGH",
        ttl: `${payload.ttl}s`,
      },
    },
  });

  for (let attempt = 0; attempt < 2; attempt++) {
    let auth: CachedAccessToken | null;
    try {
      auth = await getAccessToken(account, deadlineMs);
    } catch {
      return noStore(503, { error: "upstream" });
    }
    if (!auth) return noStore(503, { error: "upstream" });

    const timeoutMs = remainingTimeoutMs(deadlineMs);
    if (timeoutMs === null) return noStore(503, { error: "upstream" });

    let res: Response;
    try {
      res = await fetch(`${FCM_BASE_URL}/v1/projects/${auth.projectId}/messages:send`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${auth.accessToken}`,
        },
        body: message,
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch {
      return noStore(503, { error: "upstream" });
    }

    if (res.status === 200) return noStore(204);
    if (res.status === 401 && attempt === 0) {
      cachedAccess = null;
      continue;
    }
    const text = await res.text().catch(() => "");
    const code = fcmErrorCode(text);
    if (res.status === 404 && code === "UNREGISTERED") {
      return noStore(410, { error: "unregistered" });
    }
    if (res.status === 403 && code === "SENDER_ID_MISMATCH") {
      return noStore(422, { error: "wrong_app" });
    }
    if (res.status === 400) {
      return noStore(400, { error: "bad" });
    }
    if (res.status === 429) {
      return noStore(429, { error: "rate_limited" });
    }
    return noStore(503, { error: "upstream" });
  }
  return noStore(503, { error: "upstream" });
}

function parseWakePayload(raw: string): WakePayload | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const obj = parsed as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!ALLOWED_KEYS.has(key)) return null;
  }

  const kindRaw = obj["kind"] ?? "fcm";
  if (kindRaw !== "fcm" && kindRaw !== "apns") return null;

  const token = obj["token"];
  if (typeof token !== "string" || !isPrintableAscii(token)) return null;

  const ttl = obj["ttl"];
  if (typeof ttl !== "number" || !Number.isInteger(ttl) || ttl < 1 || ttl > 300) return null;

  const quiet = obj["quiet"];
  if (typeof quiet !== "boolean") return null;

  if (kindRaw === "apns") {
    const envRaw = obj["env"];
    if (envRaw !== "production" && envRaw !== "sandbox") return null;
    if (!isHexToken(token)) return null;
    return { kind: "apns", env: envRaw, token, ttl, quiet };
  }

  if (obj["env"] !== undefined) return null;
  return { kind: "fcm", token, ttl, quiet };
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/healthz") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return noStore(405, { error: "method_not_allowed" });
      }
      return noStore(200, { status: "ok" });
    }
    if (url.pathname !== "/v1/wake") {
      return noStore(404, { error: "not_found" });
    }
    if (request.method !== "POST") {
      return noStore(405, { error: "method_not_allowed" });
    }

    const contentType = request.headers.get("content-type") ?? "";
    if (!contentType.toLowerCase().startsWith("application/json")) {
      return noStore(415, { error: "unsupported_media_type" });
    }

    const declaredLen = Number(request.headers.get("content-length") ?? "0");
    if (Number.isFinite(declaredLen) && declaredLen > MAX_BODY_BYTES) {
      return noStore(413, { error: "payload_too_large" });
    }

    const rawBytes = new Uint8Array(await request.arrayBuffer());
    if (rawBytes.byteLength > MAX_BODY_BYTES) {
      return noStore(413, { error: "payload_too_large" });
    }

    const payload = parseWakePayload(new TextDecoder().decode(rawBytes));
    if (!payload) {
      return noStore(400, { error: "bad" });
    }

    const ipKey = normalizeIpKey(request.headers.get("CF-Connecting-IP"));
    const ipLimit = await env.IP_LIMITER.limit({ key: ipKey });
    if (!ipLimit.success) {
      return noStore(429, { error: "rate_limited" });
    }

    const tokenKey = `tok:${await sha256Hex(`${payload.kind}:${payload.token}`)}`;
    const tokenLimit = await env.TOKEN_LIMITER.limit({ key: tokenKey });
    if (!tokenLimit.success) {
      return noStore(429, { error: "rate_limited" });
    }

    if (payload.kind === "apns") {
      return noStore(501, { error: "apns_not_enabled" });
    }

    const account = parseServiceAccount(env.FCM_SERVICE_ACCOUNT_JSON);
    if (!account) {
      return noStore(503, { error: "unconfigured" });
    }

    return sendFcm(payload, account);
  },
};
