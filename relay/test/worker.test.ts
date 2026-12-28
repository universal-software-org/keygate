import { generateKeyPairSync, createVerify } from "node:crypto";
import { beforeEach, describe, expect, it, vi } from "vitest";
import worker, { resetCacheForTests, type Env, type RateLimiter } from "../src/index.js";

const { privateKey, publicKey } = generateKeyPairSync("rsa", {
  modulusLength: 2048,
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
  publicKeyEncoding: { type: "spki", format: "pem" },
});

const SERVICE_ACCOUNT = JSON.stringify({
  type: "service_account",
  project_id: "keygate-prod",
  client_email: "keygate-push@keygate-prod.iam.gserviceaccount.com",
  private_key: privateKey,
});

function makeLimiter(allow = true): { limiter: RateLimiter; keys: string[] } {
  const keys: string[] = [];
  return {
    keys,
    limiter: {
      async limit({ key }: { key: string }) {
        keys.push(key);
        return { success: allow };
      },
    },
  };
}

function makeEnv(overrides: Partial<Env> = {}): Env {
  return {
    FCM_SERVICE_ACCOUNT_JSON: SERVICE_ACCOUNT,
    TOKEN_LIMITER: makeLimiter(true).limiter,
    IP_LIMITER: makeLimiter(true).limiter,
    ...overrides,
  };
}

function wakeReq(body: unknown, headers: Record<string, string> = {}): Request {
  return new Request("https://push.keygate.universalsoftware.org/v1/wake", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "CF-Connecting-IP": "203.0.113.10",
      ...headers,
    },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

describe("keygate push relay", () => {
  beforeEach(() => {
    resetCacheForTests();
    vi.restoreAllMocks();
  });

  it("forwards an opaque FCM wake-up with valid RS256 OAuth2 JWT and caches the access token", async () => {
    const calls: Array<{ url: string; init?: RequestInit | undefined }> = [];
    const fetchMock = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      calls.push({ url, init });
      if (url === "https://oauth2.googleapis.com/token") {
        return new Response(JSON.stringify({ access_token: "ya29.test-token", expires_in: 3600 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ name: "projects/keygate-prod/messages/1" }), { status: 200 });
    });
    vi.stubGlobal("fetch", fetchMock);

    const env = makeEnv();
    const res1 = await worker.fetch(wakeReq({ token: "fcm-tok-1", ttl: 42, quiet: false }), env);
    expect(res1.status).toBe(204);
    expect(res1.headers.get("Cache-Control")).toBe("no-store");

    // Verify RS256 JWT assertion sent to Google OAuth2
    expect(calls).toHaveLength(2);
    expect(calls[0]!.url).toBe("https://oauth2.googleapis.com/token");
    const params = new URLSearchParams(String(calls[0]!.init?.body));
    expect(params.get("grant_type")).toBe("urn:ietf:params:oauth:grant-type:jwt-bearer");
    const assertion = params.get("assertion")!;
    const [h, p, s] = assertion.split(".");
    const verifier = createVerify("RSA-SHA256");
    verifier.update(`${h}.${p}`);
    expect(verifier.verify(publicKey, Buffer.from(s!, "base64url"))).toBe(true);
    const claims = JSON.parse(Buffer.from(p!, "base64url").toString("utf8"));
    expect(claims.iss).toBe("keygate-push@keygate-prod.iam.gserviceaccount.com");
    expect(claims.scope).toBe("https://www.googleapis.com/auth/firebase.messaging");
    expect(claims.aud).toBe("https://oauth2.googleapis.com/token");

    // Verify hardcoded opaque FCM payload
    expect(calls[1]!.url).toBe("https://fcm.googleapis.com/v1/projects/keygate-prod/messages:send");
    expect((calls[1]!.init?.headers as Record<string, string>)["Authorization"]).toBe("Bearer ya29.test-token");
    expect(JSON.parse(String(calls[1]!.init?.body))).toEqual({
      message: {
        token: "fcm-tok-1",
        data: { keygate: "waiting" },
        android: { priority: "HIGH", ttl: "42s" },
      },
    });

    // Second request reuses cached access token and maps quiet=true to NORMAL priority
    const res2 = await worker.fetch(wakeReq({ kind: "fcm", token: "fcm-tok-1", ttl: 15, quiet: true }), env);
    expect(res2.status).toBe(204);
    expect(calls).toHaveLength(3);
    expect(JSON.parse(String(calls[2]!.init?.body))).toEqual({
      message: {
        token: "fcm-tok-1",
        data: { keygate: "waiting" },
        android: { priority: "NORMAL", ttl: "15s" },
      },
    });
  });

  it("maps FCM UNREGISTERED to 410, SENDER_ID_MISMATCH to 422, bare 404 to 503, and re-mints once on 401", async () => {
    let tokenCalls = 0;
    const fcmResponses = [
      new Response("{}", { status: 401 }),
      new Response(JSON.stringify({ name: "ok" }), { status: 200 }),
      new Response(
        JSON.stringify({ error: { code: 404, details: [{ errorCode: "UNREGISTERED" }] } }),
        { status: 404 },
      ),
      new Response("{}", { status: 404 }),
      new Response(
        JSON.stringify({ error: { code: 403, details: [{ errorCode: "SENDER_ID_MISMATCH" }] } }),
        { status: 403 },
      ),
    ];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL | Request) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        if (url === "https://oauth2.googleapis.com/token") {
          tokenCalls++;
          return new Response(JSON.stringify({ access_token: `tok-${tokenCalls}`, expires_in: 3600 }), { status: 200 });
        }
        return fcmResponses.shift()!;
      }),
    );

    const env = makeEnv();
    // 401 re-mints once and succeeds
    expect((await worker.fetch(wakeReq({ token: "t1", ttl: 30, quiet: false }), env)).status).toBe(204);
    expect(tokenCalls).toBe(2);

    // 404 UNREGISTERED -> 410 {"error":"unregistered"}
    const rUnreg = await worker.fetch(wakeReq({ token: "t1", ttl: 30, quiet: false }), env);
    expect(rUnreg.status).toBe(410);
    expect(await rUnreg.json()).toEqual({ error: "unregistered" });

    // Bare 404 -> 503 (never triggers forget!)
    const rBare404 = await worker.fetch(wakeReq({ token: "t1", ttl: 30, quiet: false }), env);
    expect(rBare404.status).toBe(503);

    // 403 SENDER_ID_MISMATCH -> 422 {"error":"wrong_app"}
    const rMismatch = await worker.fetch(wakeReq({ token: "t1", ttl: 30, quiet: false }), env);
    expect(rMismatch.status).toBe(422);
    expect(await rMismatch.json()).toEqual({ error: "wrong_app" });
  });

  it("enforces per-IP (IPv6 /64 grouped) and per-token-hash rate limits", async () => {
    const ipLim = makeLimiter(true);
    const tokLim = makeLimiter(false);
    const env = makeEnv({ IP_LIMITER: ipLim.limiter, TOKEN_LIMITER: tokLim.limiter });

    const res = await worker.fetch(
      wakeReq({ token: "secret-fcm-token", ttl: 30, quiet: false }, { "CF-Connecting-IP": "2001:db8:abcd:1234:5678::9" }),
      env,
    );
    expect(res.status).toBe(429);
    expect(ipLim.keys[0]).toBe("ip:2001:db8:abcd:1234::/64");
    expect(tokLim.keys[0]).toMatch(/^tok:[0-9a-f]{64}$/);
    expect(tokLim.keys[0]).not.toContain("secret-fcm-token");
  });

  it("rejects unknown fields, out-of-range ttl, bad tokens, wrong method/path, oversized body, and returns 501 for apns", async () => {
    const env = makeEnv();

    // Health check
    const health = await worker.fetch(new Request("https://push.keygate.universalsoftware.org/healthz"), env);
    expect(health.status).toBe(200);

    // Wrong path / method
    expect((await worker.fetch(new Request("https://push.keygate.universalsoftware.org/v1/other", { method: "POST" }), env)).status).toBe(404);
    expect((await worker.fetch(new Request("https://push.keygate.universalsoftware.org/v1/wake", { method: "GET" }), env)).status).toBe(405);

    // Unknown field
    expect((await worker.fetch(wakeReq({ token: "abc", ttl: 30, quiet: false, extra: 1 }), env)).status).toBe(400);
    // Out-of-range TTL
    expect((await worker.fetch(wakeReq({ token: "abc", ttl: 0, quiet: false }), env)).status).toBe(400);
    expect((await worker.fetch(wakeReq({ token: "abc", ttl: 301, quiet: false }), env)).status).toBe(400);
    // Bad token
    expect((await worker.fetch(wakeReq({ token: "bad token", ttl: 30, quiet: false }), env)).status).toBe(400);
    // Oversized body (> 8 KiB)
    expect((await worker.fetch(wakeReq("x".repeat(9000)), env)).status).toBe(413);

    // Reserved APNs schema: valid apns returns 501, missing env returns 400
    expect((await worker.fetch(wakeReq({ kind: "apns", env: "production", token: "a".repeat(64), ttl: 30, quiet: false }), env)).status).toBe(501);
    expect((await worker.fetch(wakeReq({ kind: "apns", token: "a".repeat(64), ttl: 30, quiet: false }), env)).status).toBe(400);
  });
});
