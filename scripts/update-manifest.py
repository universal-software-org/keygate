#!/usr/bin/env python3
"""Generate ML-DSA-87 update signing keys, sign update.txt manifests (SHA-512), and verify them using OpenSSL 3.5+."""
import argparse
import base64
import hashlib
import os
import subprocess
import tempfile
from pathlib import Path

DOMAIN = b"keygate-update-v2\0"
MLDSA87_SPKI_PREFIX = bytes.fromhex("30820a32300b060960864801650304031303820a2100")
MLDSA87_PK_LEN = 2592


def raw_pubkey_hex(pem_path: Path) -> str:
    der = subprocess.check_output(
        ["openssl", "pkey", "-in", str(pem_path), "-pubout", "-outform", "DER"],
        stderr=subprocess.DEVNULL,
    )
    if len(der) != len(MLDSA87_SPKI_PREFIX) + MLDSA87_PK_LEN or not der.startswith(MLDSA87_SPKI_PREFIX):
        raise RuntimeError(f"unexpected ML-DSA-87 SPKI length: {len(der)}")
    return der[-MLDSA87_PK_LEN:].hex()


def cmd_keygen(args: argparse.Namespace) -> None:
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for name in ("stable", "nightly"):
        pem = out / f"update-{name}.pem"
        if pem.exists() and not args.force:
            raise SystemExit(f"refusing to overwrite {pem} (pass --force)")
        subprocess.check_call(["openssl", "genpkey", "-algorithm", "ML-DSA-87", "-out", str(pem)], stderr=subprocess.DEVNULL)
        os.chmod(pem, 0o600)
        pub_hex = raw_pubkey_hex(pem)
        print(f"{name.upper()} private key: {pem}")
        print(f"  KEYGATE_UPDATE_PUBKEY_{name.upper()}={pub_hex}")


def cmd_sign(args: argparse.Namespace) -> None:
    installer = Path(args.installer)
    data = installer.read_bytes()
    size = len(data)
    sha512 = hashlib.sha512(data).hexdigest()

    payload = (
        f"channel={args.channel}\n"
        f"version={args.version}\n"
        f"installer={installer.name}\n"
        f"size={size}\n"
        f"sha512={sha512}\n"
        f"release_url={args.release_url}\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        msg_path = Path(tmp) / "msg.bin"
        sig_path = Path(tmp) / "sig.bin"
        msg_path.write_bytes(DOMAIN + payload.encode("utf-8"))
        subprocess.check_call(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                str(args.key),
                "-rawin",
                "-in",
                str(msg_path),
                "-out",
                str(sig_path),
            ]
        )
        sig_b64 = base64.b64encode(sig_path.read_bytes()).decode("ascii")

    Path(args.out).write_text(f"{payload}sig={sig_b64}\n", encoding="utf-8")


def cmd_verify(args: argparse.Namespace) -> None:
    raw = Path(args.manifest).read_text(encoding="utf-8")
    payload_lines = []
    sig_b64 = None
    for line in raw.splitlines():
        if line.startswith("sig="):
            sig_b64 = line.split("=", 1)[1]
        elif line:
            payload_lines.append(line + "\n")
    if not sig_b64:
        raise SystemExit("missing sig= line")
    pub_bytes = bytes.fromhex(args.pubkey)
    if len(pub_bytes) != MLDSA87_PK_LEN:
        raise SystemExit(f"pubkey must be {MLDSA87_PK_LEN * 2} hex chars ({MLDSA87_PK_LEN} bytes)")
    spki = MLDSA87_SPKI_PREFIX + pub_bytes
    with tempfile.TemporaryDirectory() as tmp:
        pub_der = Path(tmp) / "pub.der"
        msg_path = Path(tmp) / "msg.bin"
        sig_path = Path(tmp) / "sig.bin"
        pub_der.write_bytes(spki)
        msg_path.write_bytes(DOMAIN + "".join(payload_lines).encode("utf-8"))
        sig_path.write_bytes(base64.b64decode(sig_b64))
        subprocess.check_call(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                str(pub_der),
                "-rawin",
                "-in",
                str(msg_path),
                "-sigfile",
                str(sig_path),
            ]
        )
    print("Signature verified OK.")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("keygen", help="Generate stable & nightly ML-DSA-87 keypairs")
    g.add_argument("--out-dir", required=True)
    g.add_argument("--force", action="store_true")
    g.set_defaults(func=cmd_keygen)

    s = sub.add_parser("sign", help="Create and sign update.txt")
    s.add_argument("--channel", choices=("stable", "nightly"), required=True)
    s.add_argument("--version", required=True)
    s.add_argument("--installer", required=True)
    s.add_argument("--release-url", required=True)
    s.add_argument("--key", required=True)
    s.add_argument("--out", required=True)
    s.set_defaults(func=cmd_sign)

    v = sub.add_parser("verify", help="Verify update.txt against a hex ML-DSA-87 public key")
    v.add_argument("--manifest", required=True)
    v.add_argument("--pubkey", required=True)
    v.set_defaults(func=cmd_verify)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
