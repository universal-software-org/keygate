#!/usr/bin/env python3
"""Generate THIRD-PARTY-NOTICES.txt from Cargo.lock metadata and Android dependencies."""

from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "THIRD-PARTY-NOTICES.txt"

COPYRIGHT_RE = re.compile(
    r"^\s*(?:Copyright\s+(?:\(c\)|©|by\b|[12][0-9]{3})|\(c\)\s+[12][0-9]{3}|©\s+[12][0-9]{3}).*"
)
LICENSE_FILE_RE = re.compile(r"^(?:LICENSE|LICENCE|COPYING|NOTICE|COPYRIGHT)(?:[.-].*)?$", re.IGNORECASE)


def cargo_packages() -> list[dict]:
    env = os.environ.copy()
    env["RUSTC_WRAPPER"] = ""
    env["CARGO_BUILD_RUSTC_WRAPPER"] = ""
    out = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1"],
        cwd=ROOT,
        env=env,
        text=True,
    )
    meta = json.loads(out)
    ws = set(meta["workspace_members"])
    pkgs = [p for p in meta["packages"] if p["id"] not in ws]
    pkgs.sort(key=lambda p: (p["name"].lower(), p["version"]))
    return pkgs


def extract_copyrights(manifest_path: str) -> list[str]:
    pkg_dir = pathlib.Path(manifest_path).parent
    if not pkg_dir.is_dir():
        return []
    found: list[str] = []
    seen: set[str] = set()
    for entry in sorted(pkg_dir.iterdir()):
        if not entry.is_file() or not LICENSE_FILE_RE.match(entry.name):
            continue
        try:
            text = entry.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            s = line.strip()
            if COPYRIGHT_RE.match(s) and len(s) <= 200 and s not in seen:
                # Skip generic template placeholders inside Apache-2.0 appendix
                if "[yyyy]" in s or "[name of copyright owner]" in s:
                    continue
                seen.add(s)
                found.append(s)
    return found[:6]


def find_license_texts(pkgs: list[dict]) -> list[tuple[str, str]]:
    """Extract canonical full license texts from cached crate manifests."""
    targets = [
        ("MIT", ["LICENSE-MIT", "LICENSE.MIT"], "Permission is hereby granted, free of charge"),
        ("Apache-2.0", ["LICENSE-APACHE", "LICENSE-APACHE-2.0", "LICENSE.APACHE"], "Apache License"),
        ("BSD-3-Clause", ["LICENSE-BSD", "LICENSE-BSD-3-Clause", "LICENSE"], "Redistribution and use in source and binary forms"),
        ("ISC", ["LICENSE-ISC", "LICENSE"], "Permission to use, copy, modify, and/or distribute this software"),
        ("Unicode-3.0", ["LICENSE-UNICODE", "LICENSE"], "UNICODE LICENSE V3"),
        ("CDLA-Permissive-2.0", ["LICENSE", "LICENSE.md"], "Community Data License Agreement"),
    ]
    found: list[tuple[str, str]] = []
    for spdx, names, marker in targets:
        text = None
        for p in pkgs:
            if spdx.lower() not in (p.get("license") or "").lower():
                continue
            pkg_dir = pathlib.Path(p["manifest_path"]).parent
            if not pkg_dir.is_dir():
                continue
            for name in names:
                cand = pkg_dir / name
                if cand.is_file():
                    raw = cand.read_text(encoding="utf-8", errors="replace").strip()
                    if marker.lower() in raw.lower():
                        text = raw
                        break
            if text:
                break
        if not text:
            raise RuntimeError(f"Could not find full license text for {spdx} in Cargo metadata")
        found.append((spdx, text))
    return found


def main() -> int:
    pkgs = cargo_packages()
    lines: list[str] = [
        "Keygate — Third-Party Software Notices",
        "======================================",
        "",
        "Keygate is licensed under the MIT License (see LICENSE).",
        "Prebuilt binaries and the Android APK/AAB incorporate the following",
        "third-party open-source components.",
        "",
        "------------------------------------------------------------------------",
        "1. Android Companion App Dependencies",
        "------------------------------------------------------------------------",
        "",
        "- com.google.zxing:core 3.6.0",
        "  License: Apache-2.0",
        "  Repository: https://github.com/zxing/zxing",
        "  Copyright (C) ZXing authors",
        "",
        "- com.google.firebase:firebase-messaging 26.0.3 (and transitive AndroidX /",
        "  Google Play services libraries, included in Firebase-enabled builds)",
        "  License: Apache-2.0 (Firebase Android SDK / AndroidX) and Google APIs",
        "           Terms of Service (https://developers.google.com/terms/)",
        "  Repository: https://github.com/firebase/firebase-android-sdk",
        "  Copyright (C) Google LLC",
        "",
        "------------------------------------------------------------------------",
        f"2. Rust Crates ({len(pkgs)} packages from Cargo.lock)",
        "------------------------------------------------------------------------",
        "",
    ]

    for p in pkgs:
        lic = p.get("license") or "See crate repository"
        repo = p.get("repository") or p.get("homepage") or ""
        lines.append(f"- {p['name']} {p['version']} ({lic})")
        if repo:
            lines.append(f"  Repository: {repo}")
        copyrights = extract_copyrights(p["manifest_path"])
        if copyrights:
            for c in copyrights:
                lines.append(f"  {c}")
        elif p.get("authors"):
            lines.append(f"  Authors: {', '.join(p['authors'])}")
        lines.append("")

    lines.extend(
        [
            "------------------------------------------------------------------------",
            "3. Full License Texts",
            "------------------------------------------------------------------------",
            "",
        ]
    )
    for spdx, text in find_license_texts(pkgs):
        lines.extend(
            [
                f"=== {spdx} ===",
                "",
                text,
                "",
            ]
        )

    OUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {OUT.relative_to(ROOT)} ({len(pkgs)} Rust crates, {OUT.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
