#!/usr/bin/env python3
"""Generate WinGet manifests for a published Stable Keygate release."""
import argparse
from pathlib import Path

PACKAGE_ID = "UniversalSoftware.Keygate"
REPO = "universal-software-org/keygate"


def parse_sha256(sums_file: Path, filename: str) -> str:
    for line in sums_file.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[1].lstrip("*") == filename:
            return parts[0].upper()
    raise SystemExit(f"{filename} not found in {sums_file}")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--version", required=True, help="Release version without leading v (e.g. 0.1.0)")
    p.add_argument("--sums", required=True, help="Path to SHA256SUMS.txt from the GitHub Release")
    p.add_argument("--out-dir", required=True, help="Output directory for the 3 WinGet YAML files")
    args = p.parse_args()

    ver = args.version.lstrip("v")
    sha = parse_sha256(Path(args.sums), "keygate-setup.exe")
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)

    (out / f"{PACKAGE_ID}.yaml").write_text(
        f"""# yaml-language-server: $schema=https://aka.ms/winget-manifest.version.1.6.0.schema.json
PackageIdentifier: {PACKAGE_ID}
PackageVersion: {ver}
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.6.0
""",
        encoding="utf-8",
    )

    (out / f"{PACKAGE_ID}.installer.yaml").write_text(
        f"""# yaml-language-server: $schema=https://aka.ms/winget-manifest.installer.1.6.0.schema.json
PackageIdentifier: {PACKAGE_ID}
PackageVersion: {ver}
InstallerType: nullsoft
Scope: machine
UpgradeBehavior: install
InstallerSwitches:
  Upgrade: /UPDATE
Installers:
  - Architecture: x64
    InstallerUrl: https://github.com/{REPO}/releases/download/v{ver}/keygate-setup.exe
    InstallerSha256: {sha}
ManifestType: installer
ManifestVersion: 1.6.0
""",
        encoding="utf-8",
    )

    (out / f"{PACKAGE_ID}.locale.en-US.yaml").write_text(
        f"""# yaml-language-server: $schema=https://aka.ms/winget-manifest.defaultLocale.1.6.0.schema.json
PackageIdentifier: {PACKAGE_ID}
PackageVersion: {ver}
PackageLocale: en-US
Publisher: Universal Software
PublisherUrl: https://github.com/universal-software-org
PackageName: Keygate
PackageUrl: https://github.com/{REPO}
License: MIT
LicenseUrl: https://github.com/{REPO}/blob/main/LICENSE
ShortDescription: SSH agent with per-login approval via Windows Hello or your phone.
ReleaseNotesUrl: https://github.com/{REPO}/releases/tag/v{ver}
ManifestType: defaultLocale
ManifestVersion: 1.6.0
""",
        encoding="utf-8",
    )

    print(f"Wrote WinGet manifests for {PACKAGE_ID} {ver} to {out}")


if __name__ == "__main__":
    main()
