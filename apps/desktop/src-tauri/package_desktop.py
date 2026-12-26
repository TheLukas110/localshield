"""Build native release installers. Only distribute artifacts after a successful exit."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
BUNDLE = ROOT / "target/release/bundle"
FORMATS = {
    "linux": {"deb": "*.deb", "appimage": "*.AppImage"},
    "darwin": {"dmg": "*.dmg"},
    "win32": {"msi": "*.msi", "nsis": "*.exe"},
}


def required(name):
    value = os.environ.get(name, "").strip()
    if not value:
        raise ValueError(f"Missing {name}")
    return value


def signing_config(platform):
    if platform == "win32":
        thumbprint = required("WINDOWS_CERTIFICATE_THUMBPRINT")
        if not re.fullmatch("[0-9a-fA-F]{40}", thumbprint):
            raise ValueError("Invalid certificate thumbprint")
        return {"windows": {
            "certificateThumbprint": thumbprint,
            "digestAlgorithm": "sha256",
            "timestampUrl": "http://timestamp.digicert.com",
            "tsp": True,
        }}
    if platform == "darwin":
        required("NOTARY_PROFILE")
        identity = required("APPLE_SIGNING_IDENTITY")
        if not identity.startswith("Developer ID Application: "):
            raise ValueError("Expected a Developer ID Application identity")
        return {"macOS": {"signingIdentity": identity, "hardenedRuntime": True}}
    if not re.fullmatch(r"[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", required("GPG_FINGERPRINT")):
        raise ValueError("Expected a full GPG fingerprint")
    return {}


def run(*args, env=None):
    # Signing tools may print identities or credential diagnostics on either stream.
    subprocess.run(args, cwd=ROOT, env=env, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def sign_and_verify(platform, path):
    if platform == "linux":
        signature = path.with_suffix(path.suffix + ".asc")
        run("gpg", "--batch", "--yes", "--local-user", required("GPG_FINGERPRINT"),
            "--armor", "--detach-sign", "--output", signature, path)
        run("gpg", "--batch", "--verify", signature, path)
    elif platform == "darwin":
        run("codesign", "--verify", "--deep", "--strict", BUNDLE / "macos/localshield.app")
        run("codesign", "--force", "--timestamp", "--sign", required("APPLE_SIGNING_IDENTITY"), path)
        run("codesign", "--verify", "--strict", path)
        run("xcrun", "notarytool", "submit", path, "--keychain-profile",
            required("NOTARY_PROFILE"), "--wait")
        run("xcrun", "stapler", "staple", path)
        run("xcrun", "stapler", "validate", path)
    else:
        run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
            "$s = Get-AuthenticodeSignature -LiteralPath $env:INSTALLER_PATH; "
            "if ($s.Status -ne 'Valid' -or "
            "$s.SignerCertificate.Thumbprint -ne $env:WINDOWS_CERTIFICATE_THUMBPRINT "
            "-or !$s.TimeStamperCertificate) {exit 1}",
            env=dict(os.environ, INSTALLER_PATH=str(path)))


def artifacts(formats):
    return {path: path.stat().st_mtime_ns for folder, pattern in formats.items()
            for path in (BUNDLE / folder).glob(pattern) if path.is_file()}


def build(platform, signed):
    formats = FORMATS[platform]
    options = [] if signed else ["--no-sign"]
    if signed:
        config = signing_config(platform)
        if config:
            options.extend(["--config", json.dumps({"bundle": config})])
    # Windows npm shims pass JSON through cmd.exe. Use the native Cargo CLI there.
    cli = None if platform == "win32" else shutil.which("tauri")
    command = [cli] if cli else ["cargo", "tauri"]
    before = artifacts(formats)
    print("Building native installers...", flush=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "target"))
    run(*command, "build", "--ci", *options, "--", "--locked", env=env)
    fresh = [p for p, stamp in artifacts(formats).items() if before.get(p) != stamp]
    for folder in formats:
        if not any(p.parent.name == folder and p.stat().st_size for p in fresh):
            raise ValueError(f"Missing fresh {folder} installer")
    if signed:
        for path in fresh:
            sign_and_verify(platform, path)
    for path in fresh:
        print(path.relative_to(ROOT))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sign", action="store_true", help="Require signing and verification")
    args = parser.parse_args()
    if sys.platform not in FORMATS:
        sys.exit("Unsupported host")
    try:
        build(sys.platform, args.sign)
    except ValueError as error:
        sys.exit(str(error))
    except subprocess.CalledProcessError as error:
        sys.exit(f"{Path(error.cmd[0]).name} failed ({error.returncode}). Do not distribute any output.")
    except OSError:
        sys.exit("Check native tools and file permissions. Do not distribute any output.")
