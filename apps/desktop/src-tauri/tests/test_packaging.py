"""Offline packaging checks using synthetic signing fixtures only."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import package_desktop as package


class PackagingTests(unittest.TestCase):
    def test_native_targets_and_icons(self):
        def config(name):
            return json.loads((package.ROOT / name).read_text(encoding="utf-8"))["bundle"]

        base = config("tauri.conf.json")
        self.assertTrue(base["active"])
        expected = {
            "linux": (["deb", "appimage"], ".png"),
            "windows": (["msi", "nsis"], ".ico"),
            "macos": (["dmg"], ".icns"),
        }
        for platform, (targets, extension) in expected.items():
            bundle = base | config(f"tauri.{platform}.conf.json")
            self.assertEqual(bundle["targets"], targets)
            self.assertTrue(any(icon.endswith(extension) for icon in bundle["icon"]))
            for icon in bundle["icon"]:
                self.assertGreater((package.ROOT / icon).stat().st_size, 0)
        windows = config("tauri.windows.conf.json")["windows"]
        self.assertEqual(windows["webviewInstallMode"]["type"], "offlineInstaller")

    @patch.dict(os.environ, {}, clear=True)
    @patch.object(package, "run")
    def test_missing_credentials_abort_before_build(self, run):
        for platform in package.FORMATS:
            with self.assertRaises(ValueError):
                package.build(platform, True)
        run.assert_not_called()

    @patch.dict(os.environ, {"GPG_FINGERPRINT": "A" * 40})
    def test_reject_stale_bundles_and_failed_verification(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(package, "BUNDLE", Path(tmp)):
            files = [Path(tmp, "deb/test.deb"), Path(tmp, "appimage/test.AppImage")]
            for path in files:
                path.parent.mkdir()
                path.write_bytes(b"fixture")
            with patch.object(package, "run") as run:
                with self.assertRaisesRegex(ValueError, "Missing fresh"):
                    package.build("linux", False)
                self.assertIn("--no-sign", run.call_args.args)

            for path in files:
                path.unlink()

            def simulate(*args, **kwargs):
                if "build" in args:
                    self.assertNotIn("--no-sign", args)
                    for path in files:
                        path.write_bytes(b"fixture")
                if "--verify" in args:
                    raise subprocess.CalledProcessError(1, args)

            with patch.object(package, "run", side_effect=simulate):
                with self.assertRaises(subprocess.CalledProcessError):
                    package.build("linux", True)

    @patch.dict(os.environ, {
        "APPLE_SIGNING_IDENTITY": "Developer ID Application: Synthetic Fixture",
        "NOTARY_PROFILE": "synthetic-fixture",
        "WINDOWS_CERTIFICATE_THUMBPRINT": "A" * 40,
    }, clear=True)
    @patch.object(package, "run")
    def test_native_signing_requires_verification(self, run):
        mac = package.signing_config("darwin")["macOS"]
        self.assertTrue(mac["hardenedRuntime"])
        package.sign_and_verify("darwin", Path("fixture.dmg"))
        self.assertIn("submit", run.call_args_list[3].args)
        self.assertIn("--wait", run.call_args_list[3].args)
        self.assertIn("validate", run.call_args.args)
        windows = package.signing_config("win32")["windows"]
        self.assertEqual(windows["digestAlgorithm"], "sha256")
        self.assertTrue(windows["tsp"])
        for extension in ("msi", "exe"):
            package.sign_and_verify("win32", Path(f"fixture.{extension}"))
            self.assertIn("Get-AuthenticodeSignature", run.call_args.args[-1])
