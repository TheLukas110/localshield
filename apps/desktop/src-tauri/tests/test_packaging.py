"""Offline packaging checks using synthetic signing fixtures only."""

import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import package_desktop as package


class PackagingTests(unittest.TestCase):
    def test_license_is_included_in_every_installer(self):
        base = json.loads((package.ROOT / "tauri.conf.json").read_text(encoding="utf-8"))["bundle"]
        self.assertEqual(base["license"], "MIT")
        notice = package.ROOT / base["licenseFile"]
        self.assertEqual(notice.resolve(), package.ROOT.parents[2] / "LICENSE")
        self.assertIn(base["copyright"], notice.read_text(encoding="utf-8").splitlines())
        self.assertEqual(base["resources"][base["licenseFile"]], "LICENSE")

    def test_native_icon_sizes(self):
        icons = package.ROOT / "icons"
        mac = (icons / "icon.icns").read_bytes()
        self.assertEqual(struct.unpack_from(">4sI", mac), (b"icns", len(mac)))
        pos = 8
        kinds = set()
        while pos < len(mac):
            kind, size = struct.unpack_from(">4sI", mac, pos)
            self.assertGreater(size, 8)
            kinds.add(kind)
            pos += size
        self.assertEqual(pos, len(mac))
        self.assertTrue(kinds & {b"icp4", b"is32"}, kinds)
        self.assertTrue({b"ic07", b"ic08", b"ic09", b"ic10", b"ic11", b"ic12",
                         b"ic13", b"ic14"} <= kinds, kinds)
        ico = (icons / "icon.ico").read_bytes()
        reserved, kind, count = struct.unpack_from("<HHH", ico)
        self.assertEqual((reserved, kind), (0, 1))
        sizes = set()
        for i in range(count):
            w, h, size, offset = struct.unpack_from("<BB6xII", ico, 6 + 16 * i)
            self.assertEqual(w, h)
            self.assertLessEqual(offset + size, len(ico))
            if w == 32:
                self.assertEqual(struct.unpack_from("<I", ico, offset)[0], 40)
            sizes.add(w or 256)
        self.assertTrue({16, 32, 48, 256} <= sizes, sizes)

    @patch.dict(os.environ, {"WINDOWS_CERTIFICATE_THUMBPRINT": "  " + "A" * 40 + "\r\n"})
    @patch.object(package, "run")
    def test_signing_uses_one_trimmed_identity_and_https_timestamp(self, run):
        windows = package.signing_config("win32")["windows"]
        package.sign_and_verify("win32", Path("test.msi"))
        self.assertEqual(run.call_args.kwargs["env"]["WINDOWS_CERTIFICATE_THUMBPRINT"],
                         windows["certificateThumbprint"])
        self.assertEqual(windows["timestampUrl"], "https://timestamp.digicert.com")

    @unittest.skipUnless(sys.version_info >= (3, 11), "tomllib requires Python 3.11")
    def test_shared_crates_use_workspace_versions(self):
        import tomllib

        def versions(root):
            lock = tomllib.loads((root / "Cargo.lock").read_text(encoding="utf-8"))
            return {(p["name"], p["version"]) for p in lock["package"] if "source" in p}

        shell = versions(package.ROOT)
        workspace = versions(package.ROOT.parents[2])
        shared = {name for name, _ in shell}
        self.assertEqual({pair for pair in workspace - shell if pair[0] in shared}, set())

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
        for index in (0, 2):
            command = run.call_args_list[index].args
            self.assertIn("--verify", command)
            self.assertIn(os.environ["APPLE_SIGNING_IDENTITY"], command[command.index("-R") + 1])
        self.assertIn("submit", run.call_args_list[3].args)
        self.assertIn("--wait", run.call_args_list[3].args)
        self.assertIn("validate", run.call_args.args)
        windows = package.signing_config("win32")["windows"]
        self.assertEqual(windows["digestAlgorithm"], "sha256")
        self.assertTrue(windows["tsp"])
        for extension in ("msi", "exe"):
            package.sign_and_verify("win32", Path(f"fixture.{extension}"))
            self.assertIn("Get-AuthenticodeSignature", run.call_args.args[-1])

    def test_shell_lockfile_is_current(self):
        subprocess.run(["cargo", "tree", "--offline", "--locked"], cwd=package.ROOT,
                       stdout=subprocess.DEVNULL, check=True)

    @patch.dict(os.environ, {"GPG_FINGERPRINT": "A" * 40})
    @patch.object(package, "sign_and_verify")
    def test_invalid_installer_rejects_entire_batch_before_signing(self, sign):
        for case in ("missing", "empty", "mixed-empty", "mixed-stale", "older", "backdated"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                deb = root / "deb/test.deb"
                extra = root / "deb/extra.deb"
                image = root / "appimage/test.AppImage"
                deb.parent.mkdir()
                image.parent.mkdir()
                if case == "mixed-stale":
                    extra.write_bytes(b"old")
                if case == "older":
                    deb.write_bytes(b"original")

                def simulate(*args, **kwargs):
                    image.write_bytes(b"fixture")
                    if case != "missing":
                        deb.write_bytes(b"" if case == "empty" else b"fixture")
                    if case == "mixed-empty":
                        extra.touch()
                    if case in ("older", "backdated"):
                        os.utime(deb, (1, 1))

                with patch.object(package, "ROOT", root), patch.object(package, "BUNDLE", root), \
                        patch.object(package, "run", side_effect=simulate):
                    with self.assertRaises(ValueError):
                        package.build("linux", True)
                    sign.assert_not_called()

    @patch.dict(os.environ, {"GPG_FINGERPRINT": "A" * 40})
    @patch.object(package, "run")
    def test_linux_verification_requires_configured_signer(self, run):
        package.sign_and_verify("linux", Path("fixture.deb"))
        verify = run.call_args.args
        self.assertIn("--verify", verify)
        self.assertIn("--assert-signer", verify)
        self.assertEqual(verify[verify.index("--assert-signer") + 1], "A" * 40)

    @patch("sys.argv", ["package_desktop.py", "--sign"])
    def test_cli_errors_do_not_echo_signing_details(self):
        marker = "synthetic-private-diagnostic"
        for error in (ValueError(marker), OSError(marker),
                      subprocess.CalledProcessError(1, [marker], marker, marker)):
            with self.subTest(error=type(error)), patch.object(package, "build", side_effect=error), \
                    patch("sys.stdout", new_callable=io.StringIO) as stdout, \
                    patch("sys.stderr", new_callable=io.StringIO) as stderr:
                with self.assertRaisesRegex(SystemExit, "Do not distribute") as failure:
                    package.main()
                self.assertNotIn(marker, str(failure.exception))
                self.assertEqual(stdout.getvalue() + stderr.getvalue(), "")

    @patch.dict(os.environ, {"GPG_FINGERPRINT": "A" * 40})
    @patch.object(subprocess, "run")
    def test_signing_tools_are_silent_and_fail_closed(self, run):
        run.side_effect = subprocess.CalledProcessError(1, ["gpg"])
        with self.assertRaises(subprocess.CalledProcessError):
            package.sign_and_verify("linux", Path("fixture.deb"))
        self.assertEqual(run.call_count, 1)
        self.assertTrue(run.call_args.kwargs["check"])
        for stream in ("stdout", "stderr"):
            self.assertEqual(run.call_args.kwargs[stream], subprocess.DEVNULL)

    @patch.dict(os.environ, {"GPG_FINGERPRINT": "A" * 40})
    def test_only_list_installers_after_all_signatures_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = [root / "deb/test.deb", root / "appimage/test.AppImage"]

            def simulate(*args, **kwargs):
                for path in files:
                    path.parent.mkdir(exist_ok=True)
                    path.write_bytes(b"fixture")

            with patch.object(package, "ROOT", root), patch.object(package, "BUNDLE", root), \
                    patch.object(package, "run", side_effect=simulate), \
                    patch.object(package, "sign_and_verify") as sign, \
                    patch("sys.stdout", new_callable=io.StringIO) as stdout:
                sign.side_effect = [None, subprocess.CalledProcessError(1, ["gpg"])]
                with self.assertRaises(subprocess.CalledProcessError):
                    package.build("linux", True)
                for path in files:
                    self.assertNotIn(path.name, stdout.getvalue())
                    path.unlink()

                sign.reset_mock(side_effect=True)
                package.build("linux", True)
                self.assertEqual([call.args for call in sign.call_args_list],
                                 [("linux", path) for path in files])
                self.assertEqual(stdout.getvalue().splitlines()[-2:],
                                 [str(path.relative_to(root)) for path in files])
