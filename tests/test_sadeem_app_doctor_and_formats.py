# -*- coding: utf-8 -*-
"""Regression tests for sadeem-app-doctor, expanded sadeem-pkg-installer formats, and unified pill UI."""

import importlib.machinery
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_script(name: str, rel_path: str):
    path = str(REPO_ROOT / rel_path)
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestAppDoctorAndFormats(unittest.TestCase):
    def test_app_doctor_diagnoses_all_atomic_failure_modes(self):
        doc = _load_script("sadeem_app_doctor_mod", "usr/bin/sadeem-app-doctor")

        d_fuse = doc.diagnose_launch_failure("dlopen(): error loading libfuse.so.2\nAppImages require FUSE", 1, app_name="Antigravity")
        self.assertEqual(d_fuse["kind"], "missing_fuse2")
        self.assertEqual(d_fuse["action_id"], "relaunch_appimage_extract")

        d_sb = doc.diagnose_launch_failure("FATAL:setuid_sandbox_host.cc: The SUID sandbox helper binary was found", 133, app_name="Etcher")
        self.assertEqual(d_sb["kind"], "electron_sandbox")
        self.assertEqual(d_sb["action_id"], "relaunch_no_sandbox")

        d_lib_box = doc.diagnose_launch_failure(
            "error while loading shared libraries: libXss.so.1: cannot open shared object file",
            127,
            app_name="App",
            command="/usr/bin/distrobox-enter -n sadeem-box -- /usr/bin/app",
        )
        self.assertEqual(d_lib_box["kind"], "missing_lib_container")
        self.assertEqual(d_lib_box["container"], "sadeem-box")
        self.assertEqual(d_lib_box["missing_lib"], "libXss.so.1")
        self.assertEqual(d_lib_box["action_id"], "install_container_lib")

        d_lib_host = doc.diagnose_launch_failure(
            "error while loading shared libraries: libwebkit2gtk-4.1.so.0: cannot open shared object file",
            127,
            app_name="HostApp",
        )
        self.assertEqual(d_lib_host["kind"], "missing_lib_host")
        self.assertEqual(d_lib_host["action_id"], "open_sadeem_store")

        d_bottles = doc.diagnose_launch_failure("bottles-cli: command not found", 127, app_name="Game")
        self.assertEqual(d_bottles["kind"], "missing_bottles")
        self.assertEqual(d_bottles["action_id"], "install_flatpak_bottles")

        # Verify CLI --diagnose-only works cleanly
        res = subprocess.run(
            ["python3", str(REPO_ROOT / "usr/bin/sadeem-app-doctor"), "--diagnose-only", "--app-name", "Test", "--error-text", "dlopen(): error loading libfuse.so.2"],
            capture_output=True,
            text=True,
            check=True,
        )
        payload = json.loads(res.stdout)
        self.assertEqual(payload["kind"], "missing_fuse2")

    def test_pkg_installer_supports_flatpak_appimage_nvidia_and_unified_pills(self):
        pkg_src = (REPO_ROOT / "usr/bin/sadeem-pkg-installer").read_text(encoding="utf-8")
        desk_src = (REPO_ROOT / "usr/share/applications/sadeem-pkg-installer.desktop").read_text(encoding="utf-8")
        uni_src = (REPO_ROOT / "usr/bin/sadeem-uninstaller").read_text(encoding="utf-8")
        win_src = (REPO_ROOT / "usr/bin/sadeem-windows-exe-handler").read_text(encoding="utf-8")
        spec_src = (REPO_ROOT / "sadeem-atomic-tools.spec").read_text(encoding="utf-8")

        self.assertIn("_install_flatpak_file", pkg_src)
        self.assertIn("_install_appimage_file", pkg_src)
        self.assertIn('os.path.exists("/sys/module/nvidia")', pkg_src)
        self.assertIn("apt-get install -f -y", pkg_src)
        self.assertIn("application/vnd.flatpak.ref", desk_src)
        self.assertIn("application/vnd.appimage", desk_src)
        self.assertIn("sadeem-app-doctor", spec_src)

        # Unified calm pill buttons across all 3 tools
        for src in (pkg_src, uni_src, win_src):
            self.assertIn('add_css_class("pill")', src)
            self.assertIn("border-radius: 9999px;", src)
        self.assertIn("sadeem-destructive-btn", uni_src)
        self.assertNotIn("alpha(#7a1c33", win_src)

        # Validate desktop files
        for df in (REPO_ROOT / "usr/share/applications").glob("*.desktop"):
            res = subprocess.run(["desktop-file-validate", str(df)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"{df.name}: {res.stdout}\n{res.stderr}")


if __name__ == "__main__":
    unittest.main()
