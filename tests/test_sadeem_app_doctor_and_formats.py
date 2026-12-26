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

    def test_pkg_installer_extracts_appimage_wm_class_icon_and_guards_distrobox_desktop(self):
        pkg_mod = _load_script("sadeem_pkg_installer_mod", "usr/bin/sadeem-pkg-installer")

        with tempfile.TemporaryDirectory() as td:
            # 1. Fake AppImage implementing --appimage-extract for .desktop and symlinked .DirIcon
            fake_ai = os.path.join(td, "SampleTool.AppImage")
            with open(fake_ai, "w", encoding="utf-8") as f:
                f.write(
                    "#!/usr/bin/env python3\n"
                    "import os, sys\n"
                    "os.makedirs('squashfs-root/usr/share/icons/hicolor/256x256/apps', exist_ok=True)\n"
                    "pat = sys.argv[2] if len(sys.argv) > 2 else ''\n"
                    "if pat == '*.desktop':\n"
                    "    with open('squashfs-root/sample-tool.desktop', 'w') as df:\n"
                    "        df.write('[Desktop Entry]\\nName=Sample Tool\\nComment=Great App\\nCategories=Development;\\nIcon=sample-tool\\nStartupWMClass=sample-tool-wm\\n')\n"
                    "elif pat == '.DirIcon':\n"
                    "    dst = 'squashfs-root/.DirIcon'\n"
                    "    if not os.path.lexists(dst):\n"
                    "        os.symlink('usr/share/icons/hicolor/256x256/apps/sample-tool.png', dst)\n"
                    "elif pat.endswith('sample-tool.png'):\n"
                    "    with open('squashfs-root/' + pat, 'wb') as pf:\n"
                    "        pf.write(b'\\x89PNG\\r\\n\\x1a\\nTESTPNG')\n"
                )
            os.chmod(fake_ai, 0o755)
            icons_dir = os.path.join(td, "icons")
            meta = pkg_mod._extract_appimage_desktop_and_icon(fake_ai, "sample-tool", icons_dir=icons_dir)
            self.assertEqual(meta["name"], "Sample Tool")
            self.assertEqual(meta["comment"], "Great App")
            self.assertEqual(meta["categories"], "Development;")
            self.assertEqual(meta["startup_wm_class"], "sample-tool-wm")
            self.assertTrue(meta["icon_value"].endswith("sadeem-store-sample-tool.png"))
            self.assertTrue(os.path.isfile(meta["icon_value"]))

            # 2. Distrobox exported desktop without StartupWMClass receives original stem before [Desktop Action]
            d_missing = os.path.join(td, "sadeem-box-org.demo.App.desktop")
            with open(d_missing, "w", encoding="utf-8") as f:
                f.write("[Desktop Entry]\nName=Demo\nExec=distrobox-enter\n\n[Desktop Action New]\nName=New\n")
            self.assertTrue(pkg_mod._ensure_desktop_startup_wm_class(d_missing, "/usr/share/applications/org.demo.App.desktop"))
            txt = Path(d_missing).read_text(encoding="utf-8")
            self.assertIn("StartupWMClass=org.demo.App", txt)
            self.assertLess(txt.index("StartupWMClass=org.demo.App"), txt.index("[Desktop Action New]"))
            # Already present StartupWMClass is untouched
            self.assertFalse(pkg_mod._ensure_desktop_startup_wm_class(d_missing, "/usr/share/applications/other.desktop"))


if __name__ == "__main__":
    unittest.main()
