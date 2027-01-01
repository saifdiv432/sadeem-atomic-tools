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
        self.assertNotIn("apt-get install -f -y", pkg_src)
        self.assertIn("_verify_package_installed", pkg_src)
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

    def test_deb_installer_rejects_unmet_dependency_and_verifies_dpkg_status(self):
        """Regression test: failing .deb must NEVER report success via `|| apt-get install -f` or unverified dpkg status."""
        from unittest import mock

        pkg_mod = _load_script("sadeem_pkg_deb_verify_mod", "usr/bin/sadeem-pkg-installer")

        def run_deb_scenario(apt_install_rc: int, dpkg_installed: bool, pkg_name: str = "demo-broken-app"):
            with tempfile.TemporaryDirectory() as td:
                deb_path = os.path.join(td, f"{pkg_name}_1.0_all.deb")
                Path(deb_path).write_bytes(b"!<arch>\n")

                bin_dir = os.path.join(td, "bin")
                os.makedirs(bin_dir, exist_ok=True)
                marker = os.path.join(td, "installed.flag")

                # Stub apt-get behaving like real apt-get:
                # - `apt-get update` -> 0
                # - `apt-get install -f -y` -> 0 ("0 upgraded, 0 newly installed")
                # - `apt-get install -y <file.deb>` -> apt_install_rc (and creates marker only if dpkg_installed)
                apt_script = (
                    "#!/bin/bash\n"
                    'if [ "$1" = "update" ]; then exit 0; fi\n'
                    'for a in "$@"; do\n'
                    '  if [ "$a" = "-f" ]; then\n'
                    '    echo "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded."\n'
                    "    exit 0\n"
                    "  fi\n"
                    "done\n"
                    f"if [ {apt_install_rc} -ne 0 ]; then\n"
                    '  echo "E: Unable to correct problems, you have held broken packages." >&2\n'
                    f"  exit {apt_install_rc}\n"
                    "fi\n"
                    f"if [ {'1' if dpkg_installed else '0'} = 1 ]; then touch '{marker}'; fi\n"
                    "exit 0\n"
                )
                dpkg_deb_script = (
                    "#!/bin/bash\n"
                    'if [ "$1" = "-c" ]; then exit 0; fi\n'
                    'if [ "$1" = "-f" ]; then\n'
                    '  for a in "$@"; do last="$a"; done\n'
                    f'  if [ "$last" = "Package" ]; then echo "{pkg_name}"; exit 0; fi\n'
                    '  if [ "$last" = "Architecture" ]; then echo "all"; exit 0; fi\n'
                    "fi\n"
                    "exit 0\n"
                )
                dpkg_script = (
                    "#!/bin/bash\n"
                    'if [ "$1" = "-s" ]; then\n'
                    f'  if [ -f "{marker}" ]; then\n'
                    f'    printf "Package: {pkg_name}\\nStatus: install ok installed\\nArchitecture: all\\n"\n'
                    "    exit 0\n"
                    "  else\n"
                    f'    echo "dpkg-query: package \'{pkg_name}\' is not installed" >&2\n'
                    "    exit 1\n"
                    "  fi\n"
                    "fi\n"
                    "exit 1\n"
                )
                for name, body in (("apt-get", apt_script), ("dpkg-deb", dpkg_deb_script), ("dpkg", dpkg_script)):
                    p = os.path.join(bin_dir, name)
                    Path(p).write_text(body, encoding="utf-8")
                    os.chmod(p, 0o755)

                stub_env = os.environ.copy()
                stub_env["PATH"] = f"{bin_dir}:{stub_env.get('PATH', '')}"

                real_run = subprocess.run

                def fake_run(cmd, *args, **kwargs):
                    # Unwrap `distrobox enter [--no-workdir] <box> -- [sudo] <inner...>`
                    if isinstance(cmd, list) and cmd[:2] == ["distrobox", "enter"] and "--" in cmd:
                        inner = cmd[cmd.index("--") + 1:]
                        if inner and inner[0] == "sudo":
                            inner = inner[1:]
                        if inner and inner[0] == "find":
                            return subprocess.CompletedProcess(cmd, 0, "", "")
                        kw = dict(kwargs)
                        kw["env"] = stub_env
                        return real_run(inner, *args, **kw)
                    return real_run(cmd, *args, **kwargs)

                finished_calls = []

                class DummyWin:
                    pkg_path = deb_path
                    _update_status = lambda self, _t: None

                    def _on_finished(self, ok, msg, desktops=None):
                        finished_calls.append((ok, msg, desktops))

                win = DummyWin()

                def immediate_idle(fn, *args):
                    fn(*args)
                    return 0

                with (
                    mock.patch.object(pkg_mod, "_distrobox_container_exists", return_value=True),
                    mock.patch.object(pkg_mod.subprocess, "run", side_effect=fake_run),
                    mock.patch.object(pkg_mod.GLib, "idle_add", side_effect=immediate_idle),
                ):
                    pkg_mod.SadeemPkgInstallerWindow._run_install_thread(win)

                self.assertEqual(len(finished_calls), 1)
                return finished_calls[0]

        # 1. Exact bug from audit: apt-get install fails (rc=100), apt-get install -f returns 0 -> MUST FAIL!
        ok1, msg1, _ = run_deb_scenario(apt_install_rc=100, dpkg_installed=False)
        self.assertFalse(ok1, f"Unmet-dependency .deb falsely reported success: {msg1}")
        self.assertIn("broken packages", msg1)

        # 2. Even if apt-get install exits 0 without installing package, dpkg -s verification MUST FAIL!
        ok2, msg2, _ = run_deb_scenario(apt_install_rc=0, dpkg_installed=False)
        self.assertFalse(ok2, f"Unverified .deb falsely reported success: {msg2}")

        # 3. Genuine installation where apt-get exits 0 AND dpkg -s confirms `install ok installed` -> SUCCEEDS!
        ok3, msg3, _ = run_deb_scenario(apt_install_rc=0, dpkg_installed=True)
        self.assertTrue(ok3, f"Valid installed .deb unexpectedly failed: {msg3}")

    def test_relaunch_no_sandbox_never_patches_desktop_without_explicit_confirmation(self):
        from unittest import mock

        doc = _load_script("sadeem_app_doctor_b4_mod", "usr/bin/sadeem-app-doctor")
        diag = doc.diagnose_launch_failure(
            "FATAL:setuid_sandbox_host.cc: The SUID sandbox helper binary was found",
            133,
            app_name="Etcher",
        )
        self.assertEqual(diag["action_id"], "relaunch_no_sandbox")

        # Arabic copy must NOT falsely claim --no-sandbox is "safe" ("آمن")
        self.assertNotIn("الآمن", doc.STRINGS["ar"]["electron_sandbox_desc"])
        self.assertIn("no_sandbox_confirm_title", doc.STRINGS["ar"])
        self.assertIn("no_sandbox_confirm_body", doc.STRINGS["ar"])
        self.assertIn("no_sandbox_confirm_body", doc.STRINGS["en"])
        self.assertIn("security", doc.STRINGS["en"]["no_sandbox_confirm_body"].lower())

        with tempfile.TemporaryDirectory() as td:
            fake_bin = os.path.join(td, "etcher")
            Path(fake_bin).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fake_bin, 0o755)
            desktop_path = os.path.join(td, "etcher.desktop")
            orig_desktop = f"[Desktop Entry]\nName=Etcher\nExec={fake_bin} %U\n"
            Path(desktop_path).write_text(orig_desktop, encoding="utf-8")

            launched = []
            with mock.patch.object(doc.subprocess, "Popen", side_effect=lambda cmd, **_kw: launched.append(list(cmd))):
                # Default call (persist_no_sandbox=False): launches once, MUST NOT modify .desktop!
                ok, _msg = doc.execute_repair_action(diag, exec_path=fake_bin, desktop_file=desktop_path)
                self.assertTrue(ok)
                self.assertEqual(launched[-1], [fake_bin, "--no-sandbox"])
                self.assertEqual(
                    Path(desktop_path).read_text(encoding="utf-8"),
                    orig_desktop,
                    ".desktop shortcut was modified without explicit security confirmation!",
                )

                # Explicit confirmation (persist_no_sandbox=True): modifies .desktop permanently
                ok2, _msg2 = doc.execute_repair_action(
                    diag,
                    exec_path=fake_bin,
                    desktop_file=desktop_path,
                    persist_no_sandbox=True,
                )
                self.assertTrue(ok2)
                updated = Path(desktop_path).read_text(encoding="utf-8")
                self.assertIn("--no-sandbox", updated)


if __name__ == "__main__":
    unittest.main()
