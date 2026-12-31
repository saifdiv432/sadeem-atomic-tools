#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Comprehensive Test Suite for Sadeem Windows App Runner & Shortcut Synchronizer.
Tests:
1. Pure-Python [MS-SHLLINK] .lnk binary parser (Unicode, spaces, Arguments, WorkingDir,
   IconLocation, IconIndex, %ENV% expansion, RelativePath, case-insensitive bottle paths,
   and read-only verification against real Play Generals Zero Hour.lnk if present).
2. Icon extractor from multi-size .ico, synthetic PE32 (32-bit) & PE32+ (64-bit) executables
   including negative resource ID selection, plus real Launcher.exe if present.
3. Shortcut filtering, desktop-preferred deduplication, distinct-arg preservation, XDG Exec
   escaping (GLib.shell_parse_argv compatibility), and safe cleanup of stale managed .desktop files.
4. Runner window close behavior (_launched_ok=True skips terminate(), manual cancel calls terminate()),
   --sync-watch launcher invocation, flock single-instance lock, CLI parsing, and Arabic notification text.
"""

import importlib.machinery
import importlib.util
import io
import os
import stat
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

from PIL import Image

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SYNC_DIR = os.path.join(REPO_ROOT, "usr/share/sadeem-windows")
HANDLER_PATH = os.path.join(REPO_ROOT, "usr/bin/sadeem-windows-exe-handler")

if SYNC_DIR not in sys.path:
    sys.path.insert(0, SYNC_DIR)

import shortcut_sync  # noqa: E402

import gi

gi.require_version("GLib", "2.0")
gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib  # noqa: E402

Adw.init()


def _load_handler_module():
    spec = importlib.util.spec_from_loader(
        "sadeem_windows_exe_handler",
        importlib.machinery.SourceFileLoader("sadeem_windows_exe_handler", HANDLER_PATH),
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_png_bytes(size, rgba_color=(200, 30, 60, 255)):
    buf = io.BytesIO()
    img = Image.new("RGBA", (size, size), rgba_color)
    img.save(buf, format="PNG")
    return buf.getvalue()


def _build_test_ico(sizes=(16, 64)):
    payloads = [(s, _make_png_bytes(s, (30 * i % 250, 90, 180, 255))) for i, s in enumerate(sizes, 1)]
    cnt = len(payloads)
    header = bytearray(struct.pack("<HHH", 0, 1, cnt))
    body = bytearray()
    offset = 6 + cnt * 16
    for s, blob in payloads:
        bw = s if s < 256 else 0
        bh = s if s < 256 else 0
        header.extend(struct.pack("<BBBBHHII", bw, bh, 0, 0, 1, 32, len(blob), offset))
        body.extend(blob)
        offset += len(blob)
    return bytes(header + body)


def _build_test_lnk(
    local_base_path="",
    name="",
    relative_path="",
    working_dir="",
    arguments="",
    icon_location="",
    icon_index=0,
    env_target="",
    env_icon="",
    unicode_strings=True,
    include_id_list=True,
    trailing_nul=False,
):
    flags = 0
    if include_id_list:
        flags |= shortcut_sync.FLAG_HAS_ID_LIST
    if local_base_path:
        flags |= shortcut_sync.FLAG_HAS_LINK_INFO
    if name:
        flags |= shortcut_sync.FLAG_HAS_NAME
    if relative_path:
        flags |= shortcut_sync.FLAG_HAS_RELATIVE_PATH
    if working_dir:
        flags |= shortcut_sync.FLAG_HAS_WORKING_DIR
    if arguments:
        flags |= shortcut_sync.FLAG_HAS_ARGUMENTS
    if icon_location:
        flags |= shortcut_sync.FLAG_HAS_ICON_LOCATION
    if unicode_strings:
        flags |= shortcut_sync.FLAG_IS_UNICODE

    header = bytearray(76)
    struct.pack_into("<I", header, 0, 0x4C)
    header[4:20] = shortcut_sync.LNK_CLSID
    struct.pack_into("<I", header, 20, flags)
    struct.pack_into("<i", header, 56, icon_index)
    struct.pack_into("<I", header, 60, 1)

    out = bytearray(header)

    if include_id_list:
        dummy_id_list = b"\x14\x00" + (b"\xAA" * 18) + b"\x00\x00"
        out.extend(struct.pack("<H", len(dummy_id_list)))
        out.extend(dummy_id_list)

    if local_base_path:
        li_hdr_size = 0x24
        vol_off = li_hdr_size
        vol_bytes = b"\x10\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00"
        lb_ansi_off = vol_off + len(vol_bytes)
        lb_ansi = local_base_path.encode("cp1252", errors="replace") + b"\x00"
        cps_off = lb_ansi_off + len(lb_ansi)
        cps_ansi = b"\x00"
        lb_uoff = cps_off + len(cps_ansi)
        lb_uni = local_base_path.encode("utf-16-le") + b"\x00\x00"
        cps_uoff = lb_uoff + len(lb_uni)
        cps_uni = b"\x00\x00"
        li_size = cps_uoff + len(cps_uni)

        out.extend(
            struct.pack(
                "<IIIIIIIII",
                li_size,
                li_hdr_size,
                1,
                vol_off,
                lb_ansi_off,
                0,
                cps_off,
                lb_uoff,
                cps_uoff,
            )
        )
        out.extend(vol_bytes + lb_ansi + cps_ansi + lb_uni + cps_uni)

    for flag_bit, val in (
        (shortcut_sync.FLAG_HAS_NAME, name),
        (shortcut_sync.FLAG_HAS_RELATIVE_PATH, relative_path),
        (shortcut_sync.FLAG_HAS_WORKING_DIR, working_dir),
        (shortcut_sync.FLAG_HAS_ARGUMENTS, arguments),
        (shortcut_sync.FLAG_HAS_ICON_LOCATION, icon_location),
    ):
        if flags & flag_bit:
            txt = val + ("\x00" if trailing_nul else "")
            enc = txt.encode("utf-16-le" if unicode_strings else "cp1252")
            out.extend(struct.pack("<H", len(txt)))
            out.extend(enc)

    for sig, val in (
        (shortcut_sync.SIG_ENV_VAR_DATA, env_target),
        (shortcut_sync.SIG_ICON_ENV_DATA, env_icon),
    ):
        if val:
            blk = bytearray(788)
            struct.pack_into("<II", blk, 0, 788, sig)
            ansi_b = val.encode("cp1252", errors="replace")[:259]
            blk[8 : 8 + len(ansi_b)] = ansi_b
            uni_b = val.encode("utf-16-le")[:518]
            blk[268 : 268 + len(uni_b)] = uni_b
            out.extend(blk)

    out.extend(struct.pack("<I", 0))
    return bytes(out)


def _build_test_pe_with_icon(is_pe32_plus=False, icon_id=1, group_id=105, png_size=48):
    """Build a minimal valid PE32 or PE32+ binary containing RT_ICON and RT_GROUP_ICON."""
    png_blob = _make_png_bytes(png_size, (120, 40, 180, 255))
    grp_blob = bytearray(struct.pack("<HHH", 0, 1, 1))
    bw = png_size if png_size < 256 else 0
    grp_blob.extend(struct.pack("<BBBBHHIH", bw, bw, 0, 0, 1, 32, len(png_blob), icon_id))

    rsrc_rva = 0x2000
    rsrc_file_off = 0x400

    # Layout inside .rsrc (offsets relative to rsrc_base):
    # 0x000: Root Dir (16 + 2*8 = 32 bytes -> ends 0x020)
    # 0x020: Type 3 (RT_ICON) Dir (16 + 8 = 24 bytes -> ends 0x038)
    # 0x038: Type 3 Lang Dir (16 + 8 = 24 bytes -> ends 0x050)
    # 0x050: Type 14 (RT_GROUP_ICON) Dir (16 + 8 = 24 bytes -> ends 0x068)
    # 0x068: Type 14 Lang Dir (16 + 8 = 24 bytes -> ends 0x080)
    # 0x080: DataEntry for icon (16 bytes -> ends 0x090)
    # 0x090: DataEntry for group (16 bytes -> ends 0x0A0)
    # 0x0A0: icon blob + group blob
    rsrc = bytearray(0x0A0)
    struct.pack_into("<IIHHHH", rsrc, 0x000, 0, 0, 0, 0, 0, 2)
    struct.pack_into("<II", rsrc, 0x010, shortcut_sync.RT_ICON, 0x80000000 | 0x020)
    struct.pack_into("<II", rsrc, 0x018, shortcut_sync.RT_GROUP_ICON, 0x80000000 | 0x050)

    # RT_ICON dir -> id entry -> lang dir -> data entry
    struct.pack_into("<IIHHHH", rsrc, 0x020, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", rsrc, 0x030, icon_id, 0x80000000 | 0x038)
    struct.pack_into("<IIHHHH", rsrc, 0x038, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", rsrc, 0x048, 1033, 0x080)

    # RT_GROUP_ICON dir -> id entry -> lang dir -> data entry
    struct.pack_into("<IIHHHH", rsrc, 0x050, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", rsrc, 0x060, group_id, 0x80000000 | 0x068)
    struct.pack_into("<IIHHHH", rsrc, 0x068, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", rsrc, 0x078, 1033, 0x090)

    icon_blob_rva = rsrc_rva + len(rsrc)
    rsrc.extend(png_blob)
    grp_blob_rva = rsrc_rva + len(rsrc)
    rsrc.extend(grp_blob)

    struct.pack_into("<IIII", rsrc, 0x080, icon_blob_rva, len(png_blob), 0, 0)
    struct.pack_into("<IIII", rsrc, 0x090, grp_blob_rva, len(grp_blob), 0, 0)

    opt_size = 240 if is_pe32_plus else 224
    dd_off_in_opt = 112 if is_pe32_plus else 96
    magic = 0x20B if is_pe32_plus else 0x10B

    headers = bytearray(rsrc_file_off)
    headers[:2] = b"MZ"
    e_lfanew = 0x80
    struct.pack_into("<I", headers, 60, e_lfanew)
    headers[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    machine = 0x8664 if is_pe32_plus else 0x014C
    struct.pack_into("<HHIIIHH", headers, e_lfanew + 4, machine, 1, 0, 0, 0, opt_size, 0x0002)

    opt_off = e_lfanew + 24
    struct.pack_into("<H", headers, opt_off, magic)
    struct.pack_into("<I", headers, opt_off + dd_off_in_opt - 4, 16)
    struct.pack_into("<II", headers, opt_off + dd_off_in_opt + 2 * 8, rsrc_rva, len(rsrc))

    sec_off = opt_off + opt_size
    headers[sec_off : sec_off + 8] = b".rsrc\x00\x00\x00"
    struct.pack_into(
        "<IIIIIIHHI",
        headers,
        sec_off + 8,
        len(rsrc),
        rsrc_rva,
        len(rsrc),
        rsrc_file_off,
        0,
        0,
        0,
        0,
        0x40000040,
    )

    return bytes(headers + rsrc)


class TestSadeemWindowsSyncAndHandler(unittest.TestCase):
    def test_lnk_parser_unicode_env_and_case_insensitive(self):
        with tempfile.TemporaryDirectory() as tmp:
            bottle = os.path.join(tmp, "Sadeem-Windows")
            exe_dir = os.path.join(bottle, "drive_c", "Program Files (x86)", "My Space Game")
            desk_dir = os.path.join(bottle, "drive_c", "users", "Public", "Desktop")
            os.makedirs(exe_dir, exist_ok=True)
            os.makedirs(desk_dir, exist_ok=True)

            real_exe = os.path.join(exe_dir, "LaunchGame.exe")
            with open(real_exe, "wb") as f:
                f.write(b"MZ" + b"\x00" * 64)

            real_ico = os.path.join(exe_dir, "game.ico")
            with open(real_ico, "wb") as f:
                f.write(_build_test_ico((16, 48)))

            # Intentional mismatched case + trailing NULs like Wine creates
            lnk_path = os.path.join(desk_dir, "My Game.lnk")
            lnk_bytes = _build_test_lnk(
                local_base_path="c:\\program files (x86)\\MY SPACE GAME\\launchgame.exe",
                name="Play My Space Game",
                working_dir="C:\\PROGRAM FILES (X86)\\My Space Game",
                arguments='-quickstart -profile="Player One"',
                icon_location="C:\\Program Files (x86)\\my space game\\GAME.ICO",
                icon_index=2,
                unicode_strings=True,
                trailing_nul=True,
            )
            with open(lnk_path, "wb") as f:
                f.write(lnk_bytes)

            parsed = shortcut_sync.parse_lnk(lnk_path, bottle_dir=bottle)
            self.assertIsNotNone(parsed)
            self.assertEqual(parsed["shortcut_name"], "My Game")
            self.assertEqual(parsed["description"], "Play My Space Game")
            self.assertEqual(parsed["arguments"], '-quickstart -profile="Player One"')
            self.assertEqual(parsed["icon_index"], 2)
            self.assertEqual(parsed["resolved_target"], real_exe)
            self.assertEqual(parsed["resolved_working_dir"], exe_dir)
            self.assertEqual(parsed["resolved_icon_location"], real_ico)

            # Env var + RelativePath only shortcut (%ProgramFiles(x86)%, %USERPROFILE%, %SystemRoot%)
            user_app = os.path.join(bottle, "drive_c", "users", "saif", "AppData", "Local", "tool.exe")
            os.makedirs(os.path.dirname(user_app), exist_ok=True)
            with open(user_app, "wb") as f:
                f.write(b"MZ" + b"\x00" * 64)

            env_lnk = os.path.join(desk_dir, "User Tool.lnk")
            with open(env_lnk, "wb") as f:
                f.write(
                    _build_test_lnk(
                        env_target="%USERPROFILE%\\appdata\\local\\TOOL.EXE",
                        env_icon="%SystemRoot%\\system32\\missing.dll,-3",
                    )
                )
            parsed_env = shortcut_sync.parse_lnk(env_lnk, bottle_dir=bottle)
            self.assertIsNotNone(parsed_env)
            self.assertEqual(parsed_env["resolved_target"], user_app)
            self.assertEqual(parsed_env["icon_index"], -3)

            # Wow64 fallback: %ProgramFiles%\...\LaunchGame.exe -> Program Files (x86)
            pf_wow_lnk = os.path.join(desk_dir, "Wow64 App.lnk")
            with open(pf_wow_lnk, "wb") as f:
                f.write(_build_test_lnk(env_target="%ProgramFiles%\\My Space Game\\LaunchGame.exe"))
            parsed_wow = shortcut_sync.parse_lnk(pf_wow_lnk, bottle_dir=bottle)
            self.assertEqual(parsed_wow["resolved_target"], real_exe)

    def test_real_generals_lnk_and_pe_icon_if_present(self):
        real_lnk = os.path.join(
            shortcut_sync.DEFAULT_BOTTLE_DIR,
            "drive_c/users/Public/Desktop/Play Generals Zero Hour.lnk",
        )
        if not os.path.isfile(real_lnk):
            self.skipTest("Real Play Generals Zero Hour.lnk not present on host")

        parsed = shortcut_sync.parse_lnk(real_lnk)
        self.assertIsNotNone(parsed)
        self.assertIn("CnC Zero Hour - Launcher.exe", parsed["target_win"])
        if parsed["resolved_target"] and os.path.isfile(parsed["resolved_target"]):
            with tempfile.TemporaryDirectory() as tmp:
                out_png = os.path.join(tmp, "generals.png")
                ok = shortcut_sync.extract_windows_icon(
                    parsed["resolved_target"], None, 0, out_png
                )
                self.assertTrue(ok)
                self.assertGreater(os.path.getsize(out_png), 0)
                with Image.open(out_png) as im:
                    self.assertGreaterEqual(im.width, 32)
                    self.assertEqual(im.format, "PNG")

    def test_icon_extraction_ico_pe32_and_pe32_plus(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Multi-size .ico -> chooses highest resolution (64x64)
            ico_path = os.path.join(tmp, "app.ico")
            with open(ico_path, "wb") as f:
                f.write(_build_test_ico((16, 64)))
            out_ico_png = os.path.join(tmp, "from_ico.png")
            self.assertTrue(shortcut_sync.extract_windows_icon(None, ico_path, 0, out_ico_png))
            self.assertGreater(os.path.getsize(out_ico_png), 0)
            with Image.open(out_ico_png) as im:
                self.assertEqual(im.size, (64, 64))

            # 2. Synthetic 32-bit PE32 with group ID 105 (negative icon index -105)
            pe32_path = os.path.join(tmp, "app32.exe")
            with open(pe32_path, "wb") as f:
                f.write(_build_test_pe_with_icon(is_pe32_plus=False, group_id=105, png_size=48))
            out_pe32 = os.path.join(tmp, "from_pe32.png")
            self.assertTrue(shortcut_sync.extract_windows_icon(pe32_path, None, -105, out_pe32))
            self.assertGreater(os.path.getsize(out_pe32), 0)
            with Image.open(out_pe32) as im:
                self.assertEqual(im.size, (48, 48))

            # 3. Synthetic 64-bit PE32+ executable
            pe64_path = os.path.join(tmp, "app64.exe")
            with open(pe64_path, "wb") as f:
                f.write(_build_test_pe_with_icon(is_pe32_plus=True, group_id=200, png_size=64))
            out_pe64 = os.path.join(tmp, "from_pe64.png")
            self.assertTrue(shortcut_sync.extract_windows_icon(pe64_path, None, 0, out_pe64))
            self.assertGreater(os.path.getsize(out_pe64), 0)
            with Image.open(out_pe64) as im:
                self.assertEqual(im.size, (64, 64))

            # 4. Missing/invalid binary gracefully returns False without creating file
            bad_exe = os.path.join(tmp, "plain.exe")
            with open(bad_exe, "wb") as f:
                f.write(b"not a pe")
            out_bad = os.path.join(tmp, "bad.png")
            self.assertFalse(shortcut_sync.extract_windows_icon(bad_exe, None, 0, out_bad))
            self.assertFalse(os.path.exists(out_bad))

    def test_sync_filtering_deduplication_and_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            bottle = os.path.join(tmp, "bottle")
            apps_dir = os.path.join(tmp, "applications")
            icons_dir = os.path.join(tmp, "icons")
            os.makedirs(apps_dir, exist_ok=True)
            os.makedirs(icons_dir, exist_ok=True)

            game_dir = os.path.join(bottle, "drive_c", "Games", "Awesome Game")
            desk_dir = os.path.join(bottle, "drive_c", "users", "Public", "Desktop")
            start_dir = os.path.join(
                bottle, "drive_c", "ProgramData", "Microsoft", "Windows", "Start Menu", "Programs", "Awesome"
            )
            os.makedirs(game_dir, exist_ok=True)
            os.makedirs(desk_dir, exist_ok=True)
            os.makedirs(start_dir, exist_ok=True)

            game_exe = os.path.join(game_dir, "awesome.exe")
            uninst_exe = os.path.join(game_dir, "unins000.exe")
            help_txt = os.path.join(game_dir, "readme.txt")
            with open(game_exe, "wb") as f:
                f.write(_build_test_pe_with_icon(is_pe32_plus=True, png_size=48))
            with open(uninst_exe, "wb") as f:
                f.write(b"MZ" + b"\x00" * 64)
            with open(help_txt, "w", encoding="utf-8") as f:
                f.write("help")

            # Desktop and Start Menu both point to awesome.exe (Desktop should win!)
            desk_lnk = os.path.join(desk_dir, "Awesome Game.lnk")
            start_lnk = os.path.join(start_dir, "Play Awesome StartMenu.lnk")
            for lnk_p in (desk_lnk, start_lnk):
                with open(lnk_p, "wb") as f:
                    f.write(_build_test_lnk(local_base_path="C:\\Games\\Awesome Game\\awesome.exe"))

            # Junk shortcuts that MUST be ignored
            for junk_name, win_target in (
                ("Uninstall Game.lnk", "C:\\Games\\Awesome Game\\unins000.exe"),
                ("ReadMe.lnk", "C:\\Games\\Awesome Game\\awesome.exe"),
                ("Visit Website.lnk", "C:\\Games\\Awesome Game\\awesome.exe"),
                ("إلغاء التثبيت.lnk", "C:\\Games\\Awesome Game\\awesome.exe"),
                ("Manual.lnk", "C:\\Games\\Awesome Game\\readme.txt"),
            ):
                with open(os.path.join(start_dir, junk_name), "wb") as f:
                    f.write(_build_test_lnk(local_base_path=win_target))

            # Separate entry with distinct arguments SHOULD remain distinct
            mod_lnk = os.path.join(start_dir, "Awesome Modded.lnk")
            with open(mod_lnk, "wb") as f:
                f.write(
                    _build_test_lnk(
                        local_base_path="C:\\Games\\Awesome Game\\awesome.exe",
                        arguments="-win -mod foo",
                    )
                )

            # Unmanaged user .desktop files that MUST NEVER be touched
            user_desktop = os.path.join(apps_dir, "my-custom-app.desktop")
            unmanaged_prefix = os.path.join(apps_dir, "sadeem-win-unmanaged.desktop")
            for p in (user_desktop, unmanaged_prefix):
                with open(p, "w", encoding="utf-8") as f:
                    f.write("[Desktop Entry]\nType=Application\nName=Custom\nExec=true\n")

            res = shortcut_sync.sync_bottle_shortcuts(
                bottle_dir=bottle,
                applications_dir=apps_dir,
                icons_dir=icons_dir,
                run_update_db=False,
            )

            self.assertEqual(len(res["added"]), 2)
            self.assertEqual(len(res["active"]), 2)
            names = {item["name"] for item in res["active"]}
            self.assertEqual(names, {"Awesome Game", "Awesome Modded"})

            # Verify valid XDG Desktop Entry keys & GLib.shell_parse_argv compatibility
            main_entry = next(i for i in res["active"] if i["name"] == "Awesome Game")
            mod_entry = next(i for i in res["active"] if i["name"] == "Awesome Modded")
            self.assertEqual(main_entry["category"], "Game;")
            self.assertTrue(os.path.isfile(main_entry["icon"]))

            kf = GLib.KeyFile()
            kf.load_from_file(mod_entry["desktop_path"], GLib.KeyFileFlags.NONE)
            self.assertTrue(kf.get_boolean("Desktop Entry", "X-Sadeem-Windows-Managed"))
            ok, argv = GLib.shell_parse_argv(kf.get_string("Desktop Entry", "Exec"))
            self.assertTrue(ok)
            self.assertEqual(
                argv,
                [
                    shortcut_sync.HANDLER_EXECUTABLE,
                    "--launch-installed",
                    game_exe,
                    "--args",
                    "-win -mod foo",
                ],
            )

            # Delete Awesome Game shortcuts -> should clean Awesome Game .desktop & keep Awesome Modded + unmanaged
            os.remove(desk_lnk)
            os.remove(start_lnk)
            res2 = shortcut_sync.sync_bottle_shortcuts(
                bottle_dir=bottle,
                applications_dir=apps_dir,
                icons_dir=icons_dir,
                run_update_db=False,
            )
            self.assertEqual(res2["removed"], [main_entry["desktop_path"]])
            self.assertFalse(os.path.exists(main_entry["desktop_path"]))
            self.assertTrue(os.path.exists(mod_entry["desktop_path"]))
            self.assertTrue(os.path.exists(user_desktop))
            self.assertTrue(os.path.exists(unmanaged_prefix))

            # Delete target .exe -> Awesome Modded .desktop should also be cleaned up automatically
            os.remove(game_exe)
            res3 = shortcut_sync.sync_bottle_shortcuts(
                bottle_dir=bottle,
                applications_dir=apps_dir,
                icons_dir=icons_dir,
                run_update_db=False,
            )
            self.assertEqual(res3["removed"], [mod_entry["desktop_path"]])
            self.assertEqual(res3["active"], [])
            self.assertTrue(os.path.exists(user_desktop))
            self.assertTrue(os.path.exists(unmanaged_prefix))

    def test_close_request_respects_launched_ok_and_manual_cancel(self):
        handler = _load_handler_module()
        WinCls = handler.create_runner_window_class()
        win = WinCls(app=None, target_path="/tmp/fake-installer.exe")
        try:
            proc_running = mock.MagicMock()
            proc_running.poll.return_value = None
            win._current_proc = proc_running

            # Case 1: Launched successfully (_launched_ok=True) -> NEVER terminate child
            win._launched_ok = True
            win._on_close_request(win)
            proc_running.terminate.assert_not_called()
            self.assertFalse(win._is_cancelled)

            # Case 2: Manual user close while still setting up (_launched_ok=False) -> terminate child
            win._launched_ok = False
            win._on_close_request(win)
            proc_running.terminate.assert_called_once()
            self.assertTrue(win._is_cancelled)

            # Case 3: Worker thread spawns --sync-watch and calls _finish_launch_success (which sets _launched_ok=True)
            win._is_cancelled = False
            win._launched_ok = False
            proc_running.reset_mock()
            idle_calls = []
            with mock.patch.object(handler, "is_bottle_present", return_value=True), \
                 mock.patch.object(handler.subprocess, "Popen", return_value=proc_running), \
                 mock.patch.object(handler.time, "sleep", return_value=None), \
                 mock.patch.object(handler, "_spawn_sync_watch") as mock_watch, \
                 mock.patch.object(GLib, "idle_add", side_effect=lambda fn, *a: idle_calls.append((fn, a)) or 1):
                win._worker_thread()

            mock_watch.assert_called_once()
            finish_funcs = [fn for fn, _ in idle_calls if fn == win._finish_launch_success]
            self.assertEqual(len(finish_funcs), 1)
            with mock.patch.object(win, "close") as mock_close:
                ret = win._finish_launch_success()
            self.assertFalse(ret)
            self.assertTrue(win._launched_ok)
            mock_close.assert_called_once()
        finally:
            win.destroy()

    def test_launch_installed_silent_and_translations_parity(self):
        handler = _load_handler_module()
        base_keys = set(handler.TRANSLATIONS["en"].keys())
        self.assertEqual(
            set(handler.TRANSLATIONS.keys()),
            {"en", "ar", "fr", "es", "de", "tr", "ru", "pt", "it", "zh", "hi", "ur", "ms", "id", "fa", "ps", "uz", "tk"},
        )
        for lang_code, mapping in handler.TRANSLATIONS.items():
            self.assertEqual(set(mapping.keys()), base_keys, f"Missing keys in {lang_code}")

        with tempfile.TemporaryDirectory() as tmp:
            fake_exe = os.path.join(tmp, "game.exe")
            with open(fake_exe, "wb") as f:
                f.write(b"MZ" + b"\x00" * 32)
            proc = mock.MagicMock()
            proc.poll.return_value = None
            with mock.patch.object(handler, "is_bottles_installed", return_value=True), \
                 mock.patch.object(handler, "is_bottle_present", return_value=True), \
                 mock.patch.object(handler.subprocess, "Popen", return_value=proc) as mock_popen, \
                 mock.patch.object(handler.time, "sleep", return_value=None), \
                 mock.patch.object(handler, "_run_gui_app") as mock_gui:
                rc = handler.launch_installed_silent(fake_exe, "-quickstart")
            self.assertEqual(rc, 0)
            mock_gui.assert_not_called()
            mock_popen.assert_called_once()
            self.assertIn("-quickstart", mock_popen.call_args[0][0])

    def test_cli_parsing_commands_and_sync_watch_lock_and_notifications(self):
        handler = _load_handler_module()

        self.assertTrue(os.access(HANDLER_PATH, os.X_OK))
        self.assertEqual(handler.parse_cli_args(["--sync"]), {"mode": "sync"})
        self.assertEqual(handler.parse_cli_args(["--sync-watch"]), {"mode": "sync-watch"})
        self.assertEqual(
            handler.parse_cli_args(["--launch-installed", "/tmp/game.exe", "--args", "-quickstart -win"]),
            {
                "mode": "launch-installed",
                "target": os.path.abspath("/tmp/game.exe"),
                "args": "-quickstart -win",
            },
        )
        # Binfmt wrapper passes "$1" "$@" -> first two args duplicate exe path
        self.assertEqual(
            handler.parse_cli_args(["file:///tmp/setup.exe", "/tmp/setup.exe", "/S"]),
            {
                "mode": "gui",
                "target": os.path.abspath("/tmp/setup.exe"),
                "args": "/S",
            },
        )

        # Verify bottles-cli command keeps `--` before flags like -quickstart
        cmd = handler.build_bottles_run_cmd("/tmp/game.exe", '-quickstart -name="Player 1"')
        self.assertEqual(
            cmd,
            [
                "flatpak",
                "run",
                "--command=bottles-cli",
                "com.usebottles.bottles",
                "run",
                "-b",
                handler.BOTTLE_NAME,
                "-e",
                "/tmp/game.exe",
                "--",
                "-quickstart",
                "-name=Player 1",
            ],
        )

        # Verify flock single-instance lock & new app notification in --sync-watch
        with tempfile.TemporaryDirectory() as tmp:
            bottle = os.path.join(tmp, "bottle")
            apps_dir = os.path.join(tmp, "apps")
            icons_dir = os.path.join(tmp, "icons")
            lock_path = os.path.join(tmp, "sync.lock")

            desk_dir = os.path.join(bottle, "drive_c", "users", "Public", "Desktop")
            exe_dir = os.path.join(bottle, "drive_c", "Games", "TestApp")
            os.makedirs(desk_dir, exist_ok=True)
            os.makedirs(exe_dir, exist_ok=True)
            exe_path = os.path.join(exe_dir, "TestApp.exe")
            with open(exe_path, "wb") as f:
                f.write(_build_test_pe_with_icon(png_size=32))
            with open(os.path.join(desk_dir, "Test App.lnk"), "wb") as f:
                f.write(_build_test_lnk(local_base_path="C:\\Games\\TestApp\\TestApp.exe"))

            notified = []
            with mock.patch.object(handler, "is_bottle_process_active", return_value=False), \
                 mock.patch.object(
                     handler,
                     "send_app_added_notification",
                     side_effect=lambda name, icon=None: notified.append((name, icon)) or True,
                 ):
                rc = handler.run_sync_watch(
                    bottle_dir=bottle,
                    lock_path=lock_path,
                    poll_interval=0.01,
                    grace_seconds=0.02,
                    max_seconds=2.0,
                    applications_dir=apps_dir,
                    icons_dir=icons_dir,
                )
            self.assertEqual(rc, 0)
            self.assertEqual(len(notified), 1)
            self.assertEqual(notified[0][0], "Test App")

            # Verify Arabic notification format
            self.assertIn(
                "تمت إضافة {name} إلى قائمة التطبيقات",
                handler.TRANSLATIONS["ar"]["notif_app_added_body"],
            )

            # Verify active flock prevents duplicate watcher
            import fcntl
            with open(lock_path, "a+", encoding="utf-8") as lf:
                fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    with mock.patch.object(handler.shortcut_sync, "sync_bottle_shortcuts") as mock_sync:
                        rc2 = handler.run_sync_watch(
                            bottle_dir=bottle,
                            lock_path=lock_path,
                            poll_interval=0.01,
                            grace_seconds=0.02,
                            applications_dir=apps_dir,
                            icons_dir=icons_dir,
                        )
                    self.assertEqual(rc2, 0)
                    mock_sync.assert_not_called()
                finally:
                    fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

    def test_clean_shortcut_name_and_handler_desktop_nodisplay(self):
        # Name cleanup rules
        self.assertEqual(
            shortcut_sync.clean_shortcut_name("Play Generals Zero Hour"),
            "Generals Zero Hour",
        )
        self.assertEqual(
            shortcut_sync.clean_shortcut_name("Launch My App - Shortcut"),
            "My App",
        )
        self.assertEqual(
            shortcut_sync.clean_shortcut_name("PlayStation Store"),
            "PlayStation Store",
        )
        self.assertEqual(shortcut_sync.clean_shortcut_name("Startcraft"), "Startcraft")
        self.assertEqual(shortcut_sync.clean_shortcut_name("Play"), "Play")
        self.assertEqual(shortcut_sync.clean_shortcut_name("Run Tool.exe"), "Tool")

        # End-to-end sync + watch notification uses cleaned name
        handler = _load_handler_module()
        with tempfile.TemporaryDirectory() as tmp:
            bottle = os.path.join(tmp, "bottle")
            apps_dir = os.path.join(tmp, "apps")
            icons_dir = os.path.join(tmp, "icons")
            lock_path = os.path.join(tmp, "sync.lock")
            desk_dir = os.path.join(bottle, "drive_c", "users", "Public", "Desktop")
            exe_dir = os.path.join(bottle, "drive_c", "Games", "ZeroHour")
            os.makedirs(desk_dir, exist_ok=True)
            os.makedirs(exe_dir, exist_ok=True)
            with open(os.path.join(exe_dir, "zh.exe"), "wb") as f:
                f.write(_build_test_pe_with_icon(png_size=32))
            with open(os.path.join(desk_dir, "Play Generals Zero Hour.lnk"), "wb") as f:
                f.write(_build_test_lnk(local_base_path="C:\\Games\\ZeroHour\\zh.exe"))

            notified = []
            with mock.patch.object(handler, "is_bottle_process_active", return_value=False), \
                 mock.patch.object(
                     handler,
                     "send_app_added_notification",
                     side_effect=lambda name, icon=None: notified.append(name) or True,
                 ):
                rc = handler.run_sync_watch(
                    bottle_dir=bottle,
                    lock_path=lock_path,
                    poll_interval=0.01,
                    grace_seconds=0.02,
                    max_seconds=2.0,
                    applications_dir=apps_dir,
                    icons_dir=icons_dir,
                )
            self.assertEqual(rc, 0)
            self.assertEqual(notified, ["Generals Zero Hour"])
            desktops = [fn for fn in os.listdir(apps_dir) if fn.startswith("sadeem-win-") and fn.endswith(".desktop")]
            self.assertEqual(len(desktops), 1)
            kf_gen = GLib.KeyFile()
            kf_gen.load_from_file(os.path.join(apps_dir, desktops[0]), GLib.KeyFileFlags.NONE)
            self.assertEqual(kf_gen.get_string("Desktop Entry", "Name"), "Generals Zero Hour")

        # Handler desktop entry must have NoDisplay=true, keep MimeType/Exec, and avoid Hidden=true
        handler_desktop = os.path.join(
            REPO_ROOT, "usr/share/applications/sadeem-windows-exe-handler.desktop"
        )
        self.assertTrue(os.path.isfile(handler_desktop))
        with open(handler_desktop, "r", encoding="utf-8") as f:
            raw_desktop = f.read()
        self.assertNotIn("Hidden=true", raw_desktop)

        kf = GLib.KeyFile()
        kf.load_from_file(handler_desktop, GLib.KeyFileFlags.NONE)
        self.assertTrue(kf.get_boolean("Desktop Entry", "NoDisplay"))
        self.assertEqual(kf.get_string("Desktop Entry", "Exec"), "/usr/bin/sadeem-windows-exe-handler %U")
        mimes = kf.get_string("Desktop Entry", "MimeType")
        self.assertIn("application/x-ms-dos-executable", mimes)
        self.assertIn("application/x-msi", mimes)

    def test_atomic_tools_scripts_units_binfmt_spec_and_license(self):
        import py_compile
        for rel in (
            "usr/bin/sadeem-windows-exe-handler",
            "usr/bin/sadeem-pkg-installer",
            "usr/bin/sadeem-uninstaller",
            "usr/share/sadeem-windows/shortcut_sync.py",
        ):
            with tempfile.NamedTemporaryFile(suffix=".pyc") as tmp:
                py_compile.compile(os.path.join(REPO_ROOT, rel), cfile=tmp.name, doraise=True)

        for rel in (
            "usr/bin/sadeem-init-sandbox",
            "usr/bin/sadeem-updater",
            "usr/bin/sadeem-housekeeping",
            "usr/bin/sadeem-flatpak-setup",
            "usr/libexec/sadeem-exe-binfmt-wrapper",
        ):
            p = os.path.join(REPO_ROOT, rel)
            self.assertTrue(os.access(p, os.X_OK), f"Expected executable: {rel}")
            res = subprocess.run(["bash", "-n", p], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)

        for unit_rel in (
            "usr/lib/binfmt.d/sadeem-windows-exe.conf",
            "usr/lib/systemd/system/sadeem-flatpak-setup.service",
            "usr/lib/systemd/system/sadeem-flatpak-setup.timer",
            "usr/lib/systemd/system/timers.target.wants/sadeem-flatpak-setup.timer",
            "usr/lib/systemd/user/sadeem-init-sandbox.service",
            "usr/lib/systemd/user/default.target.wants/sadeem-init-sandbox.service",
            "usr/lib/systemd/user/sadeem-housekeeping.service",
            "usr/lib/systemd/user/sadeem-housekeeping.timer",
            "usr/lib/systemd/user/timers.target.wants/sadeem-housekeeping.timer",
        ):
            self.assertTrue(os.path.exists(os.path.join(REPO_ROOT, unit_rel)), f"Missing {unit_rel}")

        with open(os.path.join(REPO_ROOT, "sadeem-atomic-tools.spec"), "r", encoding="utf-8") as fp:
            spec = fp.read()
        for tok in ("GPL-3.0-or-later", "BuildArch:      noarch", "%license LICENSE", "sadeem-exe-binfmt-wrapper"):
            self.assertIn(tok, spec)
        with open(os.path.join(REPO_ROOT, "LICENSE"), "r", encoding="utf-8") as fp:
            self.assertIn("Version 3, 29 June 2007", fp.read())


class TestWave1SecurityAndCorrectness(unittest.TestCase):
    def _load_script_module(self, name, rel_path):
        full_path = os.path.join(REPO_ROOT, rel_path)
        spec = importlib.util.spec_from_loader(
            name,
            importlib.machinery.SourceFileLoader(name, full_path),
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_flatpak_setup_and_systemd_unit_wave1(self):
        with open(os.path.join(REPO_ROOT, "usr/bin/sadeem-flatpak-setup"), "r", encoding="utf-8") as f:
            script = f.read()
        self.assertNotIn("--talk-name=org.freedesktop.Flatpak", script)
        self.assertNotIn("/etc/skel/.var", script)
        # Ensure FAILED > 0 always exits before touching MARKER
        failed_idx = script.index('if [ "$FAILED" -gt 0 ]')
        marker_idx = script.index('touch "$MARKER"')
        self.assertLess(failed_idx, marker_idx)
        failed_block = script[failed_idx:marker_idx]
        self.assertIn("exit 1", failed_block)

        with open(
            os.path.join(REPO_ROOT, "usr/lib/systemd/system/sadeem-flatpak-setup.service"),
            "r",
            encoding="utf-8",
        ) as f:
            unit = f.read()
        self.assertNotIn("network-online.target", unit)
        self.assertIn("ConditionPathExists=!/var/lib/sadeem/default-flatpaks-installed", unit)
        with open(
            os.path.join(REPO_ROOT, "usr/lib/systemd/system/sadeem-flatpak-setup.timer"),
            "r",
            encoding="utf-8",
        ) as f:
            timer = f.read()
        self.assertIn("OnBootSec=45s", timer)
        self.assertIn("OnUnitActiveSec=15min", timer)

    def test_uninstaller_rpm_qf_gdk_distrobox_and_windows_lnk_exclusion(self):
        import inspect

        import gi
        gi.require_version("GioUnix", "2.0")
        from gi.repository import GioUnix

        mod = self._load_script_module("sadeem_uninstaller_test", "usr/bin/sadeem-uninstaller")
        self.assertTrue(hasattr(mod, "Gdk"))

        with tempfile.TemporaryDirectory() as tmp:
            desk_path = os.path.join(tmp, "foo.desktop")
            with open(desk_path, "w", encoding="utf-8") as f:
                f.write("[Desktop Entry]\nName=Foo\n")

            ostree_json = b'{"deployments":[{"booted":true,"requested-packages":["foo-bar"],"layered-packages":[]}]}'
            with mock.patch.object(GioUnix.DesktopAppInfo, "new", return_value=None), \
                 mock.patch.object(mod.os.path, "exists", return_value=True), \
                 mock.patch.object(mod.subprocess, "check_output", return_value=ostree_json), \
                 mock.patch.object(
                     mod.subprocess,
                     "run",
                     side_effect=[
                         subprocess.CompletedProcess(["flatpak"], 1, stdout="", stderr=""),
                         subprocess.CompletedProcess(["rpm"], 0, stdout="foo\n", stderr=""),
                     ],
                 ):
                _, can_uninst, app_type, *_ = mod.resolve_app_info(desk_path)
                self.assertFalse(can_uninst)
                self.assertNotEqual(app_type, "rpm_ostree_layered")

            with mock.patch.object(GioUnix.DesktopAppInfo, "new", return_value=None), \
                 mock.patch.object(mod.os.path, "exists", return_value=True), \
                 mock.patch.object(mod.subprocess, "check_output", return_value=ostree_json), \
                 mock.patch.object(
                     mod.subprocess,
                     "run",
                     side_effect=[
                         subprocess.CompletedProcess(["flatpak"], 1, stdout="", stderr=""),
                         subprocess.CompletedProcess(["rpm"], 0, stdout="foo-bar\n", stderr=""),
                     ],
                 ) as run_mock:
                _, can_uninst, app_type, *_ = mod.resolve_app_info(desk_path)
                self.assertTrue(can_uninst)
                self.assertEqual(app_type, "rpm_ostree_layered")
                rpm_cmd = run_mock.call_args_list[1].args[0]
                self.assertEqual(rpm_cmd[:4], ["rpm", "-qf", "--qf", "%{NAME}\n"])

        self.assertEqual(
            mod._extract_distrobox_target("distrobox-enter -n sadeem-box -- htop", "sadeem-box-htop.desktop"),
            ("sadeem-box", "htop"),
        )
        with open(os.path.join(REPO_ROOT, "usr/bin/sadeem-uninstaller"), "r", encoding="utf-8") as f:
            src_win = f.read()
        self.assertIn("['distrobox', 'enter', box_name, '--', 'distrobox-export', '--app', exp_app, '--delete']", src_win)
        self.assertNotIn("split('-')[0]", src_win)

        # Windows shortcut deletion + persistent exclusion stops shortcut_sync recreating it
        with tempfile.TemporaryDirectory() as tmp:
            bottle = os.path.join(tmp, "Sadeem-Windows")
            drive_c = os.path.join(bottle, "drive_c")
            app_dir = os.path.join(drive_c, "Games", "App")
            desk_dir = os.path.join(drive_c, "users", "Public", "Desktop")
            apps_dir = os.path.join(tmp, "apps")
            icons_dir = os.path.join(tmp, "icons")
            excluded_file = os.path.join(tmp, "excluded.json")
            os.makedirs(app_dir, exist_ok=True)
            os.makedirs(desk_dir, exist_ok=True)

            exe_path = os.path.join(app_dir, "game.exe")
            with open(exe_path, "wb") as f:
                f.write(b"MZ" + b"\x00" * 64)
            lnk_path = os.path.join(desk_dir, "Game.lnk")
            with open(lnk_path, "wb") as f:
                f.write(_build_test_lnk(local_base_path="C:\\Games\\App\\game.exe"))

            res1 = shortcut_sync.sync_bottle_shortcuts(
                bottle_dir=bottle,
                applications_dir=apps_dir,
                icons_dir=icons_dir,
                run_update_db=False,
                excluded_file=excluded_file,
            )
            self.assertEqual(len(res1["added"]), 1)
            desk_file = res1["added"][0]["desktop_path"]
            meta = mod._parse_desktop_metadata(desk_file)
            self.assertTrue(meta["windows_managed"])
            mod._remove_windows_shortcuts_and_exclude(meta, bottle_dir=bottle, excluded_file=excluded_file)
            self.assertFalse(os.path.exists(lnk_path))

            # Even if Wine recreates the .lnk later, sync skips excluded target
            with open(lnk_path, "wb") as f:
                f.write(_build_test_lnk(local_base_path="C:\\Games\\App\\game.exe"))
            os.remove(desk_file)
            res2 = shortcut_sync.sync_bottle_shortcuts(
                bottle_dir=bottle,
                applications_dir=apps_dir,
                icons_dir=icons_dir,
                run_update_db=False,
                excluded_file=excluded_file,
            )
            self.assertEqual(res2["added"], [])
            self.assertEqual(res2["active"], [])

    def test_exe_handler_cli_position_binfmt_locks_and_log_retention(self):
        import inspect

        handler = _load_handler_module()
        # Internal modes only accepted at argv[0] (OS argv[1])
        self.assertEqual(handler.parse_cli_args(["/tmp/setup.exe", "--sync"])["mode"], "gui")
        self.assertEqual(handler.parse_cli_args(["/tmp/setup.exe", "--sync-watch"])["mode"], "gui")
        self.assertEqual(handler.parse_cli_args(["/tmp/setup.exe", "--launch-installed", "x"])["mode"], "gui")
        self.assertEqual(handler.parse_cli_args(["--sync"])["mode"], "sync")
        self.assertEqual(handler.parse_cli_args(["--sync-watch"])["mode"], "sync-watch")

        gui_src = inspect.getsource(handler._run_gui_app)
        self.assertIn("HANDLES_COMMAND_LINE", gui_src)
        self.assertIn("def do_command_line", gui_src)

        with tempfile.TemporaryDirectory() as rt_dir:
            with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": rt_dir}):
                lp = handler._get_runtime_lock_path("test.lock")
                self.assertEqual(lp, os.path.join(rt_dir, "test.lock"))
        self.assertNotIn("/tmp/sadeem-windows-sync-", inspect.getsource(handler.run_sync_watch))

        # Bottle provisioning serialized by flock
        worker_src = inspect.getsource(handler.create_runner_window_class)
        self.assertIn("sadeem-windows-bottle-", worker_src)
        self.assertIn("fcntl.flock", worker_src)

        # launch_installed_silent keeps log_path while process is still running, deletes on exit
        with tempfile.TemporaryDirectory() as tmp:
            exe = os.path.join(tmp, "app.exe")
            with open(exe, "wb") as f:
                f.write(b"MZ")
            created_logs = []
            orig_mkstemp = handler.tempfile.mkstemp

            def track_mkstemp(*args, **kwargs):
                fd, path = orig_mkstemp(*args, **kwargs)
                created_logs.append(path)
                return fd, path

            proc_alive = mock.MagicMock()
            proc_alive.poll.return_value = None
            with mock.patch.object(handler, "is_bottles_installed", return_value=True), \
                 mock.patch.object(handler, "is_bottle_present", return_value=True), \
                 mock.patch.object(handler.time, "sleep"), \
                 mock.patch.object(handler.tempfile, "mkstemp", side_effect=track_mkstemp), \
                 mock.patch.object(handler.subprocess, "Popen", return_value=proc_alive):
                rc = handler.launch_installed_silent(exe)
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.exists(created_logs[-1]))
            os.remove(created_logs[-1])

        # binfmt wrapper safe under set -u with zero args (mock uid=1000 and host env so CI container doesn't short-circuit)
        with open(os.path.join(REPO_ROOT, "usr/libexec/sadeem-exe-binfmt-wrapper"), "r", encoding="utf-8") as f:
            wrapper_src = f.read()
        self.assertIn("${1:-}", wrapper_src)
        wrapper_test = (
            "id() { echo 1000; }\n"
            + wrapper_src.replace(
                "[ -f /run/.containerenv ] || [ -f /.dockerenv ]",
                "false",
            ).replace(
                "exec /usr/bin/sadeem-windows-exe-handler",
                "echo WRAPPER_OK",
            )
        )
        host_env = {k: v for k, v in os.environ.items() if k not in ("WINEPREFIX", "STEAM_COMPAT_DATA_PATH", "SADEEM_EXE_WRAPPER_ACTIVE")}
        host_env.setdefault("DISPLAY", ":0")
        proc = subprocess.run(["bash", "-u", "-c", wrapper_test], capture_output=True, text=True, env=host_env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("WRAPPER_OK", proc.stdout)

    def test_shortcut_sync_path_containment_and_pe_size_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            bottle = os.path.join(tmp, "bottle")
            drive_c = os.path.join(bottle, "drive_c")
            app_dir = os.path.join(drive_c, "App")
            outside = os.path.join(tmp, "outside.exe")
            inside = os.path.join(app_dir, "inside.exe")
            os.makedirs(app_dir, exist_ok=True)
            with open(outside, "wb") as f:
                f.write(b"MZ")
            with open(inside, "wb") as f:
                f.write(b"MZ")
            escaped_link = os.path.join(app_dir, "escape.exe")
            os.symlink(outside, escaped_link)

            self.assertIsNone(shortcut_sync.resolve_windows_path("Z:\\usr\\bin\\id", bottle))
            self.assertIsNone(shortcut_sync.resolve_windows_path("/etc/passwd", bottle))
            self.assertIsNone(shortcut_sync.resolve_windows_path("C:\\..\\outside.exe", bottle))
            self.assertIsNone(shortcut_sync.resolve_windows_path("C:\\App\\escape.exe", bottle))
            self.assertEqual(
                shortcut_sync.resolve_windows_path("C:\\App\\inside.exe", bottle),
                os.path.realpath(inside),
            )

            huge_pe = os.path.join(tmp, "huge.exe")
            with open(huge_pe, "wb") as f:
                f.truncate(shortcut_sync.MAX_PE_READ_BYTES + 1024)
            self.assertIsNone(shortcut_sync._extract_pe_icon_bytes(huge_pe))

    def test_pkg_installer_init_sandbox_and_no_hardcoded_home(self):
        import inspect

        pkg_mod = self._load_script_module("sadeem_pkg_installer_test", "usr/bin/sadeem-pkg-installer")
        fake_list = "ID | NAME | STATUS | IMAGE\n1234 | my-sadeem-box-2 | Up | fedora\n"
        with mock.patch.object(
            pkg_mod.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["distrobox"], 0, stdout=fake_list, stderr=""),
        ):
            self.assertFalse(pkg_mod._distrobox_container_exists("sadeem-box"))
            self.assertTrue(pkg_mod._distrobox_container_exists("my-sadeem-box-2"))

        src = inspect.getsource(pkg_mod.SadeemPkgInstallerWindow._run_install_thread)
        self.assertEqual(src.count("subprocess.run("), src.count("stdin=subprocess.DEVNULL"))

        # Exact match in sadeem-init-sandbox
        with open(os.path.join(REPO_ROOT, "usr/bin/sadeem-init-sandbox"), "r", encoding="utf-8") as f:
            init_src = f.read()
        self.assertNotIn('| grep -q "sadeem-box"', init_src)
        self.assertIn("sadeem-box", init_src)

        pattern = "[|][[:space:]]*sadeem-box[[:space:]]*([|]|$)"
        self.assertIn(pattern, init_src)
        res_other = subprocess.run(
            ["bash", "-c", f'printf "%s\\n" "abc | sadeem-box-2 | Up" | grep -Eq {pattern!r}'],
            capture_output=True,
        )
        self.assertNotEqual(res_other.returncode, 0)
        res_exact = subprocess.run(
            ["bash", "-c", f'printf "%s\\n" "abc | sadeem-box | Up" | grep -Eq {pattern!r}'],
            capture_output=True,
        )
        self.assertEqual(res_exact.returncode, 0)

        # Ensure no hardcoded developer home path remains in this test file
        with open(__file__, "r", encoding="utf-8") as f:
            self.assertNotIn("/var/home/" + "saifeldin", f.read())


class TestPhase1AuditAtomicToolsFixes(unittest.TestCase):
    """Regression tests verifying Phase 1 audit fixes across sadeem-atomic-tools."""

    def _load_script_module(self, name, rel_path):
        full_path = os.path.join(REPO_ROOT, rel_path)
        spec = importlib.util.spec_from_loader(
            name,
            importlib.machinery.SourceFileLoader(name, full_path),
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_uninstaller_path_containment_file_uri_null_display_and_icon_cleanup(self):
        from urllib.parse import quote
        mod = self._load_script_module("sadeem_uninst_p1", "usr/bin/sadeem-uninstaller")

        with tempfile.TemporaryDirectory() as tmp:
            apps_dir = os.path.join(tmp, ".local", "share", "applications")
            evil_dir = os.path.join(tmp, ".local", "share", "applications_evil")
            icons_dir = os.path.join(tmp, "win_icons")
            outside_icon = os.path.join(tmp, "shared_icon.png")
            os.makedirs(apps_dir, exist_ok=True)
            os.makedirs(evil_dir, exist_ok=True)
            os.makedirs(icons_dir, exist_ok=True)

            valid_desk = os.path.join(apps_dir, "demo.desktop")
            evil_desk = os.path.join(evil_dir, "evil.desktop")
            win_icon = os.path.join(icons_dir, "demo-123.png")
            for p in (valid_desk, evil_desk, win_icon, outside_icon):
                with open(p, "wb") as fp:
                    fp.write(b"x")

            self.assertTrue(mod._is_path_within(valid_desk, apps_dir))
            self.assertFalse(mod._is_path_within(evil_desk, apps_dir))

            # Symlink escape rejected by _is_path_within
            esc_link = os.path.join(apps_dir, "escape.desktop")
            os.symlink(evil_desk, esc_link)
            self.assertFalse(mod._is_path_within(esc_link, apps_dir))

            # file:// URI + system locale (None) + '--' passed to flatpak info
            with open(valid_desk, "w", encoding="utf-8") as fp:
                fp.write("[Desktop Entry]\nName=Demo App\nName[fr]=Appli Demo\nIcon=demo\n")

            seen_cmds = []
            def fake_run(cmd, **_kw):
                seen_cmds.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

            with mock.patch.object(mod.os.path, "expanduser", side_effect=lambda p: p.replace("~", tmp) if "~" in p else p), \
                 mock.patch.object(mod.subprocess, "run", side_effect=fake_run), \
                 mock.patch.object(mod.subprocess, "check_output", side_effect=OSError("no ostree")):
                # Patch GLib.KeyFile.get_locale_string spy
                orig_get_loc = mod.GLib.KeyFile.get_locale_string
                loc_args = []
                def spy_get_loc(kf_self, grp, key, lang_arg):
                    loc_args.append(lang_arg)
                    return orig_get_loc(kf_self, grp, key, lang_arg)
                with mock.patch.object(mod.GLib.KeyFile, "get_locale_string", spy_get_loc):
                    app_id, can_un, app_type, dname, _ico, dpath = mod.resolve_app_info(
                        "file://" + quote(valid_desk)
                    )
            self.assertEqual(app_id, "demo")
            self.assertTrue(can_un)
            self.assertEqual(app_type, "user_app")
            self.assertEqual(loc_args, [None])
            self.assertEqual(seen_cmds[0][:3], ["flatpak", "info", "--"])

            # Null display in SadeemUninstallerWindow does not crash
            with mock.patch.object(mod.Gdk.Display, "get_default", return_value=None):
                win = mod.SadeemUninstallerWindow(None, ("demo", True, "user_app", "Demo", "missing-icon", valid_desk))
                win.destroy()

            # Extracted Windows icon removed on uninstall, outside icon untouched, atomic excluded.json
            excl_file = os.path.join(tmp, "excl", "excluded.json")
            meta_inside = {
                "windows_managed": True,
                "windows_target": os.path.join(tmp, "game.exe"),
                "windows_lnk": "",
                "windows_icon": win_icon,
            }
            with mock.patch.dict(sys.modules, {"shortcut_sync": None}):
                mod._remove_windows_shortcuts_and_exclude(
                    meta_inside, bottle_dir=tmp, excluded_file=excl_file, icons_dir=icons_dir
                )
            self.assertFalse(os.path.exists(win_icon))
            self.assertTrue(os.path.isfile(excl_file))

            # Outside icon must NEVER be deleted
            meta_out = {
                "windows_managed": True,
                "windows_target": os.path.join(tmp, "game2.exe"),
                "windows_lnk": "",
                "windows_icon": outside_icon,
            }
            mod._remove_windows_shortcuts_and_exclude(
                meta_out, bottle_dir=tmp, excluded_file=excl_file, icons_dir=icons_dir
            )
            self.assertTrue(os.path.exists(outside_icon))

    def test_pkg_installer_file_uri_reload_and_close_request_guard(self):
        from urllib.parse import quote
        pkg_mod = self._load_script_module("sadeem_pkg_p1", "usr/bin/sadeem-pkg-installer")

        class _MockCmdLine:
            def __init__(self, args):
                self._args = args

            def get_arguments(self):
                return self._args

        with tempfile.TemporaryDirectory() as tmp:
            p1 = os.path.join(tmp, "pkg_one.rpm")
            p2 = os.path.join(tmp, "pkg_two.deb")
            with open(p1, "wb") as f:
                f.write(b"RPM1")
            with open(p2, "wb") as f:
                f.write(b"DEB2")

            self.assertEqual(pkg_mod._resolve_pkg_arg("file://" + quote(p1)), os.path.abspath(p1))
            self.assertIsNone(pkg_mod._resolve_pkg_arg("   "))

            app = pkg_mod.SadeemPkgInstallerApp()
            app.set_application_id("org.sadeem.PkgTestP1")
            app.set_flags(pkg_mod.Gio.ApplicationFlags.NON_UNIQUE | pkg_mod.Gio.ApplicationFlags.HANDLES_COMMAND_LINE)
            app.register(None)
            try:
                app.do_command_line(_MockCmdLine(["sadeem-pkg-installer", "file://" + quote(p1)]))
                self.assertIsNotNone(app.window)
                self.assertEqual(app.window.pkg_path, os.path.abspath(p1))
                self.assertEqual(app.window.name_label.get_text(), "pkg_one.rpm")

                # Second invocation updates existing window cleanly
                app.do_command_line(_MockCmdLine(["sadeem-pkg-installer", "file://" + quote(p2)]))
                self.assertEqual(app.window.pkg_path, os.path.abspath(p2))
                self.assertEqual(app.window.name_label.get_text(), "pkg_two.deb")

                # Close request blocked while installing, allowed when idle
                self.assertFalse(app.window._on_close_request())
                app.window._is_installing = True
                self.assertTrue(app.window._on_close_request())
                app.window._is_installing = False
            finally:
                if app.window:
                    app.window.destroy()

            # Verify '--' precedes package path in dnf install
            import inspect
            src = inspect.getsource(pkg_mod.SadeemPkgInstallerWindow._run_install_thread)
            self.assertIn('"sudo", "dnf", "install", "-y", "--", abs_pkg_path', src)

    def test_exe_handler_direct_cli_args_blank_decode_and_destroyed_guards(self):
        handler = _load_handler_module()

        self.assertIsNone(handler.decode_target_path(""))
        self.assertIsNone(handler.decode_target_path("   "))
        self.assertIsNone(handler.decode_target_path("file://"))

        # Direct CLI invocation preserves extra flags instead of dropping them
        parsed_direct = handler.parse_cli_args(["/tmp/game.exe", "-windowed", "--res=1080"])
        self.assertEqual(parsed_direct["mode"], "gui")
        self.assertEqual(parsed_direct["target"], os.path.abspath("/tmp/game.exe"))
        self.assertEqual(parsed_direct["args"], "-windowed --res=1080")

        # Destroyed window guards UI idle updates cleanly
        WinCls = handler.create_runner_window_class()
        win = WinCls(app=None, target_path="/tmp/game.exe")
        win._on_destroy(win)
        self.assertTrue(win._destroyed)
        self.assertFalse(win._update_progress_labels(title="X", desc="Y", status="Z"))
        self.assertFalse(win._finish_launch_success())
        self.assertFalse(win.show_error("T", "D"))
        win.destroy()

    def test_shortcut_sync_quoted_windows_paths_and_shell_scripts(self):
        with tempfile.TemporaryDirectory() as tmp:
            bottle = os.path.join(tmp, "bottle")
            app_dir = os.path.join(bottle, "drive_c", "Program Files", "My App")
            os.makedirs(app_dir, exist_ok=True)
            exe_path = os.path.join(app_dir, "app.exe")
            ico_path = os.path.join(app_dir, "icon.ico")
            for p in (exe_path, ico_path):
                with open(p, "wb") as fp:
                    fp.write(b"MZ")

            self.assertEqual(
                shortcut_sync.resolve_windows_path('"C:\\Program Files\\My App\\app.exe"', bottle),
                os.path.realpath(exe_path),
            )
            self.assertEqual(
                shortcut_sync.split_icon_location_spec('"C:\\Program Files\\My App\\icon.ico", -5'),
                ("C:\\Program Files\\My App\\icon.ico", -5),
            )

        with open(os.path.join(REPO_ROOT, "usr/bin/sadeem-init-sandbox"), "r", encoding="utf-8") as f:
            init_src = f.read()
        self.assertIn("command -v distrobox", init_src)
        self.assertNotIn("|| true\n            patch_desktop", init_src)
        self.assertNotIn("misterdownloadmanager", init_src)
        self.assertIn("--nvidia", init_src)

        with open(os.path.join(REPO_ROOT, "usr/bin/sadeem-flatpak-setup"), "r", encoding="utf-8") as f:
            fp_src = f.read()
        self.assertIn("mapfile -t APPS", fp_src)
        self.assertIn("with open(", fp_src)


class TestPhase2AuditAtomicToolsFixes(unittest.TestCase):
    def _load_script_module(self, name, rel_path):
        path = os.path.join(REPO_ROOT, rel_path)
        loader = importlib.machinery.SourceFileLoader(name, path)
        spec = importlib.util.spec_from_loader(name, loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        return mod

    def test_uninstaller_translations_rtl_ellipsize_escape_and_destroyed_guard(self):
        mod = self._load_script_module("sadeem_uninstaller_p2", "usr/bin/sadeem-uninstaller")
        expected_langs = {"en", "ar", "fr", "es", "de", "tr", "ru", "pt", "it", "zh", "hi", "ur", "ms", "id", "fa", "ps", "uz", "tk"}
        self.assertEqual(set(mod.TRANSLATIONS.keys()), expected_langs)

        en_keys = set(mod.TRANSLATIONS["en"].keys())
        for lang_code in expected_langs:
            self.assertEqual(
                set(mod.TRANSLATIONS[lang_code].keys()),
                en_keys,
                f"Translation keys mismatch for locale: {lang_code}",
            )
            for k, v in mod.TRANSLATIONS[lang_code].items():
                self.assertTrue(isinstance(v, str) and len(v.strip()) > 0, f"Empty {lang_code}.{k}")

        with mock.patch.object(mod, "LANG", "ar"), \
             mock.patch.object(mod.Gtk.Widget, "set_default_direction") as dir_mock:
            win = mod.SadeemUninstallerWindow(
                None,
                ("org.example.VeryLongApplicationId", True, "user_app", "Very Long App Title", "application-x-executable", "/tmp/x.desktop"),
            )
            dir_mock.assert_any_call(mod.Gtk.TextDirection.RTL)
            self.assertEqual(win.title_label.get_ellipsize(), mod.Pango.EllipsizeMode.END)
            self.assertEqual(win.id_label.get_ellipsize(), mod.Pango.EllipsizeMode.END)

            # Escape closes only when idle
            with mock.patch.object(win, "close") as close_mock:
                win._is_uninstalling = True
                self.assertFalse(win._on_key_pressed(None, mod.Gdk.KEY_Escape, 0, 0))
                close_mock.assert_not_called()

                win._is_uninstalling = False
                self.assertTrue(win._on_key_pressed(None, mod.Gdk.KEY_Escape, 0, 0))
                close_mock.assert_called_once()

            # Destroy guard in _on_uninstall_finished returns False safely
            win._on_destroy(win)
            self.assertTrue(win._destroyed)
            self.assertFalse(win._on_uninstall_finished(True, ""))
            win.destroy()

    def test_pkg_installer_and_exe_handler_escape_and_pango_ellipsize(self):
        pkg_mod = self._load_script_module("sadeem_pkg_p2", "usr/bin/sadeem-pkg-installer")
        win = pkg_mod.SadeemPkgInstallerWindow(None, pkg_path=None)
        try:
            self.assertEqual(win.name_label.get_ellipsize(), pkg_mod.Pango.EllipsizeMode.END)
            with mock.patch.object(win, "close") as close_mock:
                win._is_installing = True
                self.assertFalse(win._on_key_pressed(None, pkg_mod.Gdk.KEY_Escape, 0, 0))
                close_mock.assert_not_called()

                win._is_installing = False
                self.assertTrue(win._on_key_pressed(None, pkg_mod.Gdk.KEY_Escape, 0, 0))
                close_mock.assert_called_once()
        finally:
            win.destroy()

        handler = _load_handler_module()
        WinCls = handler.create_runner_window_class()
        from gi.repository import Gdk, Pango
        rwin = WinCls(app=None, target_path="/tmp/demo.exe")
        try:
            self.assertEqual(rwin.file_label.get_ellipsize(), Pango.EllipsizeMode.END)
            with mock.patch.object(rwin, "close") as close_mock:
                rwin._is_busy = True
                self.assertFalse(rwin._on_key_pressed(None, Gdk.KEY_Escape, 0, 0))
                close_mock.assert_not_called()

                rwin._is_busy = False
                self.assertTrue(rwin._on_key_pressed(None, Gdk.KEY_Escape, 0, 0))
                close_mock.assert_called_once()
        finally:
            rwin.destroy()

    def test_shortcut_sync_dib_bounds_and_parent_folder_junk(self):
        # Parent directory containing generic keyword ('Support'/'Update') must not discard real app
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = os.path.join(tmp, "drive_c", "Games", "Support")
            os.makedirs(app_dir, exist_ok=True)
            real_exe = os.path.join(app_dir, "MyAwesomeGame.exe")
            uninst_exe = os.path.join(app_dir, "unins000.exe")
            for p in (real_exe, uninst_exe):
                with open(p, "wb") as fp:
                    fp.write(b"MZ")

            self.assertFalse(
                shortcut_sync.is_junk_shortcut({
                    "resolved_target": real_exe,
                    "shortcut_name": "My Awesome Game",
                    "description": "Launch My Awesome Game",
                })
            )
            self.assertTrue(
                shortcut_sync.is_junk_shortcut({
                    "resolved_target": uninst_exe,
                    "shortcut_name": "My Awesome Game",
                    "description": "",
                })
            )
            self.assertTrue(
                shortcut_sync.is_junk_shortcut({
                    "resolved_target": real_exe,
                    "shortcut_name": "Uninstall My Awesome Game",
                    "description": "",
                })
            )

            # RT_ICON fallback rejects zero/invalid DIB dimensions
            def _make_pe_rt_icon_only(dib_w, dib_h):
                dib = bytearray(40)
                struct.pack_into("<IiiHHIIiiII", dib, 0, 40, dib_w, dib_h, 1, 32, 0, 0, 0, 0, 0, 0)
                rsrc_rva = 0x2000
                rsrc_file_off = 0x400
                rsrc = bytearray(0x060)
                struct.pack_into("<IIHHHH", rsrc, 0x000, 0, 0, 0, 0, 0, 1)
                struct.pack_into("<II", rsrc, 0x010, shortcut_sync.RT_ICON, 0x80000000 | 0x020)
                struct.pack_into("<IIHHHH", rsrc, 0x020, 0, 0, 0, 0, 0, 1)
                struct.pack_into("<II", rsrc, 0x030, 1, 0x80000000 | 0x038)
                struct.pack_into("<IIHHHH", rsrc, 0x038, 0, 0, 0, 0, 0, 1)
                struct.pack_into("<II", rsrc, 0x048, 1033, 0x050)
                blob_rva = rsrc_rva + len(rsrc)
                rsrc.extend(dib)
                struct.pack_into("<IIII", rsrc, 0x050, blob_rva, len(dib), 0, 0)

                opt_size = 224
                dd_off_in_opt = 96
                headers = bytearray(rsrc_file_off)
                headers[:2] = b"MZ"
                e_lfanew = 0x80
                struct.pack_into("<I", headers, 60, e_lfanew)
                headers[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
                struct.pack_into("<HHIIIHH", headers, e_lfanew + 4, 0x014C, 1, 0, 0, 0, opt_size, 0x0002)
                opt_off = e_lfanew + 24
                struct.pack_into("<H", headers, opt_off, 0x10B)
                struct.pack_into("<I", headers, opt_off + dd_off_in_opt - 4, 16)
                struct.pack_into("<II", headers, opt_off + dd_off_in_opt + 2 * 8, rsrc_rva, len(rsrc))
                sec_off = opt_off + opt_size
                headers[sec_off : sec_off + 8] = b".rsrc\x00\x00\x00"
                struct.pack_into("<IIIIIIHHI", headers, sec_off + 8, len(rsrc), rsrc_rva, len(rsrc), rsrc_file_off, 0, 0, 0, 0, 0x40000040)
                return bytes(headers + rsrc)

            bad_dib_pe = os.path.join(tmp, "bad_dib.exe")
            good_dib_pe = os.path.join(tmp, "good_dib.exe")
            with open(bad_dib_pe, "wb") as fp:
                fp.write(_make_pe_rt_icon_only(0, 64))
            with open(good_dib_pe, "wb") as fp:
                fp.write(_make_pe_rt_icon_only(32, 64))

            self.assertIsNone(shortcut_sync._extract_pe_icon_bytes(bad_dib_pe))
            self.assertIsNotNone(shortcut_sync._extract_pe_icon_bytes(good_dib_pe))

    def test_launch_installed_silent_cleans_log_on_zero_exit_and_desktop_validate(self):
        handler = _load_handler_module()
        with tempfile.TemporaryDirectory() as tmp:
            exe = os.path.join(tmp, "app.exe")
            with open(exe, "wb") as f:
                f.write(b"MZ")

            created_logs = []
            orig_mkstemp = tempfile.mkstemp

            def track_mkstemp(*args, **kwargs):
                fd, path = orig_mkstemp(dir=tmp, *args, **kwargs)
                created_logs.append(path)
                return fd, path

            proc_done = mock.MagicMock()
            proc_done.poll.return_value = 0

            with mock.patch.object(handler, "is_bottles_installed", return_value=True), \
                 mock.patch.object(handler, "is_bottle_present", return_value=True), \
                 mock.patch.object(handler.time, "sleep"), \
                 mock.patch.object(handler.tempfile, "mkstemp", side_effect=track_mkstemp), \
                 mock.patch.object(handler.subprocess, "Popen", return_value=proc_done):
                rc = handler.launch_installed_silent(exe)

            self.assertEqual(rc, 0)
            self.assertEqual(len(created_logs), 1)
            self.assertFalse(os.path.exists(created_logs[0]))

        import shutil
        validator = shutil.which("desktop-file-validate")
        if validator:
            desktop_dir = os.path.join(REPO_ROOT, "usr/share/applications")
            desktop_files = sorted(
                os.path.join(desktop_dir, fn)
                for fn in os.listdir(desktop_dir)
                if fn.endswith(".desktop")
            )
            self.assertTrue(desktop_files)
            res = subprocess.run([validator, *desktop_files], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual((res.stdout + res.stderr).strip(), "")


class TestPhase3InstallerAndWindowsExperience(unittest.TestCase):
    """Regression tests for RPM/DEB export fixes and out-of-the-box Windows gaming/portable support."""

    def _load_script_module(self, name, rel_path):
        full_path = os.path.join(REPO_ROOT, rel_path)
        spec = importlib.util.spec_from_loader(
            name,
            importlib.machinery.SourceFileLoader(name, full_path),
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_pkg_installer_full_path_export_parsing_visibility_and_i18n(self):
        pkg_mod = self._load_script_module("sadeem_pkg_p3", "usr/bin/sadeem-pkg-installer")

        # 18-language translation key parity
        base_keys = set(pkg_mod.TRANSLATIONS["en"].keys())
        self.assertEqual(
            set(pkg_mod.TRANSLATIONS.keys()),
            {"en", "ar", "fr", "es", "de", "tr", "ru", "pt", "it", "zh", "hi", "ur", "ms", "id", "fa", "ps", "uz", "tk"},
        )
        for lc, mapping in pkg_mod.TRANSLATIONS.items():
            self.assertEqual(set(mapping.keys()), base_keys, f"Missing pkg-installer keys in {lc}")

        # RPM & DEB .desktop metadata parsing
        rpm_out = (
            "/opt/OpenCode/ai.opencode\n"
            "/usr/share/applications/ai.opencode.desktop.desktop\n"
            "/usr/share/applications/opencode-desktop.desktop\n"
            "/usr/share/doc/opencode/readme.desktop\n"
        )
        self.assertEqual(
            pkg_mod._parse_desktop_paths_from_rpm_output(rpm_out),
            {
                "/usr/share/applications/ai.opencode.desktop.desktop",
                "/usr/share/applications/opencode-desktop.desktop",
            },
        )

        deb_out = (
            "drwxr-xr-x root/root 0 2026-12-09 07:51 ./usr/share/applications/\n"
            "-rw-r--r-- root/root 320 2026-12-09 07:51 ./usr/share/applications/freebuff.desktop\n"
            "-rw-r--r-- root/root 100 2026-12-09 07:51 ./opt/freebuff/helper.desktop\n"
        )
        self.assertEqual(
            pkg_mod._parse_desktop_paths_from_deb_output(deb_out),
            {"/usr/share/applications/freebuff.desktop"},
        )

        # Visibility filter
        self.assertTrue(pkg_mod._is_desktop_entry_visible("[Desktop Entry]\nName=OpenCode\nExec=/opt/OpenCode/ai.opencode\n"))
        self.assertFalse(pkg_mod._is_desktop_entry_visible("[Desktop Entry]\nName=Hidden\nNoDisplay=true\n"))
        self.assertFalse(pkg_mod._is_desktop_entry_visible("[Desktop Entry]\nName=Hidden2\nHidden=true\n"))

        # _export_container_desktops passes FULL path to distrobox-export --app & verifies file
        with tempfile.TemporaryDirectory() as tmp_apps:
            seen_cmds = []

            def fake_run(cmd, **_kw):
                seen_cmds.append(list(cmd))
                if "distrobox-export" in cmd:
                    exported_path = os.path.join(tmp_apps, "sadeem-box-ai.opencode.desktop.desktop")
                    with open(exported_path, "w", encoding="utf-8") as f:
                        f.write("[Desktop Entry]\nName=OpenCode (on sadeem-box)\nExec=distrobox-enter sadeem-box\n")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch.object(pkg_mod.subprocess, "run", side_effect=fake_run):
                res = pkg_mod._export_container_desktops(
                    "sadeem-box",
                    ["/usr/share/applications/ai.opencode.desktop.desktop"],
                    host_apps_dir=tmp_apps,
                )

            export_cmds = [c for c in seen_cmds if "distrobox-export" in c]
            self.assertEqual(len(export_cmds), 1)
            self.assertEqual(
                export_cmds[0][-4:],
                ["--export-label", "none", "--app", "/usr/share/applications/ai.opencode.desktop.desktop"],
            )
            exported_file = os.path.join(tmp_apps, "sadeem-box-ai.opencode.desktop.desktop")
            self.assertEqual(res["exported"], [exported_file])
            self.assertEqual(res["failed"], [])
            with open(exported_file, "r", encoding="utf-8") as f:
                self.assertIn("Name=OpenCode\n", f.read())

    def test_shortcut_sync_safe_z_drive_working_dir_and_portable_pinning(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = os.path.join(tmp, "home")
            game_dir = os.path.join(fake_home, "Games", "GTA San Andreas [DODI Repack]")
            ssh_dir = os.path.join(fake_home, ".ssh")
            os.makedirs(game_dir, exist_ok=True)
            os.makedirs(ssh_dir, exist_ok=True)

            gta_exe = os.path.join(game_dir, "gta_sa.exe")
            evil_ssh_exe = os.path.join(ssh_dir, "bad.exe")
            for p in (gta_exe, evil_ssh_exe):
                with open(p, "wb") as f:
                    f.write(b"MZ" + b"\x00" * 64)

            # Safe Z:\ path inside home succeeds; system & .ssh paths rejected
            z_gta = "Z:" + gta_exe.replace("/", "\\")
            z_ssh = "Z:" + evil_ssh_exe.replace("/", "\\")
            self.assertEqual(
                shortcut_sync.resolve_safe_external_windows_path(z_gta, home_dir=fake_home),
                os.path.realpath(gta_exe),
            )
            self.assertIsNone(shortcut_sync.resolve_safe_external_windows_path("Z:\\usr\\bin\\id", home_dir=fake_home))
            self.assertIsNone(shortcut_sync.resolve_safe_external_windows_path(z_ssh, home_dir=fake_home))

            # Friendly display name inference for portable games
            self.assertEqual(shortcut_sync.infer_friendly_exe_name(gta_exe), "GTA San Andreas")

            # Portable pinning creates managed .desktop with Path= working dir and Game; category
            bottle = os.path.join(tmp, "bottle")
            os.makedirs(os.path.join(bottle, "drive_c"), exist_ok=True)
            apps_dir = os.path.join(tmp, "apps")
            icons_dir = os.path.join(tmp, "icons")
            pinned_file = os.path.join(tmp, "pinned.json")
            excl_file = os.path.join(tmp, "excluded.json")

            entry = shortcut_sync.pin_portable_executable(
                target_exe=gta_exe,
                bottle_dir=bottle,
                applications_dir=apps_dir,
                icons_dir=icons_dir,
                pinned_file=pinned_file,
                excluded_file=excl_file,
                run_update_db=False,
            )
            self.assertIsNotNone(entry)
            self.assertEqual(entry["name"], "GTA San Andreas")
            self.assertEqual(entry["category"], "Game;")
            self.assertTrue(shortcut_sync.is_target_in_menu(gta_exe, applications_dir=apps_dir))

            with open(entry["desktop_path"], "r", encoding="utf-8") as f:
                desk_txt = f.read()
            self.assertIn(f"Path={game_dir}", desk_txt)
            self.assertIn("X-Sadeem-Windows-Portable=true", desk_txt)

            # Uninstaller exclusion removes pinned entry cleanly on next sync
            shortcut_sync.add_excluded_shortcut(target_exe=gta_exe, excluded_file=excl_file)
            res_after = shortcut_sync.sync_bottle_shortcuts(
                bottle_dir=bottle,
                applications_dir=apps_dir,
                icons_dir=icons_dir,
                run_update_db=False,
                excluded_file=excl_file,
                pinned_file=pinned_file,
            )
            self.assertEqual(len(res_after["active"]), 0)
            self.assertFalse(os.path.exists(entry["desktop_path"]))

            # Fallback unlinked installer discovery skips uninstallers/redists and picks primary exe
            app_root = os.path.join(bottle, "drive_c", "Program Files (x86)", "Classic Racer")
            os.makedirs(app_root, exist_ok=True)
            with open(os.path.join(app_root, "unins000.exe"), "wb") as f:
                f.write(b"MZ" + b"\x00" * 50000)
            with open(os.path.join(app_root, "vcredist_x64.exe"), "wb") as f:
                f.write(b"MZ" + b"\x00" * 90000)
            racer_exe = os.path.join(app_root, "ClassicRacer.exe")
            with open(racer_exe, "wb") as f:
                f.write(b"MZ" + b"\x00" * 40000)
            self.assertEqual(shortcut_sync.discover_primary_exe_in_dir(app_root), racer_exe)

    def test_exe_handler_cwd_bottle_optimization_and_installer_detection(self):
        handler = _load_handler_module()

        self.assertTrue(handler._looks_like_installer("/home/u/Downloads/setup.exe"))
        self.assertTrue(handler._looks_like_installer("/home/u/Downloads/vcredist_x64.exe"))
        self.assertTrue(handler._looks_like_installer("/home/u/Downloads/app.msi"))
        self.assertFalse(handler._looks_like_installer("/home/u/Games/GTA/gta_sa.exe"))

        with tempfile.TemporaryDirectory() as tmp:
            game_dir = os.path.join(tmp, "GTA")
            os.makedirs(game_dir, exist_ok=True)
            exe = os.path.join(game_dir, "gta_sa.exe")
            with open(exe, "wb") as f:
                f.write(b"MZ")

            # launch_installed_silent sets cwd to executable's directory
            proc = mock.MagicMock()
            proc.poll.return_value = None
            with mock.patch.object(handler, "is_bottles_installed", return_value=True), \
                 mock.patch.object(handler, "is_bottle_present", return_value=True), \
                 mock.patch.object(handler.time, "sleep"), \
                 mock.patch.object(handler.subprocess, "Popen", return_value=proc) as mock_popen:
                rc = handler.launch_installed_silent(exe)
            self.assertEqual(rc, 0)
            self.assertEqual(mock_popen.call_args.kwargs.get("cwd"), game_dir)

            # ensure_bottle_optimized enables DXVK/VKD3D with exact comma-separated --params & marks tuned
            bottle_dir = os.path.join(tmp, "Sadeem-Windows")
            os.makedirs(bottle_dir, exist_ok=True)
            with open(os.path.join(bottle_dir, "bottle.yml"), "w", encoding="utf-8") as f:
                f.write(
                    "DXVK: dxvk-3.1.1\n"
                    "VKD3D: vkd3d-proton-3.1\n"
                    "Parameters:\n"
                    "    dxvk: false\n"
                    "    vkd3d: false\n"
                )
            marker = os.path.join(tmp, "bottle-tuned.json")
            seen = []

            def fake_run(cmd, **_kw):
                seen.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch.object(handler, "_has_vulkan_support", return_value=True), \
                 mock.patch.object(handler.subprocess, "run", side_effect=fake_run):
                ok1 = handler.ensure_bottle_optimized("Sadeem-Windows", bottle_dir, marker_path=marker)
                ok2 = handler.ensure_bottle_optimized("Sadeem-Windows", bottle_dir, marker_path=marker)

            self.assertTrue(ok1)
            self.assertFalse(ok2)  # Idempotent via marker
            self.assertEqual(len(seen), 1)
            self.assertIn("dxvk:true,vkd3d:true,sync:fsync,discrete_gpu:true", seen[0])
            self.assertIn("--dxvk", seen[0])
            self.assertIn("dxvk-3.1.1", seen[0])
            self.assertIn("--vkd3d", seen[0])
            self.assertIn("vkd3d-proton-3.1", seen[0])

            # Missing Bottles shows 1-click Install Windows Engine button
            WinCls = handler.create_runner_window_class()
            win = WinCls(app=None, target_path=exe)
            try:
                with mock.patch.object(handler, "is_bottles_installed", return_value=False):
                    win._start_workflow()
                self.assertTrue(win.btn_install_bottles.get_visible())
            finally:
                win.destroy()

    def test_exe_first_run_requires_confirmation_and_restricts_bottles_filesystem(self):
        handler = _load_handler_module()

        # 1. Bottles overrides must NOT grant --filesystem=host in handler or flatpak-setup
        with open(os.path.join(REPO_ROOT, "usr/bin/sadeem-windows-exe-handler"), "r", encoding="utf-8") as f:
            handler_src = f.read()
        with open(os.path.join(REPO_ROOT, "usr/bin/sadeem-flatpak-setup"), "r", encoding="utf-8") as f:
            fp_setup_src = f.read()
        self.assertNotIn("--filesystem=host", handler_src)
        self.assertNotIn("--filesystem=host", fp_setup_src)
        for flag in (
            "--nofilesystem=host",
            "--filesystem=xdg-download",
            "--filesystem=xdg-desktop",
            "--filesystem=xdg-documents",
            "--filesystem=~/Games:create",
            "--filesystem=xdg-data/applications",
        ):
            self.assertIn(flag, handler_src)
            self.assertIn(flag, fp_setup_src)

        # 2. Opening a new .exe must pause on confirmation page showing filename + full path without auto-running
        with tempfile.TemporaryDirectory() as tmp:
            exe = os.path.join(tmp, "UntrustedSetup.exe")
            with open(exe, "wb") as f:
                f.write(b"MZ" + b"\x00" * 64)
            trust_file = os.path.join(tmp, "trusted-exes.json")

            WinCls = handler.create_runner_window_class()
            with mock.patch.object(handler, "TRUSTED_EXES_PATH", trust_file), \
                 mock.patch.object(handler, "is_bottles_installed", return_value=True), \
                 mock.patch.object(handler.threading, "Thread") as mock_thread:
                win = WinCls(app=None, target_path=exe)
                try:
                    win._start_workflow()
                    mock_thread.assert_not_called()
                    self.assertEqual(win.stack.get_visible_child_name(), "confirm")
                    self.assertIn("UntrustedSetup.exe", win.confirm_file_label.get_text())
                    self.assertIn(exe, win.confirm_path_label.get_text())

                    # Clicking Run confirms, persists fingerprint, switches to progress, and starts worker
                    win._on_confirm_run_clicked(win.btn_confirm_run)
                    self.assertEqual(win.stack.get_visible_child_name(), "progress")
                    mock_thread.assert_called_once()
                    self.assertTrue(handler.is_exe_trusted(exe, trust_path=trust_file))

                    # Modifying the file invalidates trust so it asks again
                    with open(exe, "ab") as f:
                        f.write(b"CHANGED")
                    self.assertFalse(handler.is_exe_trusted(exe, trust_path=trust_file))
                finally:
                    win.destroy()


if __name__ == "__main__":
    unittest.main()
