#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sadeem Windows Shortcut & Icon Synchronizer.
Parses Wine/Windows .lnk shortcuts inside the Sadeem-Windows bottle, extracts
application/game icons from .ico or 32/64-bit PE (.exe/.dll) resources in pure Python,
and manages GNOME .desktop entries under ~/.local/share/applications/.
"""

import glob
import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile

from pathlib import Path
from PIL import Image

BOTTLE_NAME = "Sadeem-Windows"
DEFAULT_BOTTLE_DIR = os.path.expanduser(
    f"~/.var/app/com.usebottles.bottles/data/bottles/bottles/{BOTTLE_NAME}"
)
DEFAULT_APPLICATIONS_DIR = os.path.expanduser("~/.local/share/applications")
DEFAULT_ICONS_DIR = os.path.expanduser("~/.local/share/sadeem-windows/icons")
DEFAULT_EXCLUDED_FILE = os.path.expanduser("~/.local/share/sadeem-windows/excluded.json")
DEFAULT_PINNED_FILE = os.path.expanduser("~/.local/share/sadeem-windows/pinned.json")
HANDLER_EXECUTABLE = "/usr/bin/sadeem-windows-exe-handler"
FALLBACK_ICON_NAME = "application-x-ms-dos-executable"
MAX_PE_READ_BYTES = 64 * 1024 * 1024  # 64 MiB safety cap for in-memory PE parsing

LNK_CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F"

# MS-SHLLINK LinkFlags
FLAG_HAS_ID_LIST = 0x00000001
FLAG_HAS_LINK_INFO = 0x00000002
FLAG_HAS_NAME = 0x00000004
FLAG_HAS_RELATIVE_PATH = 0x00000008
FLAG_HAS_WORKING_DIR = 0x00000010
FLAG_HAS_ARGUMENTS = 0x00000020
FLAG_HAS_ICON_LOCATION = 0x00000040
FLAG_IS_UNICODE = 0x00000080

# ExtraData block signatures
SIG_ENV_VAR_DATA = 0xA0000001
SIG_ICON_ENV_DATA = 0xA0000007

# PE resource types
RT_ICON = 3
RT_GROUP_ICON = 14

SUPPORTED_TARGET_EXTS = (".exe", ".bat", ".cmd")
MANAGED_DESKTOP_PREFIX = "sadeem-win-"
MANAGED_KEY = "X-Sadeem-Windows-Managed"
PORTABLE_KEY = "X-Sadeem-Windows-Portable"

JUNK_SUBSTRINGS = (
    "uninstall",
    "unins0",
    "uninst",
    "unwise",
    "readme",
    "changelog",
    "eula",
    "website",
    "homepage",
    "documentation",
    "check for updates",
    "إلغاء التثبيت",
    "إزالة",
)

JUNK_WORD_RE = re.compile(
    r"\b(?:remove|help|manual|license|licence|register|visit|support|faq|docs|update)\b",
    re.IGNORECASE,
)

JUNK_EXECUTABLES = frozenset({
    "unins000.exe",
    "uninstall.exe",
    "uninst.exe",
    "unwise.exe",
    "hh.exe",
    "winhlp32.exe",
})

GAME_HINT_RE = re.compile(
    r"\b(?:game|games|play|launcher|repack|dodi|fitgirl|steam|gog|epic|ubisoft|"
    r"origin|ea|generals|cnc|directx|dx|benchmark|gta|grand\s+theft\s+auto|"
    r"san\s+andreas|vice\s+city|nfs|need\s+for\s+speed|fifa|pes|minecraft|sims|"
    r"age\s+of\s+empires|red\s+alert|call\s+of\s+duty|counter\s+strike|half\s+life|"
    r"portal|skyrim|witcher|cyberpunk|resident\s+evil|assassin|far\s+cry|crysis|"
    r"max\s+payne|mafia|bully|manhunt)\b",
    re.IGNORECASE,
)

SYSTEM_PROGRAM_DIRS = frozenset({
    "common files",
    "internet explorer",
    "windows media player",
    "windows nt",
    "windows mail",
    "windows photo viewer",
    "windows portable devices",
    "windows sidebar",
    "windowsapps",
    "microsoft",
    "microsoft.net",
    "installshield installation information",
    "uninstall information",
    "reference assemblies",
    "msbuild",
    "modloader",
})

GENERIC_EXE_STEMS = frozenset({
    "game",
    "play",
    "start",
    "run",
    "launch",
    "launcher",
    "main",
    "bin",
    "client",
    "app",
    "gta3",
    "gta-vc",
    "gta_vc",
    "gta_sa",
    "gta-sa",
    "gtasa",
    "gtavc",
    "gtaiv",
    "gtav",
    "playgtaiv",
    "playgtav",
    "generals",
    "cnc",
})

SKIP_DISCOVERY_EXE_RE = re.compile(
    r"(?:unins|uninstall|setup|install|redist|vcredist|dxsetup|directx|dotnet|"
    r"crash|report|updater|update|helper|config|settings|register|activate|"
    r"easyanticheat|battleye|ue4prereq|vc_redist|physx|openal)",
    re.IGNORECASE,
)


def _clean_str(val):
    if not val:
        return ""
    return val.replace("\x00", "").strip()


def _strip_outer_quotes(val):
    s = _clean_str(val)
    while len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        s = s[1:-1].strip()
    return s


def _read_c_str(buf, offset, limit, encoding="cp1252"):
    if offset <= 0 or offset >= limit or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset, min(limit, len(buf)))
    if end == -1:
        end = min(limit, len(buf))
    return _clean_str(buf[offset:end].decode(encoding, errors="replace"))


def _read_c_wstr(buf, offset, limit):
    if offset <= 0 or offset >= limit or offset + 1 >= len(buf):
        return ""
    max_end = min(limit, len(buf))
    pos = offset
    while pos + 1 < max_end:
        if buf[pos] == 0 and buf[pos + 1] == 0:
            break
        pos += 2
    return _clean_str(buf[offset:pos].decode("utf-16-le", errors="replace"))


def _join_win_path(base, suffix):
    base = _clean_str(base)
    suffix = _clean_str(suffix)
    if not base:
        return suffix
    if not suffix:
        return base
    return base.rstrip("\\/") + "\\" + suffix.lstrip("\\/")


def _infer_bottle_dir(path):
    """Best-effort bottle root inference from a path inside .../drive_c/..."""
    norm = os.path.abspath(path)
    marker = os.sep + "drive_c" + os.sep
    idx = norm.lower().find(marker)
    if idx != -1:
        return norm[:idx]
    if norm.lower().endswith(os.sep + "drive_c"):
        return norm[: -len(os.sep + "drive_c")]
    return None


def _detect_bottle_user(bottle_dir, hint_path=None):
    """Detect active Windows username folder inside bottle_dir/drive_c/users."""
    drive_c = os.path.join(bottle_dir, "drive_c")
    users_dir = resolve_case_insensitive_path(drive_c, ["users"])
    if hint_path and users_dir:
        try:
            rel = os.path.relpath(os.path.abspath(hint_path), users_dir)
            parts = [p for p in rel.split(os.sep) if p and p != "."]
            if parts and not parts[0].startswith("..") and parts[0].lower() != "public":
                return parts[0]
        except Exception:
            pass

    if users_dir and os.path.isdir(users_dir):
        entries = sorted(
            e for e in os.listdir(users_dir)
            if os.path.isdir(os.path.join(users_dir, e))
        )
        linux_user = os.environ.get("USER", "").lower()
        for e in entries:
            if e.lower() == linux_user and e.lower() != "public":
                return e
        for e in entries:
            if e.lower() not in ("public", "default", "all users"):
                return e

    return os.environ.get("USER", "steamuser") or "steamuser"


def expand_windows_env_vars(win_path, bottle_dir, hint_path=None):
    """Expand common Windows environment variables inside a path string."""
    if not win_path:
        return ""
    user = _detect_bottle_user(bottle_dir, hint_path=hint_path)
    user_profile = f"C:\\users\\{user}"
    env_map = {
        "programfiles": "C:\\Program Files",
        "programfiles(x86)": "C:\\Program Files (x86)",
        "programw6432": "C:\\Program Files",
        "commonprogramfiles": "C:\\Program Files\\Common Files",
        "commonprogramfiles(x86)": "C:\\Program Files (x86)\\Common Files",
        "systemroot": "C:\\Windows",
        "windir": "C:\\Windows",
        "system32": "C:\\Windows\\System32",
        "programdata": "C:\\ProgramData",
        "allusersprofile": "C:\\ProgramData",
        "public": "C:\\users\\Public",
        "userprofile": user_profile,
        "username": user,
        "appdata": f"{user_profile}\\AppData\\Roaming",
        "roamingappdata": f"{user_profile}\\AppData\\Roaming",
        "localappdata": f"{user_profile}\\AppData\\Local",
        "temp": f"{user_profile}\\Temp",
        "tmp": f"{user_profile}\\Temp",
        "homedrive": "C:",
        "systemdrive": "C:",
    }

    def _repl(match):
        key = match.group(1).lower()
        return env_map.get(key, match.group(0))

    return re.sub(r"%([^%]+)%", _repl, win_path)


def resolve_case_insensitive_path(root_dir, parts):
    """Resolve path segments under root_dir matching components case-insensitively."""
    cur = root_dir
    if not os.path.isdir(cur):
        return None

    clean_parts = []
    for p in parts:
        if not p or p == ".":
            continue
        if p == "..":
            if clean_parts and clean_parts[-1] != "..":
                clean_parts.pop()
            else:
                clean_parts.append("..")
            continue
        clean_parts.append(p)

    for idx, seg in enumerate(clean_parts):
        if seg == "..":
            cur = os.path.dirname(os.path.abspath(cur))
            continue
        direct = os.path.join(cur, seg)
        if os.path.exists(direct):
            cur = direct
            continue
        if not os.path.isdir(cur):
            return os.path.join(cur, *clean_parts[idx:])
        try:
            entries = os.listdir(cur)
        except OSError:
            return os.path.join(cur, *clean_parts[idx:])
        seg_low = seg.lower()
        match = next((e for e in entries if e.lower() == seg_low), None)
        if match is not None:
            cur = os.path.join(cur, match)
        else:
            return os.path.join(cur, *clean_parts[idx:])
    return cur


def _ensure_inside_drive_c(candidate_path, drive_c):
    """Return resolved path string iff candidate_path stays within bottle's drive_c, else None."""
    if not candidate_path or not drive_c:
        return None
    try:
        drive_root = Path(drive_c).resolve(strict=False)
        resolved = Path(candidate_path).resolve(strict=False)
        if not resolved.is_relative_to(drive_root):
            return None
        return str(resolved)
    except OSError:
        return None


def resolve_windows_path(win_path, bottle_dir, base_dir=None, hint_path=None):
    """
    Convert a Windows path (drive-letter, %ENV% variable, or relative path)
    to a real Linux path strictly inside bottle_dir/drive_c using case-insensitive resolution.
    Rejects host Linux paths ('/...'), Z:\\ drive paths, and any symlink/traversal escaping drive_c.
    """
    if not win_path or not bottle_dir:
        return None

    cleaned_input = _strip_outer_quotes(win_path)
    expanded = _strip_outer_quotes(expand_windows_env_vars(cleaned_input, bottle_dir, hint_path=hint_path))
    if not expanded:
        return None

    # Reject raw Linux/POSIX root paths and UNC paths
    if expanded.startswith("/") or expanded.startswith("\\\\"):
        return None

    drive_c = os.path.join(bottle_dir, "drive_c")
    if not os.path.isdir(drive_c):
        return None

    # Normalize separators
    unix_like = expanded.replace("\\", "/")
    if unix_like.startswith("/"):
        return None

    # Handle drive prefix (only C:\ inside the bottle's drive_c is permitted; reject Z:\ etc.)
    drive_match = re.match(r"^([a-zA-Z]):[\\/]?(.*)$", unix_like)
    if drive_match:
        drive_letter = drive_match.group(1).lower()
        if drive_letter != "c":
            return None
        rest = drive_match.group(2)
        parts = [p for p in rest.split("/") if p]
        if not parts:
            return _ensure_inside_drive_c(drive_c, drive_c)
        resolved = resolve_case_insensitive_path(drive_c, parts)
        win_low = win_path.lower()
        if (
            (not resolved or not os.path.exists(resolved))
            and parts[0].lower() == "program files"
            and ("%programfiles%" in win_low or "%commonprogramfiles%" in win_low)
        ):
            alt_parts = ["Program Files (x86)"] + parts[1:]
            alt_resolved = resolve_case_insensitive_path(drive_c, alt_parts)
            if alt_resolved and os.path.exists(alt_resolved):
                return _ensure_inside_drive_c(alt_resolved, drive_c)
        return _ensure_inside_drive_c(resolved, drive_c) if resolved else None

    # Relative path (relative to base_dir inside drive_c, or drive_c itself)
    rel_parts = [p for p in unix_like.lstrip("/").split("/") if p]
    if base_dir and os.path.isdir(base_dir) and _ensure_inside_drive_c(base_dir, drive_c):
        resolved = resolve_case_insensitive_path(base_dir, rel_parts)
        safe_resolved = _ensure_inside_drive_c(resolved, drive_c) if resolved else None
        if safe_resolved and os.path.exists(safe_resolved):
            return safe_resolved
    resolved_fallback = resolve_case_insensitive_path(drive_c, rel_parts)
    return _ensure_inside_drive_c(resolved_fallback, drive_c) if resolved_fallback else None


def resolve_safe_external_windows_path(win_path, home_dir=None, extra_allowed_roots=None):
    """
    Safely resolve a Wine Z:\\... path pointing to a user-owned Windows executable
    stored outside drive_c (e.g., ~/Games, ~/Downloads, or removable drives under
    /run/media/<user> or /mnt). Strictly rejects system directories (/usr, /etc, /bin)
    and sensitive dotfiles (~/.ssh, ~/.gnupg, ~/.config).
    """
    if not win_path:
        return None
    cleaned = _strip_outer_quotes(win_path).replace("\\", "/")
    m = re.match(r"^[zZ]:/(.+)$", cleaned)
    if not m:
        return None
    raw_posix = "/" + m.group(1).lstrip("/")
    if "/../" in raw_posix or raw_posix.endswith("/.."):
        return None

    parts = [p for p in raw_posix.split("/") if p]
    resolved_str = resolve_case_insensitive_path("/", parts)
    if not resolved_str or not os.path.isfile(resolved_str):
        return None

    ext = os.path.splitext(resolved_str)[1].lower()
    if ext not in SUPPORTED_TARGET_EXTS:
        return None

    try:
        real_target = Path(resolved_str).resolve(strict=True)
    except OSError:
        return None

    user_home = Path(home_dir or os.path.expanduser("~")).resolve(strict=False)
    user_name = os.environ.get("USER") or user_home.name
    allowed_roots = [user_home, Path("/mnt").resolve(strict=False)]
    if user_name:
        allowed_roots.append(Path("/run/media") / user_name)
    for extra in extra_allowed_roots or ():
        if extra:
            allowed_roots.append(Path(extra).resolve(strict=False))

    # Block sensitive hidden directories directly under $HOME
    blocked_home_dirs = (".ssh", ".gnupg", ".config", ".pki", ".mozilla", ".var")
    if real_target.is_relative_to(user_home):
        rel_parts = real_target.relative_to(user_home).parts
        if rel_parts and rel_parts[0] in blocked_home_dirs:
            return None
        return str(real_target)

    for root in allowed_roots[1:]:
        try:
            if real_target.is_relative_to(root):
                return str(real_target)
        except OSError:
            continue
    return None


def split_icon_location_spec(icon_spec):
    """Split 'C:\\path\\app.exe,-128' or '\"C:\\App\\icon.ico\",0' into clean path and index."""
    spec = _clean_str(icon_spec)
    if not spec:
        return "", None
    m = re.match(r"^(.*),\s*(-?\d+)\s*$", spec)
    if m:
        try:
            return _strip_outer_quotes(m.group(1)), int(m.group(2))
        except ValueError:
            pass
    return _strip_outer_quotes(spec), None


def parse_lnk(lnk_path, bottle_dir=None):
    """
    Pure-Python [MS-SHLLINK] .lnk binary parser.
    Reads 76-byte ShellLinkHeader, LinkFlags, LinkTargetIDList, LinkInfo
    (LocalBasePath / LocalBasePathUnicode), StringData (Name, RelativePath,
    WorkingDir, Arguments, IconLocation), ExtraData env blocks, and IconIndex.
    Returns dict on success or None if invalid/corrupt.
    """
    try:
        with open(lnk_path, "rb") as f:
            data = f.read()
    except OSError:
        return None

    if len(data) < 76:
        return None

    header_size = struct.unpack_from("<I", data, 0)[0]
    clsid = data[4:20]
    if header_size != 0x4C or clsid != LNK_CLSID:
        return None

    link_flags = struct.unpack_from("<I", data, 20)[0]
    icon_index = struct.unpack_from("<i", data, 56)[0]
    show_command = struct.unpack_from("<I", data, 60)[0]

    pos = 76
    total_len = len(data)

    # 1. LinkTargetIDList
    if link_flags & FLAG_HAS_ID_LIST:
        if pos + 2 > total_len:
            return None
        id_list_size = struct.unpack_from("<H", data, pos)[0]
        pos += 2 + id_list_size
        if pos > total_len:
            return None

    # 2. LinkInfo
    local_base_path = ""
    if link_flags & FLAG_HAS_LINK_INFO:
        if pos + 4 > total_len:
            return None
        li_size = struct.unpack_from("<I", data, pos)[0]
        if li_size < 28 or pos + li_size > total_len:
            return None

        li_hdr_size = struct.unpack_from("<I", data, pos + 4)[0]
        li_end = pos + li_size
        lb_off = struct.unpack_from("<I", data, pos + 16)[0]
        cps_off = struct.unpack_from("<I", data, pos + 24)[0]

        base_ansi = _read_c_str(data, pos + lb_off, li_end) if lb_off else ""
        suffix_ansi = _read_c_str(data, pos + cps_off, li_end) if cps_off else ""

        base_uni = ""
        suffix_uni = ""
        if li_hdr_size >= 0x24 and pos + 36 <= li_end:
            lb_uoff = struct.unpack_from("<I", data, pos + 28)[0]
            cps_uoff = struct.unpack_from("<I", data, pos + 32)[0]
            if lb_uoff:
                base_uni = _read_c_wstr(data, pos + lb_uoff, li_end)
            if cps_uoff:
                suffix_uni = _read_c_wstr(data, pos + cps_uoff, li_end)

        chosen_base = base_uni or base_ansi
        chosen_suffix = suffix_uni or suffix_ansi
        local_base_path = _join_win_path(chosen_base, chosen_suffix)
        pos = li_end

    # 3. StringData in mandatory MS-SHLLINK flag order
    is_unicode = bool(link_flags & FLAG_IS_UNICODE)
    string_fields = {}
    for flag_bit, field_name in (
        (FLAG_HAS_NAME, "description"),
        (FLAG_HAS_RELATIVE_PATH, "relative_path"),
        (FLAG_HAS_WORKING_DIR, "working_dir"),
        (FLAG_HAS_ARGUMENTS, "arguments"),
        (FLAG_HAS_ICON_LOCATION, "icon_location"),
    ):
        if link_flags & flag_bit:
            if pos + 2 > total_len:
                break
            count_chars = struct.unpack_from("<H", data, pos)[0]
            pos += 2
            byte_len = count_chars * (2 if is_unicode else 1)
            if pos + byte_len > total_len:
                byte_len = max(0, total_len - pos)
            raw = data[pos : pos + byte_len]
            pos += byte_len
            encoding = "utf-16-le" if is_unicode else "cp1252"
            string_fields[field_name] = _clean_str(raw.decode(encoding, errors="replace"))
        else:
            string_fields[field_name] = ""

    # 4. ExtraData blocks (EnvironmentVariableDataBlock & IconEnvironmentDataBlock)
    env_target = ""
    env_icon = ""
    while pos + 4 <= total_len:
        block_size = struct.unpack_from("<I", data, pos)[0]
        if block_size < 4:
            break
        if pos + block_size > total_len or pos + 8 > total_len:
            break
        block_sig = struct.unpack_from("<I", data, pos + 4)[0]
        if block_sig in (SIG_ENV_VAR_DATA, SIG_ICON_ENV_DATA) and block_size >= 788:
            ansi_val = _read_c_str(data, pos + 8, pos + 268)
            uni_val = _read_c_wstr(data, pos + 268, pos + 788)
            best_val = uni_val or ansi_val
            if block_sig == SIG_ENV_VAR_DATA and not env_target:
                env_target = best_val
            elif block_sig == SIG_ICON_ENV_DATA and not env_icon:
                env_icon = best_val
        pos += block_size

    relative_path = string_fields["relative_path"]
    working_dir = string_fields["working_dir"]
    arguments = string_fields["arguments"]
    description = string_fields["description"]
    icon_loc_raw, inline_idx = split_icon_location_spec(
        string_fields["icon_location"] or env_icon
    )
    if inline_idx is not None:
        icon_index = inline_idx

    # Determine primary Windows target expression
    target_win = local_base_path or env_target
    if not target_win and relative_path:
        if working_dir and not re.match(r"^[a-zA-Z]:", relative_path):
            target_win = _join_win_path(working_dir, relative_path)
        else:
            target_win = relative_path

    # Resolve paths if bottle_dir is known or inferable
    effective_bottle = bottle_dir or _infer_bottle_dir(lnk_path)
    lnk_dir = os.path.dirname(os.path.abspath(lnk_path))

    resolved_working_dir = None
    if effective_bottle and working_dir:
        resolved_working_dir = resolve_windows_path(
            working_dir, effective_bottle, base_dir=lnk_dir, hint_path=lnk_path
        )

    resolved_target = None
    if effective_bottle:
        for candidate in (local_base_path, env_target, target_win):
            if not candidate:
                continue
            cand_res = resolve_windows_path(
                candidate,
                effective_bottle,
                base_dir=lnk_dir,
                hint_path=lnk_path,
            )
            if cand_res and os.path.isfile(cand_res):
                resolved_target = cand_res
                break
            if resolved_target is None and cand_res:
                resolved_target = cand_res

        if (not resolved_target or not os.path.isfile(resolved_target)) and relative_path:
            for base in (lnk_dir, resolved_working_dir):
                if not base:
                    continue
                rel_res = resolve_windows_path(
                    relative_path, effective_bottle, base_dir=base, hint_path=lnk_path
                )
                if rel_res and os.path.isfile(rel_res):
                    resolved_target = rel_res
                    break

        # Safe fallback for Wine Z:\ shortcuts pointing to games in $HOME or mounted media
        if not resolved_target or not os.path.isfile(resolved_target):
            for candidate in (local_base_path, env_target, target_win):
                if not candidate:
                    continue
                ext_res = resolve_safe_external_windows_path(candidate)
                if ext_res and os.path.isfile(ext_res):
                    resolved_target = ext_res
                    if not resolved_working_dir:
                        resolved_working_dir = os.path.dirname(ext_res)
                    break

    resolved_icon = None
    if effective_bottle and icon_loc_raw:
        exe_dir = os.path.dirname(resolved_target) if resolved_target else lnk_dir
        resolved_icon = resolve_windows_path(
            icon_loc_raw, effective_bottle, base_dir=exe_dir, hint_path=lnk_path
        )

    shortcut_name = os.path.splitext(os.path.basename(lnk_path))[0].strip()

    return {
        "lnk_path": lnk_path,
        "shortcut_name": shortcut_name,
        "description": description,
        "link_flags": link_flags,
        "show_command": show_command,
        "target_win": target_win,
        "local_base_path": local_base_path,
        "relative_path": relative_path,
        "working_dir_win": working_dir,
        "arguments": arguments,
        "icon_location_win": icon_loc_raw,
        "icon_index": icon_index,
        "resolved_target": resolved_target,
        "resolved_working_dir": resolved_working_dir,
        "resolved_icon_location": resolved_icon,
    }


def _extract_pe_icon_bytes(pe_path, icon_index=0):
    """
    Pure-Python PE32 / PE32+ resource parser extracting RT_GROUP_ICON + RT_ICON
    into a valid in-memory .ico binary stream. Returns bytes or None.
    """
    try:
        with open(pe_path, "rb") as f:
            st = os.fstat(f.fileno())
            if st.st_size > MAX_PE_READ_BYTES:
                return None
            data = f.read(MAX_PE_READ_BYTES + 1)
            if len(data) > MAX_PE_READ_BYTES:
                return None
    except OSError:
        return None

    size = len(data)
    if size < 64 or data[:2] != b"MZ":
        return None

    e_lfanew = struct.unpack_from("<I", data, 60)[0]
    if e_lfanew + 24 > size or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return None

    num_sections = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    opt_off = e_lfanew + 24
    if opt_off + opt_size > size or opt_size < 96:
        return None

    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x10B:  # PE32
        dd_off = opt_off + 96
    elif magic == 0x20B:  # PE32+ (64-bit)
        dd_off = opt_off + 112
    else:
        return None

    if dd_off + 24 > opt_off + opt_size:
        return None

    num_rva = struct.unpack_from("<I", data, dd_off - 4)[0]
    if num_rva < 3:
        return None

    rsrc_rva, rsrc_sz = struct.unpack_from("<II", data, dd_off + 2 * 8)
    if rsrc_rva == 0 or rsrc_sz == 0:
        return None

    sec_table_off = opt_off + opt_size
    if sec_table_off + num_sections * 40 > size:
        return None

    sections = []
    for i in range(num_sections):
        so = sec_table_off + i * 40
        vsz, va, rsz, ra = struct.unpack_from("<IIII", data, so + 8)
        sections.append((va, vsz, ra, rsz))

    def rva_to_off(rva):
        for va, vsz, ra, rsz in sections:
            span = max(vsz, rsz)
            if va <= rva < va + span:
                off = ra + (rva - va)
                if 0 <= off < size:
                    return off
        return None

    rsrc_base = rva_to_off(rsrc_rva)
    if rsrc_base is None:
        return None

    def read_dir(dir_off):
        if dir_off is None or dir_off + 16 > size:
            return []
        n_named, n_id = struct.unpack_from("<HH", data, dir_off + 12)
        entries = []
        max_entries = min(n_named + n_id, 4096)
        for i in range(max_entries):
            e_off = dir_off + 16 + i * 8
            if e_off + 8 > size:
                break
            name_or_id, off_data = struct.unpack_from("<II", data, e_off)
            entries.append((name_or_id, off_data))
        return entries

    def read_data_blob(entry_off):
        if entry_off < 0 or entry_off + 16 > size:
            return None
        d_rva, d_sz, _, _ = struct.unpack_from("<IIII", data, entry_off)
        d_off = rva_to_off(d_rva)
        if d_off is None or d_sz == 0 or d_off + d_sz > size:
            return None
        return data[d_off : d_off + d_sz]

    def get_lang_blobs(leaf_or_dir_off):
        """Return list of (lang_id, blob_bytes) for a resource node."""
        blobs = []
        if leaf_or_dir_off & 0x80000000:
            sub = rsrc_base + (leaf_or_dir_off & 0x7FFFFFFF)
            for lid, loff in read_dir(sub):
                if loff & 0x80000000:
                    continue
                blob = read_data_blob(rsrc_base + loff)
                if blob:
                    blobs.append((lid & 0xFFFF, blob))
        else:
            blob = read_data_blob(rsrc_base + leaf_or_dir_off)
            if blob:
                blobs.append((0, blob))
        return blobs

    root_entries = read_dir(rsrc_base)
    icon_dir_off = None
    group_dir_off = None
    for tid, toff in root_entries:
        if tid & 0x80000000:
            continue
        if tid == RT_ICON and (toff & 0x80000000):
            icon_dir_off = rsrc_base + (toff & 0x7FFFFFFF)
        elif tid == RT_GROUP_ICON and (toff & 0x80000000):
            group_dir_off = rsrc_base + (toff & 0x7FFFFFFF)

    if icon_dir_off is None:
        return None

    # Map RT_ICON id -> {lang_id: blob}
    rt_icons = {}
    for rid, roff in read_dir(icon_dir_off):
        if rid & 0x80000000:
            continue
        icon_id = rid & 0xFFFF
        blobs = get_lang_blobs(roff)
        if blobs:
            rt_icons[icon_id] = dict(blobs)

    if not rt_icons:
        return None

    def pick_icon_blob(icon_id, preferred_lang):
        lang_map = rt_icons.get(icon_id)
        if not lang_map:
            return None
        if preferred_lang in lang_map:
            return lang_map[preferred_lang]
        return next(iter(lang_map.values()))

    group_blob = None
    group_lang = 0
    if group_dir_off is not None:
        groups = read_dir(group_dir_off)
        if groups:
            chosen = None
            if icon_index is not None and icon_index < 0:
                target_id = -icon_index
                for rid, roff in groups:
                    if not (rid & 0x80000000) and (rid & 0xFFFF) == target_id:
                        chosen = roff
                        break
            if chosen is None:
                idx = icon_index if (icon_index is not None and 0 <= icon_index < len(groups)) else 0
                chosen = groups[idx][1]
            blobs = get_lang_blobs(chosen)
            if blobs:
                group_lang, group_blob = blobs[0]

    ico_entries = []
    if group_blob and len(group_blob) >= 6:
        _, g_type, g_count = struct.unpack_from("<HHH", group_blob, 0)
        if g_type in (1, 2) and g_count > 0:
            for i in range(g_count):
                off = 6 + i * 14
                if off + 14 > len(group_blob):
                    break
                bw, bh, cc, _, planes, bpp, _, nid = struct.unpack_from(
                    "<BBBBHHIH", group_blob, off
                )
                blob = pick_icon_blob(nid, group_lang)
                if not blob:
                    continue
                w = bw or 256
                h = bh or 256
                ico_entries.append((w * h, bpp, bw, bh, cc, planes, bpp, blob))

    # Fallback when RT_GROUP_ICON is missing/broken: wrap the largest RT_ICON
    if not ico_entries:
        best_blob = max(
            (b for lm in rt_icons.values() for b in lm.values()),
            key=len,
            default=None,
        )
        if best_blob:
            if best_blob.startswith(b"\x89PNG\r\n\x1a\n"):
                ico_entries.append((256 * 256, 32, 0, 0, 0, 1, 32, best_blob))
            elif len(best_blob) >= 40:
                dib_w, dib_h = struct.unpack_from("<ii", best_blob, 4)
                dib_bpp = struct.unpack_from("<H", best_blob, 14)[0]
                actual_h = abs(dib_h) // 2
                if dib_w > 0 and actual_h > 0:
                    bw = dib_w if 0 < dib_w < 256 else 0
                    bh = actual_h if 0 < actual_h < 256 else 0
                    ico_entries.append((dib_w * actual_h, dib_bpp, bw, bh, 0, 1, dib_bpp, best_blob))

    if not ico_entries:
        return None

    # Deduplicate by (bw, bh) keeping highest bpp/blob, and put largest resolution first
    best_by_dim = {}
    for item in ico_entries:
        dim = (item[2], item[3])
        prev = best_by_dim.get(dim)
        if prev is None or (item[1], len(item[7])) > (prev[1], len(prev[7])):
            best_by_dim[dim] = item

    ordered = sorted(best_by_dim.values(), key=lambda x: (x[0], x[1], len(x[7])), reverse=True)
    header = bytearray(struct.pack("<HHH", 0, 1, len(ordered)))
    body = bytearray()
    offset = 6 + len(ordered) * 16
    for _, _, bw, bh, cc, planes, bpp, blob in ordered:
        header.extend(
            struct.pack("<BBBBHHII", bw, bh, cc, 0, planes, bpp, len(blob), offset)
        )
        body.extend(blob)
        offset += len(blob)

    return bytes(header + body)


def _save_best_pillow_icon(im, out_png_path):
    """Select the highest-resolution frame from an opened PIL Image and write PNG atomically."""
    chosen = im
    if hasattr(im, "ico") and im.ico:
        try:
            sizes = sorted(
                im.ico.sizes(),
                key=lambda s: (s[0] * s[1], s[0]),
                reverse=True,
            )
            if sizes:
                chosen = im.ico.getimage(sizes[0])
        except Exception:
            chosen = im

    rgba = chosen.convert("RGBA")
    if rgba.width <= 0 or rgba.height <= 0:
        return False

    out_dir = os.path.dirname(os.path.abspath(out_png_path))
    os.makedirs(out_dir, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".icon-", suffix=".png", dir=out_dir)
    os.close(fd)
    try:
        rgba.save(tmp_path, format="PNG")
        if os.path.getsize(tmp_path) <= 0:
            os.remove(tmp_path)
            return False
        os.replace(tmp_path, out_png_path)
        return True
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        return False


def _extract_via_icoutils(pe_path, out_png_path):
    """Fallback extraction via wrestool + icotool if installed on system."""
    wrestool = shutil.which("wrestool")
    icotool = shutil.which("icotool")
    if not wrestool or not icotool or not os.path.isfile(pe_path):
        return False

    with tempfile.TemporaryDirectory(prefix="sadeem-ico-") as tmpdir:
        ico_path = os.path.join(tmpdir, "icon.ico")
        res = subprocess.run(
            [wrestool, "-x", "-t", "14", "-o", ico_path, pe_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        candidates = glob.glob(os.path.join(tmpdir, "*.ico"))
        if res.returncode != 0 or not candidates:
            return False

        # Try Pillow on extracted .ico first, then icotool -> PNGs
        for cand in candidates:
            try:
                with Image.open(cand) as im:
                    if _save_best_pillow_icon(im, out_png_path):
                        return True
            except Exception:
                pass

        subprocess.run(
            [icotool, "-x", "-o", tmpdir, *candidates],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        pngs = glob.glob(os.path.join(tmpdir, "*.png"))
        best_png = None
        best_pixels = -1
        for p in pngs:
            try:
                with Image.open(p) as im:
                    pixels = im.width * im.height
                    if pixels > best_pixels:
                        best_pixels = pixels
                        best_png = p
            except Exception:
                continue
        if best_png:
            with Image.open(best_png) as im:
                return _save_best_pillow_icon(im, out_png_path)
    return False


def _extract_from_single_source(src_path, icon_idx, out_png_path):
    if not src_path or not os.path.isfile(src_path):
        return False

    ext = os.path.splitext(src_path)[1].lower()
    # Direct image / .ico files
    if ext in (".ico", ".png", ".bmp", ".jpg", ".jpeg", ".gif"):
        try:
            with Image.open(src_path) as im:
                if _save_best_pillow_icon(im, out_png_path):
                    return True
        except Exception:
            pass

    # Pure-Python PE resource extraction (.exe / .dll / .ocx / .cpl / unknown)
    ico_bytes = _extract_pe_icon_bytes(src_path, icon_index=icon_idx)
    if ico_bytes:
        try:
            with Image.open(io.BytesIO(ico_bytes)) as im:
                if _save_best_pillow_icon(im, out_png_path):
                    return True
        except Exception:
            pass

    # Secondary Pillow attempt (in case extensionless .ico)
    if ext not in (".exe", ".dll", ".bat", ".cmd"):
        try:
            with Image.open(src_path) as im:
                if _save_best_pillow_icon(im, out_png_path):
                    return True
        except Exception:
            pass

    # Optional external fallback (wrestool + icotool)
    return _extract_via_icoutils(src_path, out_png_path)


def extract_windows_icon(target_exe, icon_loc, icon_idx, out_png_path):
    """
    Extract best icon for a Windows shortcut into out_png_path (RGBA PNG).
    Supports .ico, image files, and PE32/PE32+ (.exe/.dll) resources via pure Python + Pillow,
    with optional wrestool/icotool fallback. Returns True on success, False otherwise.
    """
    idx = 0 if icon_idx is None else icon_idx

    if icon_loc and os.path.isfile(icon_loc):
        if _extract_from_single_source(icon_loc, idx, out_png_path):
            return True

    if target_exe and os.path.isfile(target_exe):
        # If icon_loc differed from target_exe and failed, fallback to primary group 0 on target_exe
        target_idx = idx if (not icon_loc or os.path.abspath(icon_loc) == os.path.abspath(target_exe)) else 0
        if _extract_from_single_source(target_exe, target_idx, out_png_path):
            return True

    return False


def _is_junk_text(text):
    if not text:
        return False
    low = text.lower()
    if any(tok in low for tok in JUNK_SUBSTRINGS):
        return True
    normalized = re.sub(r"[_.\-]+", " ", low)
    if JUNK_WORD_RE.search(normalized):
        return True
    return False


def is_junk_shortcut(parsed):
    """Filter uninstallers, help docs, readmes, web links, and non-executable targets."""
    target = parsed.get("resolved_target") or ""
    if not target or not os.path.isfile(target):
        return True

    ext = os.path.splitext(target)[1].lower()
    if ext not in SUPPORTED_TARGET_EXTS:
        return True

    target_base = os.path.basename(target).lower()
    if target_base in JUNK_EXECUTABLES:
        return True

    args_low = (parsed.get("arguments") or "").lower()
    if target_base == "msiexec.exe" and ("/x" in args_low or "/uninstall" in args_low):
        return True

    for text in (
        parsed.get("shortcut_name"),
        parsed.get("description"),
        target_base,
    ):
        if _is_junk_text(text):
            return True

    return False


def _get_shortcut_roots(bottle_dir):
    """Return deduplicated list of (root_path, is_desktop, recursive) tuples in drive_c."""
    drive_c = os.path.join(bottle_dir, "drive_c")
    if not os.path.isdir(drive_c):
        return []

    search_roots = []
    seen_roots = set()

    def _add_root(path, is_desktop, recursive):
        if not path or not os.path.isdir(path):
            return
        real = os.path.realpath(path)
        if real in seen_roots:
            return
        seen_roots.add(real)
        search_roots.append((path, is_desktop, recursive))

    # Desktop roots
    _add_root(
        resolve_case_insensitive_path(drive_c, ["users", "Public", "Desktop"]),
        is_desktop=True,
        recursive=True,
    )
    users_dir = resolve_case_insensitive_path(drive_c, ["users"])
    if users_dir and os.path.isdir(users_dir):
        for entry in sorted(os.listdir(users_dir)):
            if entry.lower() in ("public", "default", "all users"):
                continue
            udir = os.path.join(users_dir, entry)
            if not os.path.isdir(udir):
                continue
            _add_root(
                resolve_case_insensitive_path(udir, ["Desktop"]),
                is_desktop=True,
                recursive=True,
            )

    # Start Menu roots (recursive)
    _add_root(
        resolve_case_insensitive_path(
            drive_c, ["ProgramData", "Microsoft", "Windows", "Start Menu", "Programs"]
        ),
        is_desktop=False,
        recursive=True,
    )
    if users_dir and os.path.isdir(users_dir):
        for entry in sorted(os.listdir(users_dir)):
            if entry.lower() in ("public", "default", "all users"):
                continue
            udir = os.path.join(users_dir, entry)
            if not os.path.isdir(udir):
                continue
            _add_root(
                resolve_case_insensitive_path(
                    udir, ["AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs"]
                ),
                is_desktop=False,
                recursive=True,
            )
    return search_roots


def find_shortcut_files(bottle_dir):
    """
    Collect candidate .lnk shortcuts across Desktop and Start Menu roots in drive_c.
    Returns list of tuples: (lnk_path, is_desktop).
    """
    search_roots = _get_shortcut_roots(bottle_dir)
    if not search_roots:
        return []

    collected = []
    seen_lnks = set()
    for root_dir, is_desktop, recursive in search_roots:
        if recursive:
            for cur_root, dirs, files in os.walk(root_dir):
                dirs.sort()
                for fn in sorted(files):
                    if fn.lower().endswith(".lnk"):
                        full = os.path.join(cur_root, fn)
                        real = os.path.realpath(full)
                        if real not in seen_lnks:
                            seen_lnks.add(real)
                            collected.append((full, is_desktop))
        else:
            for fn in sorted(os.listdir(root_dir)):
                if fn.lower().endswith(".lnk"):
                    full = os.path.join(root_dir, fn)
                    if os.path.isfile(full):
                        real = os.path.realpath(full)
                        if real not in seen_lnks:
                            seen_lnks.add(real)
                            collected.append((full, is_desktop))

    # Desktop shortcuts sorted before Start Menu for deterministic priority
    collected.sort(key=lambda item: (0 if item[1] else 1, item[0].lower()))
    return collected


def _desktop_exec_quote(arg):
    """Quote a single Exec argument strictly according to the FreeDesktop Desktop Entry Spec."""
    s = str(arg).replace("\n", " ").replace("\r", " ")
    # % must always be doubled in Exec values
    s_escaped_pct = s.replace("%", "%%")
    needs_quotes = (
        not s_escaped_pct
        or any(ch in s_escaped_pct for ch in ' \t"\'\\><~|&;$*?#()`')
    )
    if not needs_quotes:
        return s_escaped_pct
    escaped = (
        s_escaped_pct
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("$", "\\$")
        .replace("`", "\\`")
    )
    return f'"{escaped}"'


def _desktop_string_escape(val):
    """Escape a non-Exec Desktop Entry string value cleanly."""
    return (
        str(val or "")
        .replace("\\", "\\\\")
        .replace("\n", " ")
        .replace("\r", " ")
        .replace("\t", " ")
        .strip()
    )


def _infer_category(entry_name, parsed):
    haystack = " ".join(
        filter(
            None,
            [
                entry_name,
                parsed.get("description", ""),
                parsed.get("resolved_target", ""),
                parsed.get("lnk_path", ""),
            ],
        )
    )
    cleaned = re.sub(r"[_.\-\\/]+", " ", haystack)
    if GAME_HINT_RE.search(cleaned):
        return "Game;"
    return "Utility;"


def _stable_entry_id(target_path, args_norm, bottle_dir):
    try:
        rel_or_abs = os.path.relpath(os.path.realpath(target_path), os.path.realpath(bottle_dir))
    except Exception:
        rel_or_abs = os.path.realpath(target_path)
    key = f"{rel_or_abs.lower()}\0{args_norm}".encode("utf-8", errors="replace")
    return hashlib.sha256(key).hexdigest()[:12]


def clean_shortcut_name(raw_name):
    """
    Strip common Windows installer prefixes ('Play ', 'Launch ', 'Start ', 'Run ')
    and trailing suffixes ('- Shortcut', '.exe') while keeping full words like
    'PlayStation' or standalone words like 'Play' intact.
    """
    s = " ".join(str(raw_name or "").split()).strip()
    if not s:
        return ""

    candidate = re.sub(r"\s*[-–—]?\s*shortcut$", "", s, flags=re.IGNORECASE).strip()
    candidate = re.sub(r"\.exe$", "", candidate, flags=re.IGNORECASE).strip()

    prefix_match = re.match(r"^(?:play|launch|start|run)\s+(.+)$", candidate, flags=re.IGNORECASE)
    if prefix_match and prefix_match.group(1).strip():
        candidate = prefix_match.group(1).strip()

    candidate = " ".join(candidate.split()).strip()
    return candidate or s


def _make_icon_slug(name, stable_id):
    ascii_part = re.sub(r"[^a-zA-Z0-9._-]+", "-", name or "").strip("-").lower()
    if len(ascii_part) > 40:
        ascii_part = ascii_part[:40].rstrip("-")
    if ascii_part:
        return f"{ascii_part}-{stable_id}"
    return f"win-{stable_id}"


def _build_desktop_content(
    name,
    comment,
    target_exe,
    args_norm,
    icon_value,
    category,
    lnk_path=None,
    working_dir=None,
    portable=False,
):
    exec_parts = [
        _desktop_exec_quote(HANDLER_EXECUTABLE),
        "--launch-installed",
        _desktop_exec_quote(target_exe),
    ]
    if args_norm:
        exec_parts.extend(["--args", _desktop_exec_quote(args_norm)])

    effective_wd = working_dir or (os.path.dirname(os.path.abspath(target_exe)) if target_exe else "")

    lines = [
        "[Desktop Entry]",
        "Type=Application",
        f"Name={_desktop_string_escape(name)}",
        f"Comment={_desktop_string_escape(comment or name)}",
        f"Exec={' '.join(exec_parts)}",
    ]
    if effective_wd:
        lines.append(f"Path={_desktop_string_escape(effective_wd)}")
    lines.extend([
        f"Icon={_desktop_string_escape(icon_value or FALLBACK_ICON_NAME)}",
        "Terminal=false",
        "StartupNotify=true",
        f"Categories={category}",
        f"{MANAGED_KEY}=true",
        f"X-Sadeem-Windows-Target={_desktop_string_escape(target_exe)}",
    ])
    if portable:
        lines.append(f"{PORTABLE_KEY}=true")
    if lnk_path:
        lines.append(f"X-Sadeem-Windows-Lnk={_desktop_string_escape(lnk_path)}")
    return "\n".join(lines) + "\n"


def load_excluded_shortcuts(excluded_file=None):
    """Return normalized sets of excluded Windows targets and .lnk paths."""
    path = os.path.abspath(excluded_file or DEFAULT_EXCLUDED_FILE)
    result = {"targets": set(), "lnks": set()}
    if not os.path.isfile(path):
        return result
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            for key in ("targets", "lnks"):
                items = data.get(key) or []
                if isinstance(items, list):
                    for item in items:
                        if isinstance(item, str) and item.strip():
                            result[key].add(item.strip().lower())
    except Exception:
        pass
    return result


def add_excluded_shortcut(target_exe=None, lnk_path=None, excluded_file=None):
    """Persistently record an uninstalled Windows shortcut target or .lnk path so sync skips it."""
    path = os.path.abspath(excluded_file or DEFAULT_EXCLUDED_FILE)
    excluded = load_excluded_shortcuts(path)
    if target_exe:
        excluded["targets"].add(os.path.realpath(target_exe).lower())
        excluded["targets"].add(os.path.abspath(target_exe).lower())
    if lnk_path:
        excluded["lnks"].add(os.path.realpath(lnk_path).lower())
        excluded["lnks"].add(os.path.abspath(lnk_path).lower())
    os.makedirs(os.path.dirname(path), exist_ok=True)
    payload = {
        "targets": sorted(excluded["targets"]),
        "lnks": sorted(excluded["lnks"]),
    }
    fd, tmp_path = tempfile.mkstemp(prefix=".excluded-", suffix=".tmp", dir=os.path.dirname(path))
    os.close(fd)
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        os.replace(tmp_path, path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def remove_excluded_shortcut(target_exe=None, excluded_file=None):
    """Remove a target executable from excluded.json if the user explicitly pins it again."""
    if not target_exe:
        return
    path = os.path.abspath(excluded_file or DEFAULT_EXCLUDED_FILE)
    if not os.path.isfile(path):
        return
    excluded = load_excluded_shortcuts(path)
    rm = {os.path.realpath(target_exe).lower(), os.path.abspath(target_exe).lower()}
    before = len(excluded["targets"])
    excluded["targets"] -= rm
    if len(excluded["targets"]) == before:
        return
    payload = {
        "targets": sorted(excluded["targets"]),
        "lnks": sorted(excluded["lnks"]),
    }
    fd, tmp_path = tempfile.mkstemp(prefix=".excluded-", suffix=".tmp", dir=os.path.dirname(path))
    os.close(fd)
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        os.replace(tmp_path, path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def load_pinned_shortcuts(pinned_file=None):
    """Return list of pinned portable/unlinked Windows executable dicts."""
    path = os.path.abspath(pinned_file or DEFAULT_PINNED_FILE)
    if not os.path.isfile(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        entries = data.get("entries") if isinstance(data, dict) else data
        if not isinstance(entries, list):
            return []
        result = []
        for item in entries:
            if isinstance(item, dict) and isinstance(item.get("target"), str) and item["target"].strip():
                result.append({
                    "target": os.path.abspath(item["target"].strip()),
                    "name": str(item.get("name") or "").strip(),
                    "args": str(item.get("args") or "").strip(),
                })
        return result
    except Exception:
        return []


def _save_pinned_shortcuts(entries, pinned_file=None):
    path = os.path.abspath(pinned_file or DEFAULT_PINNED_FILE)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    payload = {"entries": entries}
    fd, tmp_path = tempfile.mkstemp(prefix=".pinned-", suffix=".tmp", dir=os.path.dirname(path))
    os.close(fd)
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
        os.replace(tmp_path, path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def infer_friendly_exe_name(target_exe):
    """Infer a clean display name for a portable or unlinked Windows executable."""
    abs_path = os.path.abspath(target_exe)
    stem = os.path.splitext(os.path.basename(abs_path))[0].strip()
    parent = os.path.basename(os.path.dirname(abs_path)).strip()

    def _tidy(label):
        s = re.sub(r"\s*[\[\(][^\]\)]*(?:repack|portable|dodi|fitgirl|gog|x64|x86|win64|win32|pc|v\d[\d.]*)[^\]\)]*[\]\)]", "", label, flags=re.IGNORECASE)
        s = re.sub(r"[_\.]+", " ", s)
        s = re.sub(r"\s+", " ", s).strip(" -–—")
        return clean_shortcut_name(s) or s

    parent_low = parent.lower()
    skip_parents = {
        "", "downloads", "التنزيلات", "desktop", "سطح المكتب", "games", "bin",
        "bin64", "win64", "win32", "x64", "x86", "program files", "program files (x86)",
        "drive_c", "system", "release", "shipping",
    }
    if (stem.lower() in GENERIC_EXE_STEMS or len(stem) <= 6) and parent_low not in skip_parents:
        tidy_parent = _tidy(parent)
        if tidy_parent:
            return tidy_parent

    tidy_stem = _tidy(stem)
    return tidy_stem or stem or parent or "Windows App"


def is_target_in_menu(target_exe, applications_dir=None):
    """Return True if a Sadeem-managed .desktop entry already references target_exe."""
    if not target_exe:
        return False
    apps_dir = os.path.abspath(applications_dir or DEFAULT_APPLICATIONS_DIR)
    if not os.path.isdir(apps_dir):
        return False
    want = {os.path.abspath(target_exe).lower(), os.path.realpath(target_exe).lower()}
    for fname in os.listdir(apps_dir):
        if not (fname.startswith(MANAGED_DESKTOP_PREFIX) and fname.endswith(".desktop")):
            continue
        fpath = os.path.join(apps_dir, fname)
        try:
            with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if line.startswith("X-Sadeem-Windows-Target="):
                        val = line.split("=", 1)[1].strip()
                        if val.lower() in want or os.path.realpath(val).lower() in want:
                            return True
        except OSError:
            continue
    return False


def pin_portable_executable(
    target_exe,
    name=None,
    exec_args="",
    bottle_dir=DEFAULT_BOTTLE_DIR,
    applications_dir=None,
    icons_dir=None,
    pinned_file=None,
    excluded_file=None,
    run_update_db=True,
    force=False,
):
    """
    Pin a portable or unlinked Windows executable into pinned.json and sync its
    .desktop entry + extracted icon immediately. Returns the synced entry dict or None.
    """
    if not target_exe or not os.path.isfile(target_exe):
        return None
    abs_target = os.path.abspath(target_exe)
    if os.path.splitext(abs_target)[1].lower() not in SUPPORTED_TARGET_EXTS:
        return None

    if force:
        remove_excluded_shortcut(abs_target, excluded_file=excluded_file)
    else:
        excluded = load_excluded_shortcuts(excluded_file)
        if os.path.realpath(abs_target).lower() in excluded["targets"] or abs_target.lower() in excluded["targets"]:
            return None

    args_norm = " ".join((exec_args or "").split())
    display_name = (name or "").strip() or infer_friendly_exe_name(abs_target)

    entries = load_pinned_shortcuts(pinned_file)
    target_real = os.path.realpath(abs_target).lower()
    updated_existing = False
    for item in entries:
        if os.path.realpath(item["target"]).lower() == target_real and " ".join(item.get("args", "").split()) == args_norm:
            item["target"] = abs_target
            if name:
                item["name"] = display_name
            updated_existing = True
            break
    if not updated_existing:
        entries.append({"target": abs_target, "name": display_name, "args": args_norm})
    _save_pinned_shortcuts(entries, pinned_file=pinned_file)

    res = sync_bottle_shortcuts(
        bottle_dir=bottle_dir,
        applications_dir=applications_dir,
        icons_dir=icons_dir,
        run_update_db=run_update_db,
        excluded_file=excluded_file,
        pinned_file=pinned_file,
    )
    for item in res["active"]:
        if os.path.realpath(item["target"]).lower() == target_real and item.get("args", "") == args_norm:
            return item
    return None


def list_install_root_dirs(bottle_dir=DEFAULT_BOTTLE_DIR):
    """Return set of real paths of immediate app directories under Program Files / Games."""
    drive_c = os.path.join(bottle_dir, "drive_c")
    if not os.path.isdir(drive_c):
        return set()
    found = set()
    for rel in (["Program Files"], ["Program Files (x86)"], ["Games"]):
        root = resolve_case_insensitive_path(drive_c, rel)
        if not root or not os.path.isdir(root):
            continue
        try:
            for entry in os.listdir(root):
                if entry.lower() in SYSTEM_PROGRAM_DIRS:
                    continue
                full = os.path.join(root, entry)
                if os.path.isdir(full):
                    found.add(os.path.realpath(full))
        except OSError:
            continue
    return found


def discover_primary_exe_in_dir(app_dir):
    """
    Heuristically find the primary user-launchable .exe inside a newly installed
    Windows application/game directory when the installer created no .lnk shortcut.
    """
    if not app_dir or not os.path.isdir(app_dir):
        return None
    folder_norm = re.sub(r"[^a-z0-9]+", "", os.path.basename(app_dir).lower())
    candidates = []
    base_depth = app_dir.rstrip(os.sep).count(os.sep)

    for cur_root, dirs, files in os.walk(app_dir):
        depth = cur_root.rstrip(os.sep).count(os.sep) - base_depth
        if depth > 2:
            dirs[:] = []
            continue
        dirs[:] = [
            d for d in sorted(dirs)
            if d.lower() not in ("redist", "_commonredist", "directx", "vcredist", "support", "docs", "unins")
        ]
        for fn in sorted(files):
            if not fn.lower().endswith(".exe"):
                continue
            low = fn.lower()
            if low in JUNK_EXECUTABLES or SKIP_DISCOVERY_EXE_RE.search(low):
                continue
            full = os.path.join(cur_root, fn)
            try:
                sz = os.path.getsize(full)
            except OSError:
                continue
            if sz < 16 * 1024:
                continue
            stem_norm = re.sub(r"[^a-z0-9]+", "", os.path.splitext(low)[0])
            name_match = 1 if (folder_norm and (stem_norm in folder_norm or folder_norm in stem_norm)) else 0
            # Prefer shallower depth, matching folder name, then larger binary size
            candidates.append((name_match, -depth, sz, full))

    if not candidates:
        return None
    candidates.sort(reverse=True)
    return candidates[0][3]


def _is_managed_desktop_file(desktop_path):
    try:
        with open(desktop_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.strip() == f"{MANAGED_KEY}=true":
                    return True
    except OSError:
        return False
    return False


def sync_bottle_shortcuts(
    bottle_dir=DEFAULT_BOTTLE_DIR,
    applications_dir=None,
    icons_dir=None,
    run_update_db=True,
    excluded_file=None,
    pinned_file=None,
):
    """
    Scan Windows shortcuts inside bottle_dir (plus pinned portable executables),
    extract icons, create/update managed .desktop files in applications_dir,
    remove stale managed entries, and update the desktop database when changes occur.

    Returns dict: {"added": [...], "updated": [...], "removed": [...], "active": [...]}.
    """
    apps_dir = os.path.abspath(applications_dir or DEFAULT_APPLICATIONS_DIR)
    ico_dir = os.path.abspath(icons_dir or DEFAULT_ICONS_DIR)
    os.makedirs(apps_dir, exist_ok=True)
    os.makedirs(ico_dir, exist_ok=True)
    excluded = load_excluded_shortcuts(excluded_file)

    dedup = {}  # (real_target_lower, args_norm) -> candidate record
    preserved_unmounted_desktops = set()
    if bottle_dir and os.path.isdir(os.path.join(bottle_dir, "drive_c")):
        for lnk_path, is_desktop in find_shortcut_files(bottle_dir):
            lnk_real = os.path.realpath(lnk_path).lower()
            lnk_abs = os.path.abspath(lnk_path).lower()
            if lnk_real in excluded["lnks"] or lnk_abs in excluded["lnks"]:
                continue
            parsed = parse_lnk(lnk_path, bottle_dir=bottle_dir)
            if not parsed or is_junk_shortcut(parsed):
                continue

            resolved_target = os.path.abspath(parsed["resolved_target"])
            target_real = os.path.realpath(resolved_target).lower()
            if target_real in excluded["targets"] or resolved_target.lower() in excluded["targets"]:
                continue
            args_norm = " ".join((parsed.get("arguments") or "").split())
            dedup_key = (os.path.realpath(resolved_target).lower(), args_norm)

            existing = dedup.get(dedup_key)
            if existing is None or (is_desktop and not existing["is_desktop"]):
                dedup[dedup_key] = {
                    "parsed": parsed,
                    "is_desktop": is_desktop,
                    "target_exe": resolved_target,
                    "args_norm": args_norm,
                    "portable": False,
                }

    # Include user-pinned portable or unlinked Windows executables
    for pinned in load_pinned_shortcuts(pinned_file):
        target_exe = pinned["target"]
        args_norm = " ".join((pinned.get("args") or "").split())
        target_real = os.path.realpath(target_exe).lower()
        if target_real in excluded["targets"] or target_exe.lower() in excluded["targets"]:
            continue
        if not os.path.isfile(target_exe):
            # If on removable media (/run/media or /mnt) and temporarily unmounted, keep existing shortcut
            if target_exe.startswith(("/run/media/", "/mnt/")):
                stable_id = _stable_entry_id(target_exe, args_norm, bottle_dir or "")
                preserved_unmounted_desktops.add(f"{MANAGED_DESKTOP_PREFIX}{stable_id}.desktop")
            continue
        dedup_key = (target_real, args_norm)
        if dedup_key not in dedup:
            display_name = pinned.get("name") or infer_friendly_exe_name(target_exe)
            dedup[dedup_key] = {
                "parsed": {
                    "shortcut_name": display_name,
                    "description": display_name,
                    "resolved_target": target_exe,
                    "resolved_working_dir": os.path.dirname(target_exe),
                    "resolved_icon_location": target_exe,
                    "icon_index": 0,
                    "lnk_path": None,
                },
                "is_desktop": False,
                "target_exe": target_exe,
                "args_norm": args_norm,
                "portable": True,
            }

    added = []
    updated = []
    active = []
    expected_desktop_names = set(preserved_unmounted_desktops)
    used_icons = set()
    changed = False

    for item in dedup.values():
        parsed = item["parsed"]
        target_exe = item["target_exe"]
        args_norm = item["args_norm"]
        raw_name = parsed["shortcut_name"] or os.path.splitext(os.path.basename(target_exe))[0]
        name = clean_shortcut_name(raw_name) or raw_name
        comment = parsed.get("description") or name
        stable_id = _stable_entry_id(target_exe, args_norm, bottle_dir)

        desktop_filename = f"{MANAGED_DESKTOP_PREFIX}{stable_id}.desktop"
        desktop_path = os.path.join(apps_dir, desktop_filename)
        expected_desktop_names.add(desktop_filename)

        icon_slug = _make_icon_slug(name, stable_id)
        out_png_path = os.path.join(ico_dir, f"{icon_slug}.png")

        extracted_ok = extract_windows_icon(
            target_exe=target_exe,
            icon_loc=parsed.get("resolved_icon_location"),
            icon_idx=parsed.get("icon_index", 0),
            out_png_path=out_png_path,
        )
        if extracted_ok and os.path.isfile(out_png_path):
            icon_value = out_png_path
            used_icons.add(os.path.abspath(out_png_path))
        else:
            icon_value = FALLBACK_ICON_NAME

        category = _infer_category(name, parsed)
        content = _build_desktop_content(
            name=name,
            comment=comment,
            target_exe=target_exe,
            args_norm=args_norm,
            icon_value=icon_value,
            category=category,
            lnk_path=parsed.get("lnk_path"),
            working_dir=parsed.get("resolved_working_dir") or os.path.dirname(target_exe),
            portable=bool(item.get("portable")),
        )

        existed_before = os.path.isfile(desktop_path)
        prev_content = None
        if existed_before:
            try:
                with open(desktop_path, "r", encoding="utf-8", errors="replace") as f:
                    prev_content = f.read()
            except OSError:
                prev_content = None

        if prev_content != content:
            fd, tmp_desktop = tempfile.mkstemp(prefix=".desktop-", suffix=".tmp", dir=apps_dir)
            os.close(fd)
            try:
                with open(tmp_desktop, "w", encoding="utf-8") as f:
                    f.write(content)
                os.chmod(tmp_desktop, 0o644)
                os.replace(tmp_desktop, desktop_path)
                changed = True
            except Exception:
                if os.path.exists(tmp_desktop):
                    try:
                        os.remove(tmp_desktop)
                    except OSError:
                        pass
                raise

        entry_info = {
            "name": name,
            "desktop_path": desktop_path,
            "icon": icon_value,
            "target": target_exe,
            "args": args_norm,
            "category": category,
        }
        active.append(entry_info)
        if not existed_before:
            added.append(entry_info)
        elif prev_content != content:
            updated.append(entry_info)

    # Clean stale Sadeem-managed desktop entries only
    removed = []
    for fname in sorted(os.listdir(apps_dir)):
        if not (fname.startswith(MANAGED_DESKTOP_PREFIX) and fname.endswith(".desktop")):
            continue
        if fname in expected_desktop_names:
            continue
        fpath = os.path.join(apps_dir, fname)
        if os.path.isfile(fpath) and _is_managed_desktop_file(fpath):
            try:
                os.remove(fpath)
                removed.append(fpath)
                changed = True
            except OSError:
                pass

    # Clean orphaned extracted icons
    for iname in sorted(os.listdir(ico_dir)):
        if not iname.lower().endswith(".png"):
            continue
        ipath = os.path.abspath(os.path.join(ico_dir, iname))
        if ipath not in used_icons and os.path.isfile(ipath):
            try:
                os.remove(ipath)
            except OSError:
                pass

    if changed and run_update_db:
        updater = shutil.which("update-desktop-database")
        if updater:
            try:
                subprocess.run(
                    [updater, apps_dir],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                    check=False,
                )
            except Exception:
                pass

    return {
        "added": added,
        "updated": updated,
        "removed": removed,
        "active": active,
    }


def get_shortcuts_fingerprint(bottle_dir=DEFAULT_BOTTLE_DIR):
    """Return an immutable snapshot of shortcut files and mtimes/sizes for change polling."""
    if not bottle_dir or not os.path.isdir(os.path.join(bottle_dir, "drive_c")):
        return ()
    entries = []
    for lnk_path, _ in find_shortcut_files(bottle_dir):
        try:
            st = os.stat(lnk_path)
            entries.append((lnk_path, st.st_mtime_ns, st.st_size))
        except OSError:
            entries.append((lnk_path, -1, -1))
    return tuple(entries)

