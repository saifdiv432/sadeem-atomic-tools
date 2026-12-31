# -*- coding: utf-8 -*-
"""Comprehensive 18-language localization parity tests for sadeem-atomic-tools."""

import importlib.machinery
import importlib.util
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent

OFFICIAL_18_LANGS = {
    "en", "ar", "fr", "es", "de", "tr", "ru", "pt", "it", "zh",
    "hi", "ur", "ms", "id", "fa", "ps", "uz", "tk",
}
DESKTOP_NON_EN_LOCALES = [
    "ar", "fr", "es", "de", "tr", "ru", "pt", "it", "zh_CN",
    "hi", "ur", "ms", "id", "fa", "ps", "uz", "tk",
]
REQUIRED_RTL_LANGS = {"ar", "ur", "fa", "ps"}
PLACEHOLDER_RE = re.compile(r"\{[a-zA-Z0-9_]+(?::[^}]*)?\}")


def _load_script(name: str, rel_path: str):
    path = str(REPO_ROOT / rel_path)
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestAtomicTools18LanguageParity(unittest.TestCase):
    def _assert_translation_table(self, table: dict, tool_name: str):
        self.assertEqual(set(table.keys()), OFFICIAL_18_LANGS, f"{tool_name}: language set mismatch")
        en_map = table["en"]
        en_keys = set(en_map.keys())
        self.assertTrue(len(en_keys) > 0)

        for lang in sorted(OFFICIAL_18_LANGS):
            lang_map = table[lang]
            self.assertEqual(set(lang_map.keys()), en_keys, f"{tool_name}[{lang}]: key parity mismatch")
            for k, en_val in en_map.items():
                val = lang_map[k]
                self.assertIsInstance(val, str, f"{tool_name}[{lang}][{k}] must be str")
                self.assertTrue(val.strip(), f"{tool_name}[{lang}][{k}] must be non-empty")
                en_ph = sorted(PLACEHOLDER_RE.findall(en_val))
                val_ph = sorted(PLACEHOLDER_RE.findall(val))
                self.assertEqual(
                    val_ph,
                    en_ph,
                    f"{tool_name}[{lang}][{k}]: placeholder mismatch ({val_ph} != {en_ph})",
                )
                if lang != "en" and len(en_val) > 12:
                    self.assertNotEqual(
                        val.strip(),
                        en_val.strip(),
                        f"{tool_name}[{lang}][{k}] appears untranslated (identical to English)",
                    )

    def _assert_locale_detection_and_rtl(self, mod, tool_name: str):
        self.assertTrue(hasattr(mod, "RTL_LANGS"), f"{tool_name}: missing RTL_LANGS")
        self.assertTrue(
            REQUIRED_RTL_LANGS.issubset(set(mod.RTL_LANGS)),
            f"{tool_name}: RTL_LANGS missing required RTL languages",
        )
        for env_val, expected in (
            ("prs_AF.UTF-8", "fa"),
            ("fa_AF.UTF-8", "fa"),
            ("fa_IR.UTF-8", "fa"),
            ("ps_AF.UTF-8", "ps"),
            ("ur_PK.UTF-8", "ur"),
            ("hi_IN.UTF-8", "hi"),
            ("ms_MY.UTF-8", "ms"),
            ("id_ID.UTF-8", "id"),
            ("uz_UZ.UTF-8", "uz"),
            ("tk_TM.UTF-8", "tk"),
            ("zh_CN.UTF-8", "zh"),
            ("ar_EG.UTF-8", "ar"),
        ):
            clean_env = {"LC_ALL": env_val, "LC_MESSAGES": "", "LANGUAGE": "", "LANG": ""}
            with mock.patch.dict(os.environ, clean_env, clear=False):
                self.assertEqual(
                    mod.get_language(),
                    expected,
                    f"{tool_name}: get_language() for {env_val} returned {mod.get_language()!r}, expected {expected!r}",
                )

    def test_all_four_gui_tools_18_language_parity_and_rtl(self):
        tools = [
            ("sadeem_pkg_i18n", "usr/bin/sadeem-pkg-installer", "TRANSLATIONS"),
            ("sadeem_uninst_i18n", "usr/bin/sadeem-uninstaller", "TRANSLATIONS"),
            ("sadeem_win_i18n", "usr/bin/sadeem-windows-exe-handler", "TRANSLATIONS"),
            ("sadeem_doc_i18n", "usr/bin/sadeem-app-doctor", "STRINGS"),
        ]
        for mod_name, rel_path, attr_name in tools:
            mod = _load_script(mod_name, rel_path)
            self._assert_translation_table(getattr(mod, attr_name), rel_path)
            self._assert_locale_detection_and_rtl(mod, rel_path)

    def test_flatpak_setup_includes_all_18_languages(self):
        src = (REPO_ROOT / "usr/bin/sadeem-flatpak-setup").read_text(encoding="utf-8")
        self.assertNotIn("zh_CN", src, "Flatpak rejects zh_CN; must use bare zh")
        for code in ("ar", "en", "fr", "es", "de", "tr", "ru", "pt", "it", "zh", "hi", "ur", "ms", "id", "fa", "ps", "uz", "tk"):
            self.assertIn(code, src, f"sadeem-flatpak-setup missing language {code}")

    def test_desktop_files_have_all_18_languages_and_validate(self):
        desktop_dir = REPO_ROOT / "usr/share/applications"
        expected_files = [
            "sadeem-pkg-installer.desktop",
            "sadeem-updater.desktop",
            "sadeem-windows-exe-handler.desktop",
        ]
        validator = shutil.which("desktop-file-validate")
        for fname in expected_files:
            fpath = desktop_dir / fname
            self.assertTrue(fpath.is_file(), f"Missing {fname}")
            lines = fpath.read_text(encoding="utf-8").splitlines()
            keys = {ln.split("=", 1)[0].strip(): ln.split("=", 1)[1].strip() for ln in lines if "=" in ln and not ln.strip().startswith("#")}
            for field in ("Name", "GenericName", "Comment"):
                self.assertIn(field, keys, f"{fname}: missing default {field}=")
                self.assertTrue(keys[field], f"{fname}: empty default {field}=")
                for loc in DESKTOP_NON_EN_LOCALES:
                    lkey = f"{field}[{loc}]"
                    self.assertIn(lkey, keys, f"{fname}: missing {lkey}")
                    self.assertTrue(keys[lkey], f"{fname}: empty {lkey}")
            if validator:
                res = subprocess.run([validator, str(fpath)], capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, f"{fname}: {res.stdout}\n{res.stderr}")


if __name__ == "__main__":
    unittest.main()
