"""
Backend i18n helper for OSINT Toolkit.
Supports English ('en'), Hindi ('hi'), and Marathi ('mr').
"""

import json
from pathlib import Path

I18N_DIR = Path(__file__).resolve().parent.parent / "static" / "i18n"

TRANSLATIONS: dict[str, dict] = {}


def load_translations():
    """Load translation dictionaries from JSON files."""
    for lang in ["en", "hi", "mr"]:
        file_path = I18N_DIR / f"{lang}.json"
        if file_path.exists():
            with open(file_path, "r", encoding="utf-8") as f:
                TRANSLATIONS[lang] = json.load(f)
        else:
            TRANSLATIONS[lang] = {}


# Initial load
load_translations()


def get_text(key_path: str, lang: str = "en") -> str:
    """
    Retrieve translated string by dotted key path (e.g. 'disclaimer.title').
    Falls back to English and then to the key itself if missing.
    """
    lang_dict = TRANSLATIONS.get(lang, TRANSLATIONS.get("en", {}))
    keys = key_path.split(".")
    val = lang_dict
    for k in keys:
        if isinstance(val, dict) and k in val:
            val = val[k]
        else:
            # Fallback to English
            en_val = TRANSLATIONS.get("en", {})
            for ek in keys:
                if isinstance(en_val, dict) and ek in en_val:
                    en_val = en_val[ek]
                else:
                    return key_path
            return str(en_val)
    return str(val)
