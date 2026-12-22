"""Pure-Python Latin-to-Cyrillic/Greek confusable homoglyph map and normalizer."""

from __future__ import annotations

import unicodedata

HOMOGLYPHS: dict[str, str] = {
    "a": "\u0430",  # Cyrillic а
    "c": "\u0441",  # Cyrillic с
    "d": "\u0501",  # Cyrillic ԁ
    "e": "\u0435",  # Cyrillic е
    "g": "\u0261",  # Latin script g
    "h": "\u04bb",  # Cyrillic һ
    "i": "\u0456",  # Cyrillic і
    "j": "\u0458",  # Cyrillic ј
    "l": "\u217c",  # Roman numeral l
    "n": "\u0578",  # Armenian n-like
    "o": "\u043e",  # Cyrillic о
    "p": "\u0440",  # Cyrillic р
    "s": "\u0455",  # Cyrillic ѕ
    "v": "\u03bd",  # Greek nu
    "x": "\u0445",  # Cyrillic х
    "y": "\u0443",  # Cyrillic у
    "A": "\u0410",  # Cyrillic А
    "B": "\u0412",  # Cyrillic В
    "C": "\u0421",  # Cyrillic С
    "E": "\u0415",  # Cyrillic Е
    "H": "\u041d",  # Cyrillic Н
    "I": "\u0406",  # Cyrillic І
    "K": "\u041a",  # Cyrillic К
    "M": "\u041c",  # Cyrillic М
    "N": "\u039d",  # Greek Ν
    "O": "\u041e",  # Cyrillic О
    "P": "\u0420",  # Cyrillic Р
    "S": "\u0405",  # Cyrillic Ѕ
    "T": "\u0422",  # Cyrillic Т
    "X": "\u0425",  # Cyrillic Х
    "Y": "\u03a5",  # Greek Υ
    "Z": "\u0396",  # Greek Ζ
}

REVERSE_HOMOGLYPHS: dict[str, str] = {v: k for k, v in HOMOGLYPHS.items()}


def normalize_homoglyphs(text: str) -> str:
    """Normalize confusable homoglyphs and NFKC characters back to canonical ASCII."""
    nfkc = unicodedata.normalize("NFKC", text)
    return "".join(REVERSE_HOMOGLYPHS.get(ch, ch) for ch in nfkc)
