#!/usr/bin/env python3
"""Writes src/layouts.c from the X keyboard database (xkeyboard-config) of the
machine it runs on, through libxkbcommon. Run by hand when a layout is added:

    python3 tools/layouts.py > src/layouts.c
"""
import ctypes
import ctypes.util
import unicodedata

# id, XKB layout, variant, label, name
LAYOUTS = [
    ("us", "us", "", "EN", "English (US)"),
    ("us:intl", "us", "intl", "EN", "English (US, dead keys)"),
    ("us:dvorak", "us", "dvorak", "EN", "English (Dvorak)"),
    ("us:colemak", "us", "colemak", "EN", "English (Colemak)"),
    ("gb", "gb", "", "GB", "English (UK)"),
    ("ua", "ua", "", "UA", "Ukrainian"),
    ("ru", "ru", "", "RU", "Russian"),
    ("by", "by", "", "BY", "Belarusian"),
    ("bg", "bg", "", "BG", "Bulgarian"),
    ("bg:phonetic", "bg", "phonetic", "BG", "Bulgarian (phonetic)"),
    ("rs", "rs", "", "RS", "Serbian"),
    ("rs:latin", "rs", "latin", "RS", "Serbian (Latin)"),
    ("mk", "mk", "", "MK", "Macedonian"),
    ("kz", "kz", "", "KZ", "Kazakh"),
    ("ge", "ge", "", "GE", "Georgian"),
    ("am", "am", "", "AM", "Armenian"),
    ("gr", "gr", "", "GR", "Greek"),
    ("de", "de", "", "DE", "German"),
    ("de:nodeadkeys", "de", "nodeadkeys", "DE", "German (no dead keys)"),
    ("ch", "ch", "", "CH", "German (Switzerland)"),
    ("ch:fr", "ch", "fr", "CH", "French (Switzerland)"),
    ("fr", "fr", "", "FR", "French"),
    ("be", "be", "", "BE", "Belgian"),
    ("ca", "ca", "", "CA", "French (Canada)"),
    ("es", "es", "", "ES", "Spanish"),
    ("latam", "latam", "", "LA", "Spanish (Latin America)"),
    ("pt", "pt", "", "PT", "Portuguese"),
    ("br", "br", "", "BR", "Portuguese (Brazil)"),
    ("it", "it", "", "IT", "Italian"),
    ("pl", "pl", "", "PL", "Polish"),
    ("cz", "cz", "", "CZ", "Czech"),
    ("sk", "sk", "", "SK", "Slovak"),
    ("hu", "hu", "", "HU", "Hungarian"),
    ("ro", "ro", "", "RO", "Romanian"),
    ("hr", "hr", "", "HR", "Croatian"),
    ("si", "si", "", "SI", "Slovenian"),
    ("dk", "dk", "", "DK", "Danish"),
    ("no", "no", "", "NO", "Norwegian"),
    ("se", "se", "", "SE", "Swedish"),
    ("fi", "fi", "", "FI", "Finnish"),
    ("is", "is", "", "IS", "Icelandic"),
    ("ee", "ee", "", "EE", "Estonian"),
    ("lv", "lv", "", "LV", "Latvian"),
    ("lt", "lt", "", "LT", "Lithuanian"),
    ("tr", "tr", "", "TR", "Turkish"),
]

# HID usage (page 7) of every key that types a character -> evdev code.
KEYS = dict(zip(range(0x04, 0x28), [30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50, 49, 24, 25, 16, 19, 31, 20,
                                    22, 47, 17, 45, 21, 44, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]))
KEYS |= {0x2C: 57, 0x2D: 12, 0x2E: 13, 0x2F: 26, 0x30: 27, 0x31: 43, 0x32: 43, 0x33: 39, 0x34: 40, 0x35: 41,
         0x36: 51, 0x37: 52, 0x38: 53, 0x64: 86, 0x87: 89}
KP_DECIMAL, RIGHT_ALT = 83, 100
FIRST, LAST, EXTRA = 0x04, 0x38, (0x64, 0x87)

# Dead keys as the combining mark they add; and what the mark is alone.
DEAD = {0xFE50: 0x300, 0xFE51: 0x301, 0xFE52: 0x302, 0xFE53: 0x303, 0xFE54: 0x304, 0xFE55: 0x306, 0xFE56: 0x307,
        0xFE57: 0x308, 0xFE58: 0x30A, 0xFE59: 0x30B, 0xFE5A: 0x30C, 0xFE5B: 0x327, 0xFE5C: 0x328, 0xFE5D: 0x345,
        0xFE60: 0x323, 0xFE61: 0x309, 0xFE62: 0x31B, 0xFE63: 0x338, 0xFE6E: 0x326, 0xFE64: 0x313, 0xFE65: 0x314,
        0xFE66: 0x30F, 0xFE6D: 0x311}
ALONE = {0x300: "`", 0x301: "´", 0x302: "^", 0x303: "~", 0x304: "¯", 0x306: "˘", 0x307: "˙", 0x308: "¨", 0x30A: "°",
         0x30B: "˝", 0x30C: "ˇ", 0x327: "¸", 0x328: "˛", 0x345: "ͺ", 0x338: "/"}
# The stroke has no composition in Unicode.
STROKE = {"d": "đ", "D": "Đ", "h": "ħ", "H": "Ħ", "l": "ł", "L": "Ł", "o": "ø", "O": "Ø", "t": "ŧ", "T": "Ŧ",
          "b": "ƀ", "B": "Ƀ", "g": "ǥ", "G": "Ǥ", "i": "ɨ", "I": "Ɨ", "z": "ƶ", "Z": "Ƶ"}

xkb = ctypes.CDLL(ctypes.util.find_library("xkbcommon"))
P, U = ctypes.c_void_p, ctypes.c_uint32


class Names(ctypes.Structure):
    _fields_ = [(n, ctypes.c_char_p) for n in ("rules", "model", "layout", "variant", "options")]


def fn(name, result, *args):
    f = getattr(xkb, name)
    f.restype, f.argtypes = result, args
    return f


context_new = fn("xkb_context_new", P, ctypes.c_int)
keymap_new = fn("xkb_keymap_new_from_names", P, P, ctypes.POINTER(Names), ctypes.c_int)
state_new = fn("xkb_state_new", P, P)
update_mask = fn("xkb_state_update_mask", ctypes.c_int, P, U, U, U, U, U, U)
one_sym = fn("xkb_state_key_get_one_sym", U, P, U)
to_char = fn("xkb_keysym_to_utf32", U, U)
SHIFT, NUM, LEVEL3 = 1 << 0, 1 << 4, 1 << 7

context = context_new(0)


def character(state, evdev, mods, locked=0):
    update_mask(state, mods, 0, locked, 0, 0, 0)
    sym = one_sym(state, evdev + 8)
    if sym in DEAD:
        return DEAD[sym]
    c = to_char(sym)
    return c if 0x20 <= c <= 0xFFFF and c != 0x7F and not 0x300 <= c < 0x370 else 0


def show(c):
    return f"0x{c:04X}" if c else "0"


print("""/* Keyboard layouts. Made by tools/layouts.py from xkeyboard-config (MIT/X11):
 * change the script's list and run it again. */
#include "layouts.h"
""")
print("const struct nk_layout nk_layouts[] = {")
for ident, layout, variant, label, name in LAYOUTS:
    names = Names(b"evdev", b"pc105", layout.encode(), variant.encode(), b"")
    keymap = keymap_new(context, ctypes.byref(names), 0)
    assert keymap, ident
    state = state_new(keymap)
    rows = {k: [character(state, KEYS[k], m) for m in (0, SHIFT, LEVEL3, LEVEL3 | SHIFT)] if k in KEYS else [0] * 4
            for k in [*range(FIRST, LAST + 1), *EXTRA]}
    for r in rows.values():  # no third level: AltGr changes nothing there
        if r[2:] == r[:2]:
            r[2:] = [0, 0]
    update_mask(state, 0, 0, 0, 0, 0, 0)
    third = one_sym(state, RIGHT_ALT + 8) == 0xFE03  # ISO_Level3_Shift
    if not third:
        rows = {k: [*r[:2], 0, 0] for k, r in rows.items()}
    decimal = character(state, KP_DECIMAL, 0, NUM) or ord(".")
    latin = sum(rows[k][0] < 0x80 for k in range(0x04, 0x1E)) > 13
    print(f'    {{"{ident}", "{layout}", "{variant}", "{label}", "{name}", {str(latin).lower()}, '
          f'{str(third).lower()}, {show(decimal)}, {{')
    items = ["{" + ", ".join(map(show, r)) + "}" for r in rows.values()]
    for i in range(0, len(items), 4):
        print("        " + ", ".join(items[i:i + 4]) + ",")
    print("    }},")
print("};\n\nconst size_t nk_layouts_count = sizeof nk_layouts / sizeof *nk_layouts;\n")

pairs = {}
for mark in sorted(ALONE.keys() | set(DEAD.values())):
    for base in [*range(0x21, 0x250), *range(0x370, 0x460)]:
        c = unicodedata.normalize("NFC", chr(base) + chr(mark))
        if len(c) == 1 and ord(c) < 0x10000 and mark != 0x338:
            pairs[mark, base] = ord(c)
    if mark in ALONE:
        pairs[mark, 0x20] = ord(ALONE[mark])
for a, b in STROKE.items():
    pairs[0x338, ord(a)] = ord(b)
print("/* Dead key, letter, what they make; in order. */\nconst uint16_t nk_compose[][3] = {")
items = [f"{{0x{m:03X}, 0x{b:04X}, 0x{c:04X}}}" for (m, b), c in sorted(pairs.items())]
for i in range(0, len(items), 5):
    print("    " + ", ".join(items[i:i + 5]) + ",")
print("};\n\nconst size_t nk_compose_count = sizeof nk_compose / sizeof *nk_compose;")
