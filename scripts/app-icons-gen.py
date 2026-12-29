#!/usr/bin/env python3
"""Генератор производных ассетов иконок приложения.

SSOT-структура (чтобы исходники не мешались с генерённым):
  src-tauri/app-icons/
    sources/<id>.png   — ИСХОДНИКИ 1024x1024 (сюда владелец кладёт свои PNG)
    presets.json       — каталог пресетов (id, label, is_default, android_alias)
    <id>.ico           — генерится (Windows: 16/24/32/48/64/128/256)
    previews/<id>.png  — генерится (128x128, для UI-карточек)
    gen/android/.../res/mipmap-*/ic_launcher_<id>* — генерится (Android)

Что делает (идемпотентно, результат коммитится в git):
  1. (--make-placeholders) создаёт недостающие исходники sources/<id>.png
     из базовой иконки src-tauri/icons/icon.png — ТОЛЬКО если файла нет,
     существующие исходники владельца НЕ трогает.
  2. Для каждого пресета из presets.json: .ico + preview + Android mipmaps
     (legacy 48..192, adaptive foreground 108dp, anydpi-v26 XML) + цвет фона
     в values/colors.xml (из угла исходника).
  3. Валидация: id — slug ^[a-z][a-z0-9_]{0,31}$, ровно один is_default.

Запуск (из корня репо):  python scripts/app-icons-gen.py [--make-placeholders]
Зависимость: Pillow (только для этой dev-утилиты; сборка Android/Host её не требует).
"""
import json
import re
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageEnhance

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "src-tauri" / "app-icons"
SOURCES_DIR = SRC_DIR / "sources"
BASE_ICON = ROOT / "src-tauri" / "icons" / "icon.png"
RES_DIR = ROOT / "src-tauri" / "gen" / "android" / "app" / "src" / "main" / "res"
COLORS_XML = RES_DIR / "values" / "colors.xml"

SLUG_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
ICO_SIZES = [16, 24, 32, 48, 64, 128, 256]
DENSITIES = {  # density -> legacy px (48dp), adaptive foreground px (108dp)
    "mdpi": (48, 108),
    "hdpi": (72, 162),
    "xhdpi": (96, 216),
    "xxhdpi": (144, 324),
    "xxxhdpi": (192, 432),
}
# Доля холста adaptive foreground, занятая иконкой (безопасная зона ~66/108).
ADAPTIVE_CONTENT_RATIO = 66.0 / 108.0
CORNER_RADIUS_RATIO = 0.22

# Плейсхолдер-варианты (владелец заменит файлы своими): id -> функция от base RGBA.
def _variant_default(im: Image.Image) -> Image.Image:
    return im


def _variant_neon(im: Image.Image) -> Image.Image:
    hsv = im.convert("HSV")
    h, s, v = hsv.split()
    h = h.point(lambda x: (x + 90) % 256)
    s = s.point(lambda x: min(255, int(x * 1.45)))
    out = Image.merge("HSV", (h, s, v)).convert("RGB")
    return ImageEnhance.Contrast(out).enhance(1.08)


def _variant_dark(im: Image.Image) -> Image.Image:
    out = ImageEnhance.Brightness(im).enhance(0.62)
    out = ImageEnhance.Color(out).enhance(0.8)
    dark = Image.new("RGB", out.size, (10, 14, 22))
    return Image.blend(out, dark, 0.22)


def _variant_mono(im: Image.Image) -> Image.Image:
    gray = im.convert("L").convert("RGB")
    return ImageEnhance.Contrast(gray).enhance(1.15)


VARIANTS = {
    "default": _variant_default,
    "neon": _variant_neon,
    "dark": _variant_dark,
    "mono": _variant_mono,
}


def make_placeholders(presets):
    base = Image.open(BASE_ICON).convert("RGB").resize((1024, 1024), Image.LANCZOS)
    made = []
    for p in presets:
        pid = p["id"]
        target = SOURCES_DIR / f"{pid}.png"
        if target.exists():
            continue
        fn = VARIANTS.get(pid)
        if fn is None:
            print(f"  [skip] {pid}: нет исходника {target.name} и нет генератора варианта")
            continue
        fn(base).save(target)
        made.append(target.name)
    if made:
        print("  созданы плейсхолдеры:", ", ".join(made))


def rounded_mask(size: int, radius_ratio: float) -> Image.Image:
    """Антиалиасинговая маска скруглённого квадрата (рисуем в 4x и уменьшаем)."""
    big = size * 4
    mask = Image.new("L", (big, big), 0)
    draw = ImageDraw.Draw(mask)
    r = int(big * radius_ratio)
    draw.rounded_rectangle((0, 0, big - 1, big - 1), radius=r, fill=255)
    return mask.resize((size, size), Image.LANCZOS)


def with_rounded_alpha(im: Image.Image) -> Image.Image:
    rgba = im.convert("RGBA")
    mask = rounded_mask(rgba.size[0], CORNER_RADIUS_RATIO)
    rgba.putalpha(mask)
    return rgba


def corner_color(im: Image.Image) -> str:
    rgb = im.convert("RGB")
    px = rgb.getpixel((max(0, rgb.size[0] - 8), min(rgb.size[1] - 1, 8)))
    return "#{:02X}{:02X}{:02X}".format(px[0], px[1], px[2])


def gen_ico(src: Image.Image, out_path: Path):
    rgba = src.convert("RGBA")
    rgba.save(out_path, format="ICO", sizes=[(s, s) for s in ICO_SIZES])


def gen_android(pid: str, src: Image.Image):
    rgba = src.convert("RGBA")
    for density, (legacy_px, fg_px) in DENSITIES.items():
        ddir = RES_DIR / f"mipmap-{density}"
        ddir.mkdir(parents=True, exist_ok=True)
        # Legacy-иконка (полный квадрат, маску лаунчер наложит сам).
        rgba.resize((legacy_px, legacy_px), Image.LANCZOS).save(
            ddir / f"ic_launcher_{pid}.png"
        )
        # Adaptive foreground: иконка в безопасной зоне 66/108 с скруглением.
        canvas = Image.new("RGBA", (fg_px, fg_px), (0, 0, 0, 0))
        content_px = max(1, int(round(fg_px * ADAPTIVE_CONTENT_RATIO)))
        icon = with_rounded_alpha(rgba.resize((content_px, content_px), Image.LANCZOS))
        off = (fg_px - content_px) // 2
        canvas.alpha_composite(icon, (off, off))
        canvas.save(ddir / f"ic_launcher_{pid}_foreground.png")
    anydpi = RES_DIR / "mipmap-anydpi-v26"
    anydpi.mkdir(parents=True, exist_ok=True)
    xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        "<!-- Сгенерировано scripts/app-icons-gen.py из app-icons/sources/%(pid)s.png; руками не править. -->\n"
        '<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">\n'
        '    <background android:drawable="@color/ic_launcher_%(pid)s_background" />\n'
        '    <foreground android:drawable="@mipmap/ic_launcher_%(pid)s_foreground" />\n'
        "</adaptive-icon>\n" % {"pid": pid}
    )
    (anydpi / f"ic_launcher_{pid}.xml").write_text(xml, encoding="utf-8")


def update_colors_xml(colors: dict):
    """Переписать блок app-icons в colors.xml (остальные цвета не трогаем)."""
    begin = "    <!-- app-icons:begin (scripts/app-icons-gen.py) -->"
    end = "    <!-- app-icons:end -->"
    body = "\n".join(
        f'    <color name="ic_launcher_{pid}_background">{hexv}</color>'
        for pid, hexv in colors.items()
    )
    block = f"{begin}\n{body}\n{end}"
    text = COLORS_XML.read_text(encoding="utf-8")
    pattern = re.compile(
        r"    <!-- app-icons:begin.*?-->.*?    <!-- app-icons:end -->", re.S
    )
    if pattern.search(text):
        text = pattern.sub(lambda _m: block, text)
    else:
        text = text.replace("</resources>", block + "\n</resources>")
    COLORS_XML.write_text(text, encoding="utf-8")


def main():
    make = "--make-placeholders" in sys.argv[1:]
    seasons = json.loads((SRC_DIR / "presets.json").read_text(encoding="utf-8"))
    presets = seasons.get("presets", [])
    if not presets:
        print("presets.json: пустой список presets")
        sys.exit(1)
    seen = set()
    defaults = 0
    for p in presets:
        pid = p.get("id", "")
        if not SLUG_RE.match(pid):
            print(f"presets.json: невалидный id «{pid}»")
            sys.exit(1)
        if pid in seen:
            print(f"presets.json: дубль id «{pid}»")
            sys.exit(1)
        seen.add(pid)
        if p.get("is_default"):
            defaults += 1
    if defaults != 1:
        print(f"presets.json: ровно один is_default, сейчас {defaults}")
        sys.exit(1)

    if make:
        make_placeholders(presets)

    previews = SRC_DIR / "previews"
    previews.mkdir(parents=True, exist_ok=True)
    colors = {}
    for p in presets:
        pid = p["id"]
        src_path = SOURCES_DIR / f"{pid}.png"
        if not src_path.exists():
            print(f"НЕТ исходника {src_path} — добавьте sources/{pid}.png (1024x1024)")
            sys.exit(1)
        src = Image.open(src_path).convert("RGBA")
        if src.size != (1024, 1024):
            print(f"ВНИМАНИЕ: {src_path.name} {src.size}, ожидается 1024x1024 — ресайзим")
            src = src.resize((1024, 1024), Image.LANCZOS)
        gen_ico(src, SRC_DIR / f"{pid}.ico")
        src.resize((128, 128), Image.LANCZOS).save(previews / f"{pid}.png")
        gen_android(pid, src)
        colors[pid] = corner_color(src)
        print(f"  {pid}: ico + preview + mipmaps, bg={colors[pid]}")
    update_colors_xml(colors)
    print("готово")


if __name__ == "__main__":
    main()
