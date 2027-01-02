# Draws Keygate's Universal Software rounded-square badge + arch/keyhole icons at each size with 16x supersampling.
# Colors are read directly from `design/tokens.json` so icons never drift from the palette.
import json
from pathlib import Path
from PIL import Image, ImageDraw

S = 16
ROOT = Path(__file__).resolve().parents[3]
TOKENS = json.loads((ROOT / "design" / "tokens.json").read_text())


def rgba(hex_c: str) -> tuple[int, int, int, int]:
    h = hex_c.lstrip("#")
    return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), 255)


def icon(n: int, accent: tuple[int, int, int, int], on_accent: tuple[int, int, int, int], locked: bool = False) -> Image.Image:
    k = n * S
    im = Image.new("RGBA", (k, k), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    rx = round(k * (14 / 64))

    def arch(l: float, t: float, r: float, b: float, c: tuple[int, int, int, int]) -> None:
        m = (r - l) / 2
        d.pieslice([l, t, r - 1, t + 2 * m - 1], 180, 360, fill=c)
        d.rectangle([l, t + m - 1, r - 1, b - 1], fill=c)

    if not locked:
        # Solid Universal Software rounded-square badge
        d.rounded_rectangle([0, 0, k - 1, k - 1], radius=rx, fill=accent)
        # Inner arch in on_accent
        arch(k * 16 / 64, k * 13 / 64, k * 48 / 64, k * 52 / 64, on_accent)
        # Keyhole cutout in accent
        cx, cy = k * 32 / 64, k * 29 / 64
        R = k * 5.5 / 64
        d.ellipse([cx - R, cy - R, cx + R, cy + R], fill=accent)
        d.polygon(
            [
                (k * 29.2 / 64, k * 32.5 / 64),
                (k * 34.8 / 64, k * 32.5 / 64),
                (k * 36.5 / 64, k * 45 / 64),
                (k * 27.5 / 64, k * 45 / 64),
            ],
            fill=accent,
        )
    else:
        # Locked variant: outlined rounded-square tile + outlined arch + keyhole so locked is obvious at 16px
        stroke = max(1, round(k * 4.5 / 64))
        d.rounded_rectangle([0, 0, k - 1, k - 1], radius=rx, outline=accent, width=stroke)
        arch(k * 17 / 64, k * 14 / 64, k * 47 / 64, k * 51 / 64, accent)
        inner = max(1, round(k * 4.5 / 64))
        arch(k * 17 / 64 + inner, k * 14 / 64 + inner, k * 47 / 64 - inner, k * 51 / 64 - inner, (0, 0, 0, 0))
        cx, cy = k * 32 / 64, k * 31 / 64
        R = k * 4.5 / 64
        d.ellipse([cx - R, cy - R, cx + R, cy + R], fill=accent)
        d.polygon(
            [
                (k * 29.8 / 64, k * 34 / 64),
                (k * 34.2 / 64, k * 34 / 64),
                (k * 35.5 / 64, k * 44 / 64),
                (k * 28.5 / 64, k * 44 / 64),
            ],
            fill=accent,
        )

    return im.resize((n, n), Image.LANCZOS)


def main() -> None:
    B = rgba(TOKENS["light"]["accent"])
    W = rgba(TOKENS["light"]["on_accent"])
    L = rgba(TOKENS["dark"]["accent"])
    N = rgba(TOKENS["dark"]["on_accent"])
    sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
    out_dir = Path(__file__).resolve().parent

    def save(name: str, *args, **kwargs) -> None:
        imgs = [icon(n, *args, **kwargs) for n in sizes]
        imgs[-1].save(out_dir / name, sizes=[(n, n) for n in sizes], append_images=imgs[:-1])

    save("keygate.ico", B, W, locked=False)
    save("locked-light.ico", B, W, locked=True)
    save("unlocked-dark.ico", L, N, locked=False)
    save("locked-dark.ico", L, N, locked=True)
    print("Regenerated keygate.ico, locked-light.ico, unlocked-dark.ico, locked-dark.ico")


if __name__ == "__main__":
    main()
