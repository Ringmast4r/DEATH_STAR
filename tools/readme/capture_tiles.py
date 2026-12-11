"""Makes the README's tiles and the strip at its foot: docs/media/tile-*.webp, docs/media/foot.webp.

  py -3.13 -B capture_tiles.py            run record_dashboard.py first: the windows show moments of its recording (screen-run.json)
  py -3.13 -B capture_tiles.py --look     also writes every tile as a PNG to the temporary folder, to look at

Every tile in tiles.html is photographed at 2x on a transparent page, so the rounded corners stay rounded on GitHub's light theme.
The little scene at the foot is one moment of the moving picture (hero.js), drawn in software.
"""
import base64
import io
import sys

from PIL import Image
from playwright.sync_api import sync_playwright

from render_hero import MEDIA, ORIGIN, WORK, quiet, recording, serve_from

FONTS = ['700 35px "Cinzel Decorative"', '400 11px "DM Mono"', '500 13px "DM Mono"']


def scene(browser, phase):
    """Hat, globe and streaks at one moment, cut out and cropped to what is there."""
    page = browser.new_page(viewport={"width": 1200, "height": 630})
    page.set_default_timeout(300_000)
    serve_from(page)
    page.goto(f"{ORIGIN}/hero.html?w=1200&h=630")
    page.wait_for_function("document.body.dataset.ready === '1' || !!document.body.dataset.error")
    if err := page.evaluate("document.body.dataset.error || ''"):
        sys.exit("the page says: " + err)
    url = page.evaluate(f"renderFrame({phase}, 'solid')")
    page.close()
    cut = Image.open(io.BytesIO(base64.b64decode(url.split(",", 1)[1]))).convert("RGBA")
    cut = cut.crop(cut.getchannel("A").point(lambda a: 255 if a > 40 else 0).getbbox())
    out = io.BytesIO()
    cut.save(out, "PNG")
    return "data:image/png;base64," + base64.b64encode(out.getvalue()).decode()


def main():
    quiet()
    with sync_playwright() as p:
        browser = p.chromium.launch(args=["--use-angle=swiftshader", "--enable-unsafe-swiftshader"])
        page = browser.new_page(viewport={"width": 1240, "height": 900}, device_scale_factor=2)
        page.set_default_timeout(120_000)
        serve_from(page, {"screen-run.json": recording()})
        page.goto(f"{ORIGIN}/tiles.html")
        page.add_style_tag(content="body { background: transparent !important }")
        page.wait_for_function("document.body.dataset.ready === '1' || !!document.body.dataset.error")
        if err := page.evaluate("document.body.dataset.error || ''"):
            sys.exit("the page says: " + err)
        page.evaluate("b => { document.getElementById('cut').src = b; }", scene(browser, 0.30))
        page.wait_for_function("[...document.images].every(i => i.complete && i.naturalWidth)")
        page.evaluate("document.fonts.ready")
        if not page.evaluate("fonts => fonts.every(f => document.fonts.check(f))", FONTS):
            sys.exit("a font is missing")
        if cut := page.evaluate("tooBig()"):
            sys.exit("cut off: " + "; ".join(cut))
        MEDIA.mkdir(parents=True, exist_ok=True)
        for name in page.evaluate("[...document.querySelectorAll('.tile, .foot')].map(t => t.id)"):
            png = page.locator("#" + name).screenshot(omit_background=True)
            file = MEDIA / f"{name}.webp"
            Image.open(io.BytesIO(png)).save(file, quality=84, method=6)
            if "--look" in sys.argv:
                (WORK / f"{name}.png").write_bytes(png)
            print(f"{file.name}: {file.stat().st_size // 1024} KB")
        browser.close()


if __name__ == "__main__":
    main()
