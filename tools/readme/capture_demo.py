"""Films one run of the program for the README: docs/media/demo.webp, 1480 x 880, 8 pictures a second.

  py -3.13 -B capture_demo.py            run record_dashboard.py first: this plays its recording (screen-run.json)

demo.html draws the terminal as it was at each eighth of a second of the run, with the key that had just been pressed in the bar
above it. This script photographs every one of those moments and holds the last for three seconds. So the film runs at the
speed the program ran, and shows nothing the program did not draw.
"""
import io

from PIL import Image
from playwright.sync_api import sync_playwright

from render_hero import LARGEST, MEDIA, ORIGIN, quiet, recording, serve_from

HOLD = 3000


def main():
    quiet()
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1480, "height": 880})
        serve_from(page, {"screen-run.json": recording()})
        page.goto(f"{ORIGIN}/demo.html")
        page.wait_for_function("document.body.dataset.ready === '1' || !!document.body.dataset.error")
        first, last, step = page.evaluate("[window.first, window.last, window.step]")
        frames = []
        for k in range(first, last + 1):
            page.evaluate(f"show({k})")
            frames.append(Image.open(io.BytesIO(page.screenshot())).convert("RGB"))
        browser.close()
    MEDIA.mkdir(parents=True, exist_ok=True)
    file, quality = MEDIA / "demo.webp", 82
    lengths = [round(step * 1000)] * (len(frames) - 1) + [HOLD]
    while True:
        frames[0].save(file, save_all=True, append_images=frames[1:], duration=lengths, loop=0, quality=quality, method=4)
        print(f"{file.name}: {len(frames)} pictures, {sum(lengths) / 1000:.0f} seconds, {file.stat().st_size // 1024} KB at quality {quality}", flush=True)
        if file.stat().st_size <= LARGEST or quality <= 50:
            break
        quality -= 8


if __name__ == "__main__":
    main()
