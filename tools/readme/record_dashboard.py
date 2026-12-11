"""Records one run of the program for the README: what its terminal showed, eight times a second.

  python record_dashboard.py        Windows, with blessed, psutil, pywinpty and pyte installed (a throwaway venv will do)

It starts `dashboard.py --demo-screenshot` in a real Windows pseudo-console of 236 x 60 characters, presses the keys of a short
tour (attack details, operator mode, Death Star, the seven themes, lighting, plus mode, the legend, quit) and lets a terminal
emulator (pyte) keep the screen. The result, screen-run.json, goes to the system's temporary folder: capture_demo.py and
capture_tiles.py draw their pictures from it, so they show nothing the program did not put on the screen.

This script is the terminal, so it answers the one question a terminal is asked at the start (where the cursor is).

Two things are different from a normal start, and only these:
  - the network is closed. Even in --demo-screenshot the program asks ip-api.com about every address; here that call is refused,
    and the demo's own made-up places are what the feed shows
  - it runs in an empty temporary folder, so the logs/ folder it writes lands there and not in the repository

Before the file is written, every line of it is searched for this PC's user name, computer name, addresses and network cards.
"""
import getpass
import json
import os
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

import psutil
import pyte
from winpty import PtyProcess

ROOT = Path(__file__).resolve().parents[2]
WORK = Path(tempfile.gettempdir()) / "death-star-readme"
COLS, ROWS, STEP = 236, 60, 0.125
ARGS = ["--demo-screenshot"]

# seconds after the dashboard is on the screen: a key to press, or the name of a moment the tiles show
TOUR = [
    (4.0, "mark", "globe"),
    (4.5, "key", "a"), (7.0, "mark", "details"), (7.5, "key", "a"),
    (8.0, "key", "o"), (11.5, "mark", "operator"), (12.0, "key", "o"),
    (12.5, "key", "d"), (15.5, "mark", "deathstar"), (16.0, "key", "d"),
    (16.5, "key", "t"), (17.6, "mark", "amber"), (17.8, "key", "t"), (18.9, "mark", "nord"),
    (19.1, "key", "t"), (20.2, "mark", "dracula"), (20.4, "key", "t"), (21.5, "mark", "mono"),
    (21.7, "key", "t"), (23.3, "mark", "rainbow"), (23.5, "key", "t"), (25.1, "mark", "skittles"), (25.3, "key", "t"),
    (26.0, "key", "l"), (27.4, "mark", "lighting"), (27.6, "key", "l"),
    (28.0, "key", "p"), (29.4, "mark", "plus"), (29.6, "key", "p"),
    (30.0, "key", "c"), (32.0, "mark", "legend"), (32.5, "key", "c"),
    (33.3, "mark", "end"), (33.5, "key", "q"),
]
END = 34.0

INNER = r'''
import runpy, socket, sys, urllib.error, urllib.request
def refuse(*a, **k):
    raise urllib.error.URLError("recording: the network is closed")
urllib.request.urlopen = refuse
socket.create_connection = refuse
path = sys.argv[1]
sys.argv = [path] + sys.argv[2:]
runpy.run_path(path, run_name="__main__")
'''

# the 16 named colours as Windows Terminal shows them (its default scheme, Campbell); pyte calls yellow "brown"
NAMED = {
    "default": "cccccc", "black": "0c0c0c", "red": "c50f1f", "green": "13a10e", "brown": "c19c00", "blue": "0037da",
    "magenta": "881798", "cyan": "3a96dd", "white": "cccccc", "brightblack": "767676", "brightred": "e74856",
    "brightgreen": "16c60c", "brightbrown": "f9f1a5", "brightblue": "3b78ff", "brightmagenta": "b4009e",
    "brightcyan": "61d6d6", "brightwhite": "f2f2f2",
}


def snapshot(screen):
    """Every row as runs of [text, colour]; blanks at the end of a row are left out."""
    rows = []
    for y in range(ROWS):
        line, runs = screen.buffer[y], []
        for x in range(COLS):
            ch = line[x]
            colour = NAMED.get(ch.fg, ch.fg)
            if runs and (runs[-1][1] == colour or ch.data == " "):
                runs[-1][0] += ch.data
            else:
                runs.append([ch.data, colour])
        while runs and not runs[-1][0].strip():
            runs.pop()
        if runs:
            runs[-1][0] = runs[-1][0].rstrip()
        rows.append(runs)
    return rows


def of_this_pc():
    """Words that must not be in a public picture: who and where this PC is."""
    words = {getpass.getuser(), socket.gethostname(), os.environ.get("COMPUTERNAME", "")}
    for cards in psutil.net_if_addrs().values():
        for a in cards:
            if a.family == socket.AF_INET and not a.address.startswith(("127.", "169.254.")):
                words.add(a.address)
            elif a.family == psutil.AF_LINK and a.address.strip("0-:"):
                words.update({a.address, a.address.replace("-", ":")})
    return {w.lower() for w in words if len(w) >= 4}


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    cwd = Path(tempfile.mkdtemp(prefix="run-", dir=WORK))
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    proc = PtyProcess.spawn([sys.executable, "-c", INNER, str(ROOT / "dashboard.py"), *ARGS], cwd=str(cwd), env=env, dimensions=(ROWS, COLS))
    chunks, lock, over = [], threading.Lock(), threading.Event()
    start = time.perf_counter()

    def reader():                                               # only keeps what came and when; reading it is done afterwards
        try:
            while True:
                data = proc.read(65536)
                with lock:
                    chunks.append((time.perf_counter() - start, data))
                for _ in range(data.count("\x1b[6n")):          # "where is the cursor?": every terminal answers, and the
                    proc.write("\x1b[1;1R")                     # program's terminal library waits five seconds if nobody does
        except EOFError:
            over.set()

    threading.Thread(target=reader, daemon=True).start()
    t0, seen, todo, moments, keys = None, 0, list(TOUR), {}, []
    while not over.is_set():
        time.sleep(0.005)
        now = time.perf_counter() - start
        if t0 is None:
            with lock:
                fresh, seen = "".join(d for _, d in chunks[max(0, seen - 1):]), len(chunks)
            if "Live Feed" in fresh:
                t0 = now
        while t0 is not None and todo and now - t0 >= todo[0][0]:
            _, what, value = todo.pop(0)
            if what == "key":
                proc.write(value)
                keys.append([round(now, 3), value])
            else:
                moments[value] = now
        if (t0 is not None and now - t0 > END) or now > 90:
            break
    try:
        if proc.isalive():
            proc.terminate(force=True)
    except OSError:
        pass                                                    # it was already on its way out

    # now read it: a terminal emulator takes what came, in order, and the screen is written down eight times a second
    screen = pyte.Screen(COLS, ROWS)
    stream = pyte.Stream(screen)
    frames, marks, before, i, tick = [], {}, None, 0, 0
    length = chunks[-1][0] if chunks else 0
    while tick * STEP <= length + STEP:
        at = tick * STEP
        while i < len(chunks) and (chunks[i][0] <= at or (i and chunks[i][0] - chunks[i - 1][0] < 0.012 and chunks[i][0] <= at + 0.06)):
            stream.feed(chunks[i][1])                           # the program draws 20 times a second: go on to the next gap, not a half-drawn screen
            i += 1
        rows = snapshot(screen)
        frames.append([round(at, 3), {y: r for y, r in enumerate(rows) if before is None or before[y] != r}])
        before = rows
        for name, when in moments.items():
            if name not in marks and at >= when:
                marks[name] = len(frames) - 1
        tick += 1
    if t0 is None:
        sys.exit("the dashboard never came up. The last screen:\n" + "\n".join("".join(r[0] for r in row) for row in before))
    if todo:
        sys.exit(f"the program ended before the tour did: {len(todo)} steps were left")

    text = "\n".join("".join(run[0] for run in row) for _, changed in frames for row in changed.values()).lower()
    if found := sorted(w for w in of_this_pc() if w in text):
        sys.exit("the recording shows something of this PC and was not kept: " + ", ".join(found))

    made = sorted(p.relative_to(cwd).as_posix() for p in cwd.rglob("*") if p.is_file())
    out = WORK / "screen-run.json"
    out.write_text(json.dumps({"cols": COLS, "rows": ROWS, "step": STEP, "command": "python dashboard.py " + " ".join(ARGS),
                               "start": round(t0, 3), "marks": marks, "keys": keys, "frames": frames}, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"{out}: {len(frames)} pictures, {frames[-1][0]:.1f} seconds, {out.stat().st_size // 1024} KB")
    print("the dashboard came up after", round(t0, 2), "s; moments:", ", ".join(f"{k} = {v}" for k, v in marks.items()))
    print("files the program wrote, in", cwd, ":", ", ".join(made) or "none")


if __name__ == "__main__":
    main()
