#!/usr/bin/env python3
"""Build the README demo from the real output of oidcwhy.

The demo is the immutable-sub example of the README: a workflow whose
repository was created on 2026-08-03, so GitHub sends the immutable `sub`,
against a trust policy written in the legacy format. It is the case of
`testdata/policies/legacy-sub.json`, and oidcwhy says which claim does not
match and why.

The script runs oidcwhy itself and records what it prints, so the demo can
never drift from the build: nothing here writes the report by hand. It
produces two files next to itself:

  demo.cast  an asciinema v2 recording, plain JSON, replayable with
             `asciinema play docs/demo/demo.cast`
  demo.gif   the same recording as an animated GIF, for the README

Usage, from the root of the repository:

    go build -o oidcwhy ./cmd/oidcwhy        # or point --bin at a binary
    python docs/demo/make_demo.py

It needs Pillow for the GIF (`python -m pip install Pillow`); with
`--cast-only` it writes the cast alone and needs nothing but the standard
library. The GIF has no color: oidcwhy prints none.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent

# The command of the demo, as the README shows it. Paths are POSIX so the
# recording reads the same whatever machine builds it.
ARGS = [
    "explain",
    "--workflow", "testdata/workflows/readme/.github/workflows/deploy.yml",
    "--policy", "testdata/policies/legacy-sub.json",
    "--role-arn", "arn:aws:iam::123456789012:role/example-deploy",
    "--repo-facts", "testdata/repofacts/new-service-full.yaml",
]

# The smallest terminal the demo is drawn in; it grows to fit the output, so
# no line of the report is ever cut.
MIN_COLS, MIN_ROWS = 100, 12

# Seconds. The prompt is typed, then the report appears line by line.
TYPE_DELAY = 0.035
BEFORE_RUN = 0.6
LINE_DELAY = 0.09
HOLD_END = 4.0

FONT_CANDIDATES = [
    "C:/Windows/Fonts/CascadiaMono.ttf",
    "C:/Windows/Fonts/consola.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/System/Library/Fonts/Menlo.ttc",
]

# A dark terminal, close to what the README's code blocks look like.
BG = (13, 17, 23)
FG = (201, 209, 217)
PROMPT = (126, 231, 135)
DIM = (110, 118, 129)


def oidcwhy_binary(explicit: str | None) -> str:
    if explicit:
        return explicit
    for name in ("oidcwhy", "oidcwhy.exe"):
        p = ROOT / name
        if p.exists():
            return str(p)
    found = shutil.which("oidcwhy")
    if found:
        return found
    sys.exit("no oidcwhy binary: build one with `go build -o oidcwhy ./cmd/oidcwhy` or pass --bin")


def run_oidcwhy(binary: str) -> list[str]:
    """Run the demo command and return its stdout as lines."""
    proc = subprocess.run([binary, *ARGS], cwd=ROOT, capture_output=True, text=True)
    if proc.returncode != 1:
        # The demo is a DENY, so oidcwhy must exit 1. Anything else means the
        # fixtures or the rules changed and the demo has to be looked at.
        sys.exit(f"oidcwhy exited {proc.returncode}, want 1 (a DENY)\n{proc.stdout}{proc.stderr}")
    if proc.stderr:
        sys.exit(f"oidcwhy wrote to stderr:\n{proc.stderr}")
    out = proc.stdout.replace("\r\n", "\n")
    if "DENY" not in out or "immutable format" not in out:
        sys.exit(f"the output is not the immutable-sub DENY of the README:\n{out}")
    return out.split("\n")


def frames(lines: list[str]) -> list[tuple[float, str]]:
    """The recording as (delay before this write, text written) pairs.

    The command is typed one character at a time, one flag per line, and the
    report then appears one line at a time.
    """
    typed = "$ oidcwhy explain \\\n"
    for i in range(1, len(ARGS), 2):
        cont = " \\" if i + 2 < len(ARGS) else ""
        typed += f"    {ARGS[i]} {ARGS[i + 1]}{cont}\n"

    out: list[tuple[float, str]] = [(0.4, "")]
    for ch in typed:
        out.append((TYPE_DELAY, "\r\n" if ch == "\n" else ch))
    out.append((BEFORE_RUN, ""))
    for line in lines:
        out.append((LINE_DELAY, line + "\r\n"))
    out.append((HOLD_END, ""))
    return out


def terminal_size(events: list[tuple[float, str]]) -> tuple[int, int]:
    """The terminal the recording needs: wide enough for the longest line."""
    lines = "".join(text for _, text in events).split("\r\n")
    cols = max([MIN_COLS] + [len(line) for line in lines])
    return cols, max(MIN_ROWS, len(lines))


def write_cast(path: pathlib.Path, events: list[tuple[float, str]], cols: int, rows: int) -> None:
    header = {
        "version": 2,
        "width": cols,
        "height": rows,
        "title": "oidcwhy explain: the immutable sub format",
        "env": {"SHELL": "/bin/bash", "TERM": "xterm-256color"},
    }
    t = 0.0
    with path.open("w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(header) + "\n")
        for delay, text in events:
            t += delay
            if text:
                f.write(json.dumps([round(t, 3), "o", text]) + "\n")


def write_gif(path: pathlib.Path, events: list[tuple[float, str]], cols: int, rows: int) -> None:
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        sys.exit("the GIF needs Pillow: python -m pip install Pillow (or pass --cast-only)")

    font_path = next((p for p in FONT_CANDIDATES if os.path.exists(p)), None)
    if font_path is None:
        sys.exit("no monospace font found; edit FONT_CANDIDATES")
    size = 15
    font = ImageFont.truetype(font_path, size)
    probe = ImageDraw.Draw(Image.new("RGB", (8, 8)))
    cw = probe.textlength("M" * 20, font=font) / 20
    ch = size + 5
    pad = 14
    width = int(cw * cols) + 2 * pad
    height = ch * rows + 2 * pad

    # The screen: one string per line. The recording writes plain text and
    # "\r\n" only, so a line feed is all there is to interpret.
    screen: list[str] = [""]

    def feed(text: str) -> None:
        parts = text.split("\r\n")
        screen[-1] += parts[0]
        for part in parts[1:]:
            screen.append(part)

    def color_of(line: str) -> tuple[int, int, int]:
        if line.startswith("$ "):
            return PROMPT
        if line.startswith("scope:") or line.startswith("and other policy types"):
            return DIM
        return FG

    def render() -> "Image.Image":
        img = Image.new("RGB", (width, height), BG)
        d = ImageDraw.Draw(img)
        view = screen[-rows:]
        for i, line in enumerate(view):
            d.text((pad, pad + i * ch), line[:cols], font=font, fill=color_of(line))
        # A block cursor at the end of the last line.
        cy = pad + (len(view) - 1) * ch
        cx = pad + cw * len(view[-1][:cols])
        d.rectangle([cx, cy + 2, cx + cw - 1, cy + ch - 3], fill=FG)
        return img

    # One GIF frame per write, with the writes closer together than one GIF
    # tick (10 ms) merged into the frame that follows them.
    gif_frames, durations, pending = [], [], 0.0
    for delay, text in events:
        pending += delay
        if pending >= 0.02:
            gif_frames.append(render())
            durations.append(int(round(pending * 1000)))
            pending = 0.0
        feed(text)
    gif_frames.append(render())
    durations.append(int(round(max(pending, HOLD_END) * 1000)))

    gif_frames[0].save(
        path,
        save_all=True,
        append_images=gif_frames[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin", help="path to the oidcwhy binary")
    ap.add_argument("--cast-only", action="store_true", help="write demo.cast and no GIF")
    a = ap.parse_args()

    lines = run_oidcwhy(oidcwhy_binary(a.bin))
    events = frames(lines)
    cols, rows = terminal_size(events)
    cast = HERE / "demo.cast"
    write_cast(cast, events, cols, rows)
    print(f"wrote {cast.relative_to(ROOT)} ({cols}x{rows})")
    if not a.cast_only:
        gif = HERE / "demo.gif"
        write_gif(gif, events, cols, rows)
        print(f"wrote {gif.relative_to(ROOT)} ({gif.stat().st_size // 1024} KiB)")


if __name__ == "__main__":
    main()
