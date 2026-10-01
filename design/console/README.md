# Console design canvas

The product design for the Dataspace DLP console, as a Design canvas:
44 screens in dark and light, every control working, every link resolving
to another board. The live canvas is at
https://claude.ai/artifact/6sRxdaqmYYguRn3yGMe4ec (private until shared).

## What is here

- `boards/` is the exported canvas: one `*.dc.html` per screen plus the
  `Light` variant, and `canvas.json`, the index with positions, pages and
  sticky notes. Open any board file in a browser to see that screen on its
  own; the folder is what the canvas serves.
- `generator/` is the Python that writes `boards/`. `common.py` holds the
  tokens, base CSS, icons and the shell (sidebar, top bar); `screens_*.py`
  hold one group of screens each; `build.py` lays them out and writes the
  index. Run `python3 build.py` from inside `generator/` to regenerate.

## How the canvas maps to the console

The boards are the target. The console under `web/console` follows them
page by page; where it does not yet, the sticky beside the board says what
is missing and why. Shared facts the boards agree on: tenant Acme India on
the Team plan, 142 of 150 seats, bundle v41 distributed, 12 open incidents,
monitor mode.

Board 00 (Cover) lists every screen with a link. Board 21 (Design system)
and board 44 (Patterns and accessibility) are the two system sheets; the
console's `styles.css` carries the same tokens under the same names.
