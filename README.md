# Pawcord

Patch + launcher for Discord Phoenix (`phoenix-2.0.x`) that bypasses the
`phoenix-app-access` experiment gate so Phoenix opens without the "No Access"
screen.

## Files

| File | What it is |
|---|---|
| `launcher.exe` | Starts Phoenix suspended, injects `payload.dll`, resumes it. Reports the patch result. |
| `payload.dll` | Loaded inside Phoenix. Patches the access check in memory, optionally applies theme/colors. |
| `pawcord-auto.py` | Re-scans the installed Phoenix build after a Discord update, patches the gate, updates `payload.dll`, launches. |
| `Pawcord Auto.bat` | Double-click wrapper for `pawcord-auto.py`. |

## Requirements

- Windows 10/11 x64
- Python 3 with `pefile` and `numpy` (`pip install pefile numpy`)

## Usage

1. Fully quit Discord (tray icon → Quit, no `Discord.exe` running).
2. Double-click `Pawcord Auto.bat` (or run `python pawcord-auto.py`).
3. Wait for:

   ```text
   evaluator 0x150863261 ...
   evaluator 0x1508cb75c ...
   Discord.exe patched.
   payload.dll -> gate offset 0x108cb75c
   RESULT: the patch WORKED. Discord started with Pawcord loaded.
   ```

4. Phoenix opens. Always launch through `Pawcord Auto.bat` / `launcher.exe`.

If Discord is running when you start the script, it will stop and tell you to
close it first (Phoenix uses the Electron client's single-instance lock and
hands over to it otherwise).

## How it works

- The gate is the `phoenix-app-access` experiment evaluated in `Discord.exe`.
- `pawcord-auto.py` parses the PE, finds the experiment name strings in
  `.rdata`, locates their `(pointer, length)` table entries (plus preceding
  slice fields and one level of pointer indirection), then scans `.text` for
  RIP-relative references. The functions that reference those slots are the
  experiment evaluators.
- Each evaluator's first 3 bytes are patched to `mov al, 1; ret`
  (`b0 01 c3`), so the experiment always evaluates as enabled.
- `payload.dll`'s `locate()` stub is updated to return the main evaluator
  offset, so its in-memory patch lands on the right function.
- Original `Discord.exe` / `payload.dll` are backed up to `backup/` the first
  time they are changed.

## After a Discord update

Re-run `Pawcord Auto.bat` — it re-scans the new build and updates the offsets
automatically. Do **not** reuse a payload pointed at an old build's offset on a
new build.

## Notes

- Only patches the local Phoenix client files; no account credentials or tokens
  are touched.
- The patch offsets in the logs above are for build `2.0.102170` — the script
  recomputes them for other builds.
