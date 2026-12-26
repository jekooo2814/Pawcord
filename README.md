# Pawcord

Patch + launcher for Discord Phoenix (`phoenix-2.0.x`) that bypasses the
`phoenix-app-access` experiment gate so Phoenix opens without the "No Access"
screen.

> Unofficial community project, not affiliated with or endorsed by Discord.
> It patches the local Discord client files; Discord updates may break it at
> any time, and modifying the client may violate Discord's Terms of Service.
> Use at your own discretion.

## Where to get the files

- **To use Pawcord:** download `Pawcord.zip` and `SHA256SUMS.txt` from the
  [Releases page](https://github.com/jekooo2814/Pawcord/releases). `Pawcord.zip` contains `pawcord-auto.py`,
  `Pawcord Auto.bat`, `launcher.exe`, `payload.dll`, `README.md`, `LICENSE`
  and `requirements.txt`. Extract it to a normal folder (for example
  `C:\Pawcord`) and use the files from there.
- **The repository "Code" tab has the Python script, batch wrapper,
  documentation/tooling and the reconstructed Rust source in `native/`.**
  `launcher.exe` and `payload.dll` are still ignored by git, so a plain
  `git clone` alone will **not** run the bypass. Either build them from
  `native/` (see [Development](#development)) or copy both binaries from the
  release zip next to `pawcord-auto.py`.
- The Rust source in `native/` was reconstructed from the released v1.0.0
  binaries using REA/Ghidra. It includes the access-gate patch, launcher
  injection, Phoenix download, logging, the `:root` theme.css parser, the
  `SemanticColors::get`/`get_mut` scanner, and the `retour` hooks that apply
  colours when those functions are found. On Phoenix `2.0.102170` the lookup
  finds no direct code references and reports the same "could not locate
  SemanticColors::get and get_mut" message as the v1.0.0 binary does. Verify
  downloaded releases against the matching `SHA256SUMS.txt`.

## What this does, in plain terms

- **Fixes the local "No Access" screen in Phoenix.** Phoenix shows "No Access"
  when Discord's client-side `phoenix-app-access` experiment gate evaluates as
  disabled. Pawcord patches that local check inside your installed client so
  it opens normally.
- **Local-only client patch.** It does not change your Discord account,
  subscription, roles, or server-side entitlements. Pawcord reads no login,
  token, password or payment data.
- **Works on your own installed client.** You still sign into Discord normally
  inside Phoenix; Pawcord only changes the local access check in the client
  binary.
- **Survives Discord updates.** Discord re-downloads Phoenix after updates, so
  just run `Pawcord Auto.bat` again; it finds the new build automatically.
- **Optional theme/colors:** `payload.dll` reads `%LOCALAPPDATA%\Pawcord\theme.css`
  (`:root { --token: #rrggbb; }`, optional `/* @name ... @author ... */`
  metadata) and hooks `SemanticColors::get`/`get_mut` with `retour` when it
  can resolve them. On current Phoenix builds it logs the same lookup failure
  as v1.0.0 and Discord opens normally without the theme.

## Quick start (for non-technical users)

1. Download the latest `Pawcord.zip` **and** `SHA256SUMS.txt` from the repo's
   Releases page. The zip contains the script plus `launcher.exe` and
   `payload.dll`; without those two binaries the script cannot launch the
   patched client. If you cloned the repo instead, copy both binaries from the
   release zip next to `pawcord-auto.py`.
2. Verify the zip (optional but recommended) and extract it to a normal folder,
   for example `C:\Pawcord`. Do not extract it inside the Discord folder.
3. Install **Python 3.10+** from https://www.python.org/downloads/ and tick
   "Add python.exe to PATH".
4. Open a terminal in the Pawcord folder and install the two dependencies once:

   ```powershell
   python -m pip install -r requirements.txt
   ```

5. Fully quit Discord: right-click the tray icon -> Quit, and make sure no
   `Discord.exe` is running in Task Manager.
6. Double-click **`Pawcord Auto.bat`**. It patches the installed Phoenix build,
   prepares `payload.dll` and launches Phoenix. The first run also creates a
   backup in `backup/`.
7. From then on, always start Phoenix through **`Pawcord Auto.bat`**.
8. If you want to undo everything, close Discord and run:

   ```powershell
   python pawcord-auto.py --restore
   ```

That is the whole flow: install dependencies once, close Discord, double-click
`Pawcord Auto.bat`. The patch stays entirely on your machine and does not modify
your Discord account or anything stored on Discord's servers.

## Scope and compliance

- Unofficial, non-commercial project. No Discord logos, assets or binaries are
  bundled; `Pawcord.zip` contains only Pawcord's own script, prebuilt
  `launcher.exe` and `payload.dll`, and documentation.
- Does not bypass Discord authentication or read credentials/tokens, and does
  not alter server-side permissions. The Python patcher makes no network
  requests. `launcher.exe` only contacts Discord's official update endpoint if
  Phoenix is not installed locally, in order to download Phoenix itself.
- Patches only the locally installed Phoenix client and creates a backup in
  `backup/` so you can restore it with `--restore`.

## Files

| File | What it is |
|---|---|
| `pawcord-auto.py` | Re-scans the installed Phoenix build, patches the gate, updates `payload.dll`, launches. |
| `Pawcord Auto.bat` | Double-click wrapper for `pawcord-auto.py`. |
| `launcher.exe` | Prebuilt binary (source in `native/launcher/`): starts Phoenix suspended, injects `payload.dll`, resumes it, reports the patch result. |
| `payload.dll` | Prebuilt binary (source in `native/payload/`): loaded inside Phoenix, patches the access check in memory. |

The Rust workspace in `native/` builds both Windows x64 artifacts:

```powershell
cargo build --release --manifest-path native/Cargo.toml
# outputs: native/target/release/launcher.exe and payload.dll
```

`launcher.exe` and `payload.dll` are distributed through GitHub Releases. They
are not tracked in git (the binary outputs stay ignored); download the release
zip or build them from `native/` and place them next to `pawcord-auto.py`.
Verify the downloaded zip against `SHA256SUMS.txt` from the same release.

## Requirements

- Windows 10/11 x64
- Python 3.10+ with `pefile` and `numpy`:

  ```powershell
  python -m pip install -r requirements.txt
  ```

## Usage

1. Fully quit Discord (tray icon -> Quit, no `Discord.exe` running).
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

If Discord is running when you start the script, it stops and tells you to
close it first (Phoenix uses the Electron client's single-instance lock and
hands over to it otherwise).

### Options

```text
python pawcord-auto.py --dry-run     # show detected evaluators, change nothing
python pawcord-auto.py --no-launch   # patch only, do not launch Phoenix
python pawcord-auto.py --restore     # restore Discord.exe and payload.dll from backup/
python pawcord-auto.py --discord-root PATH
```

### Restoring

Before the first modification, the original `Discord.exe` and `payload.dll`
are copied to `backup/`. Run `python pawcord-auto.py --restore` with Discord
closed to put them back. If the backup is missing, reinstall or repair the
Discord Phoenix install.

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
  offset, so its in-memory patch lands on the right function. In the current
  payload layout the stub is a `PAWCORD_GATE_STUB` marker found by searching
  the DLL bytes; older v1.0.0 builds used a fixed offset/legacy prologue and
  the patcher still supports them.
- If no Phoenix install is found, `launcher.exe` asks Discord's stable manifest
  for Phoenix and downloads it automatically (about 200 MB).
- Files are written atomically through a temp file + replace, so a crash
  mid-write cannot truncate `Discord.exe`.

## After a Discord update

Re-run `Pawcord Auto.bat` — it re-scans the new build and updates the offsets
automatically. Do **not** reuse a payload pointed at an old build's offset on a
new build.

## Troubleshooting

- **"Discord is running"**: quit Discord from the tray icon and check Task
  Manager for any remaining `Discord.exe` process.
- **"Could not find any phoenix-app-access evaluator"**: Discord changed the
  experiment strings or code layout. Check for a newer Pawcord release.
- **Antivirus / SmartScreen warning**: unsigned binaries that inject a DLL
  into another process trigger heuristics. Only use release artifacts whose
  SHA-256 matches `SHA256SUMS.txt`; if you do not trust the build, do not run
  it.
- **"No Access" still appears**: make sure you launched through
  `Pawcord Auto.bat` after fully closing Discord.

## Development

```powershell
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python pawcord-auto.py --dry-run

cargo build --release --manifest-path native/Cargo.toml
```

`native/` is a Cargo workspace with `launcher` (Phoenix discovery/download,
suspended `CreateProcessW` + `QueueUserAPC(LoadLibraryW)` injection, result
parsing) and `payload` (cdylib: PE validation, logging, in-memory `b0 01 c3`
gate patch, theme parser, iced-x86 SemanticColors scanner and retour hooks).
The source was reconstructed with REA/Ghidra from the v1.0.0 binaries; the
theme module reproduces the v1.0.0 lookup and failure path on Phoenix
`2.0.102170` (no direct token references).

Build a release zip locally from `launcher.exe`, `payload.dll` and the scripts
(the script rebuilds `native/` first unless `-SkipNativeBuild` is passed; pass
`-SkipNativeBuild` to package the existing root binaries such as the v1.0.0
release payload):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\package-release.ps1
```

## Notes

- Only patches the local Phoenix client files; no account credentials or tokens
  are touched.
- The patch offsets in the logs above are for build `2.0.102170` — the script
  recomputes them for other builds.

## License

MIT — see [LICENSE](LICENSE).
