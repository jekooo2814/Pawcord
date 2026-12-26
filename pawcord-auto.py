#!/usr/bin/env python3
"""Pawcord auto-fix + launch.

Finds the installed Phoenix build, locates the phoenix-app-access experiment
evaluator functions in Discord.exe, patches them to `mov al, 1; ret`, points
payload.dll's locate stub at the main evaluator, then starts launcher.exe.
Run after every Discord update. Idempotent.
"""

from __future__ import annotations

import argparse
import bisect
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np
import pefile

HERE = Path(__file__).resolve().parent
LOCAL = Path(os.environ.get("LOCALAPPDATA", ""))
DISCORD_ROOT = LOCAL / "Discord"
PAYLOAD = HERE / "payload.dll"
LAUNCHER = HERE / "launcher.exe"
BACKUP_DIR = HERE / "backup"

PATCH_BYTES = b"\xb0\x01\xc3"  # mov al, 1; ret
STUB_MARKER = bytes.fromhex("48 c7 01 fe ff ff ff 48 c7 41 08")
STUB_OFFSET = 0xD0A0
STUB_LOCATE_PROLOGUE = b"\x55\x41\x57"
STUB_SIZE = len(STUB_MARKER) + 4 + 1  # marker + imm32 rva + ret
# Flag bytes toggled from 0x02 to 0x01 in the shipped payload.dll layout.
PAYLOAD_FLAG_OFFSETS = (0x6DE2, 0x6E3C, 0x56E7D)
PAYLOAD_FLAG_ORIGINAL = 0x02
PAYLOAD_FLAG_PATCHED = 0x01

EXPERIMENT_RE = re.compile(rb"20\d\d-\d\d-phoenix-app-access(?:-desktop)?")
PHOENIX_VERSION_RE = re.compile(r"phoenix-(\d+(?:\.\d+)*)")
KNOWN_EXPERIMENTS = [
    b"2026-11-phoenix-app-access",
    b"2026-12-phoenix-app-access",
    b"2026-12-phoenix-app-access-desktop",
    b"2027-01-phoenix-app-access",
    b"2027-01-phoenix-app-access-desktop",
    b"2027-02-phoenix-app-access",
    b"2027-02-phoenix-app-access-desktop",
    b"2027-03-phoenix-app-access",
    b"2027-03-phoenix-app-access-desktop",
]


def parse_phoenix_version(name: str) -> tuple[int, ...]:
    match = PHOENIX_VERSION_RE.search(name)
    if not match:
        return ()
    return tuple(int(part) for part in match.group(1).split("."))


def latest_phoenix(root: Path = DISCORD_ROOT) -> Path:
    root = Path(root)
    cands = [p for p in root.glob("phoenix-*") if (p / "Discord.exe").is_file()]
    if not cands:
        raise RuntimeError("No Phoenix build found under " + str(root))
    cands.sort(key=lambda p: (parse_phoenix_version(p.name), p.name))
    return cands[-1] / "Discord.exe"


def read_sections(pe):
    out = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\0").decode("latin1")
        out.append((name, s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData),
                    s.PointerToRawData, s.SizeOfRawData,
                    bool(s.Characteristics & 0x20000000)))
    return out


def read_pdata(exe_data, sections):
    for name, va, vs, raw, rs, _ in sections:
        if name == ".pdata":
            pdata = exe_data[raw:raw + rs]
            break
    else:
        raise RuntimeError(".pdata not found")
    ranges = []
    for off in range(0, len(pdata) - 11, 12):
        b, e, _u = struct.unpack_from("<III", pdata, off)
        if b:
            ranges.append((b, e))
    ranges.sort()
    return ranges


def find_evaluators(exe_path):
    exe_data = Path(exe_path).read_bytes()
    pe = pefile.PE(str(exe_path), fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    sections = read_sections(pe)

    text = next((s for s in sections if s[0] == ".text"), None)
    if text is None:
        raise RuntimeError(".text section not found")
    _, tva, _, traw, trs, _ = text
    code = exe_data[traw:traw + trs]

    ranges = read_pdata(exe_data, sections)
    starts = [r[0] for r in ranges]

    def find_func(rva):
        i = bisect.bisect_right(starts, rva) - 1
        if i >= 0 and ranges[i][0] <= rva < ranges[i][1]:
            return ranges[i]
        return None

    def off_to_va(off):
        for name, sva, svs, sraw, srs, _ in sections:
            if sraw <= off < sraw + srs:
                return base + sva + (off - sraw)
        return None

    segs = []
    for name, sva, svs, sraw, srs, isexec in sections:
        if isexec:
            continue
        rawdata = exe_data[sraw:sraw + srs]
        n8 = (len(rawdata) // 8) * 8
        arr = np.frombuffer(rawdata[:n8], dtype="<u8")
        segs.append((base + sva, arr, rawdata))

    non_exec = [s for s in sections if not s[5]]
    if not non_exec:
        raise RuntimeError("no data sections found")
    image_end = max(base + sva + srs for _n, sva, _vs, _r, srs, _ in non_exec)
    ro = [s for s in sections if s[0] == ".rdata"]
    if not ro:
        raise RuntimeError(".rdata section not found")
    image_start = base + ro[0][1]

    names = set(EXPERIMENT_RE.findall(exe_data))
    names.update(KNOWN_EXPERIMENTS)

    ref_pat = re.compile(rb"[\x48\x4c][\x8b\x8d]")
    refs_by_target = {}
    for m in ref_pat.finditer(code):
        i = m.start()
        if i + 7 > len(code):
            break
        if (code[i + 2] & 0xC7) != 0x05:
            continue
        disp = struct.unpack_from("<i", code, i + 3)[0]
        target = base + tva + i + 7 + disp
        refs_by_target.setdefault(target, []).append(base + tva + i)

    evaluators = {}
    hits = {}
    for name in sorted(names):
        L = len(name)
        str_vas = set()
        p = 0
        while True:
            p = exe_data.find(name, p)
            if p < 0:
                break
            va = off_to_va(p)
            if va is not None:
                str_vas.add(va)
            p += 1
        if not str_vas:
            continue

        slots = set()
        for sstart, arr, rawdata in segs:
            if len(arr) < 2:
                continue
            vals = arr[:-1]
            lens = arr[1:]
            mask = np.zeros(len(vals), dtype=bool)
            for sv in str_vas:
                mask |= vals == sv
            mask &= lens == L
            for i in np.nonzero(mask)[0]:
                slots.add(sstart + int(i) * 8)
        if not slots:
            continue

        for sstart, arr, rawdata in segs:
            sl = [s for s in slots if sstart <= s < sstart + len(rawdata)]
            for slot in sl:
                off = slot - sstart
                for step in (1, 2):
                    prev = off - step * 16
                    if prev < 0:
                        break
                    idx = prev // 8
                    if idx + 1 >= len(arr):
                        break
                    ln = int(arr[idx + 1])
                    if not (0 < ln <= 256):
                        break
                    ptr = int(arr[idx])
                    if not (image_start <= ptr < image_end):
                        break
                    slots.add(sstart + prev)

        definitions = set(slots)
        for sstart, arr, rawdata in segs:
            for d in definitions:
                for i in np.nonzero(arr == d)[0]:
                    slots.add(sstart + int(i) * 8)

        hit_refs = []
        for t in slots:
            hit_refs.extend(refs_by_target.get(t, []))
        for r in hit_refs:
            fn = find_func(r - base)
            if fn:
                ev = base + fn[0]
                evaluators.setdefault(ev, set()).add(name.decode())
                hits[ev] = hits.get(ev, 0) + 1

    return {ev: (exps, hits.get(ev, 0)) for ev, exps in evaluators.items()}


def va_to_file_off(sections, base, va):
    rva = va - base
    for name, sva, svs, sraw, srs, _ in sections:
        if sva <= rva < sva + max(svs, srs):
            return sraw + (rva - sva)
    raise ValueError(hex(va))


def atomic_write(path: Path, data: bytes) -> None:
    """Write via a sibling temp file and replace so a crash can't truncate the target."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if path.exists():
            shutil.copystat(path, tmp)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def backup_once(path: Path, backup_name: str) -> Path:
    BACKUP_DIR.mkdir(exist_ok=True)
    bak = BACKUP_DIR / backup_name
    if not bak.exists():
        shutil.copy2(path, bak)
    return bak


def patch_exe(exe_path, evaluators, dry_run: bool = False):
    exe_path = Path(exe_path)
    exe_data = exe_path.read_bytes()
    pe = pefile.PE(data=exe_data, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    sections = read_sections(pe)
    buf = bytearray(exe_data)

    changed = False
    for va in evaluators:
        off = va_to_file_off(sections, base, va)
        if off < 0 or off + len(PATCH_BYTES) > len(buf):
            raise ValueError(f"patch offset {off:#x} is outside {exe_path.name}")
        if bytes(buf[off:off + len(PATCH_BYTES)]) != PATCH_BYTES:
            buf[off:off + len(PATCH_BYTES)] = PATCH_BYTES
            changed = True
    if changed and not dry_run:
        backup_once(exe_path, f"Discord-{exe_path.parent.name}.exe.orig")
        atomic_write(exe_path, bytes(buf))
    return changed


def find_stub_offset(payload_data: bytes):
    """Find the gate stub marker; older builds put it at STUB_OFFSET."""
    offset = payload_data.find(STUB_MARKER)
    if offset >= 0:
        return offset
    if bytes(payload_data[STUB_OFFSET:STUB_OFFSET + len(STUB_LOCATE_PROLOGUE)]) == STUB_LOCATE_PROLOGUE:
        return STUB_OFFSET
    return -1


def render_payload(payload_data: bytes, primary_va: int, base: int) -> bytes:
    """Return payload.dll with the locate stub and flag bytes patched."""
    if len(payload_data) < 0x20:
        raise ValueError(f"payload.dll is too small ({len(payload_data)} bytes)")

    stub_offset = find_stub_offset(payload_data)
    if stub_offset < 0:
        if len(payload_data) < STUB_OFFSET + len(STUB_LOCATE_PROLOGUE):
            raise ValueError(f"payload.dll is too small ({len(payload_data)} bytes)")
        raise RuntimeError("payload.dll layout is unexpected")

    required = stub_offset + STUB_SIZE
    if stub_offset == STUB_OFFSET:
        required = max(required, max(PAYLOAD_FLAG_OFFSETS) + 1)
    if len(payload_data) < required:
        raise ValueError(f"payload.dll is too small ({len(payload_data)} bytes, need {required})")

    rva = primary_va - base
    if not 0 <= rva <= 0xFFFFFFFF:
        raise ValueError(f"evaluator RVA {rva:#x} does not fit in 32 bits")

    p = bytearray(payload_data)
    if bytes(p[stub_offset:stub_offset + len(STUB_MARKER)]) != STUB_MARKER:
        stub = STUB_MARKER + struct.pack("<I", rva) + b"\xc3"
        p[stub_offset:stub_offset + len(stub)] = stub
    else:
        p[stub_offset + len(STUB_MARKER):stub_offset + len(STUB_MARKER) + 4] = struct.pack("<I", rva)

    # Older payload.dll builds baked 0x02 into the patch bytes/log string;
    # force those to 0x01 only when the legacy fixed layout is in use.
    if stub_offset == STUB_OFFSET:
        for off in PAYLOAD_FLAG_OFFSETS:
            if off < len(p) and p[off] == PAYLOAD_FLAG_ORIGINAL:
                p[off] = PAYLOAD_FLAG_PATCHED
    return bytes(p)


def write_payload(payload_path: Path, original: bytes, patched: bytes, discord_root: Path) -> bool:
    changed = patched != original
    if changed:
        backup_once(payload_path, "payload.dll.orig")
        atomic_write(payload_path, patched)

    target = Path(discord_root) / "payload.dll"
    if target.exists() and target.read_bytes() != patched:
        atomic_write(target, patched)
    return changed


def discord_running() -> bool:
    try:
        result = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq Discord.exe", "/NH"],
            capture_output=True, text=True
        )
    except OSError:
        return False
    return "discord.exe" in result.stdout.lower()


def restore_backups(discord_root: Path = DISCORD_ROOT) -> int:
    exe = latest_phoenix(discord_root)
    restored = False

    exe_bak = BACKUP_DIR / f"Discord-{exe.parent.name}.exe.orig"
    if exe_bak.is_file():
        atomic_write(exe, exe_bak.read_bytes())
        print(f"Restored {exe} from {exe_bak.name}")
        restored = True
    else:
        print(f"No Discord.exe backup for {exe.parent.name} in {BACKUP_DIR}")

    payload_bak = BACKUP_DIR / "payload.dll.orig"
    if payload_bak.is_file():
        data = payload_bak.read_bytes()
        atomic_write(PAYLOAD, data)
        target = Path(discord_root) / "payload.dll"
        if target.exists():
            atomic_write(target, data)
        print("Restored payload.dll from backup")
        restored = True
    else:
        print(f"No payload.dll backup in {BACKUP_DIR}")

    return 0 if restored else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Patch Discord Phoenix and launch Pawcord.")
    parser.add_argument("--dry-run", action="store_true",
                        help="show evaluators and validate payload layout without modifying files")
    parser.add_argument("--restore", action="store_true",
                        help="restore Discord.exe and payload.dll from backup/")
    parser.add_argument("--no-launch", action="store_true",
                        help="apply the patch but do not start launcher.exe")
    parser.add_argument("--discord-root", type=Path, default=None, metavar="DIR",
                        help="override the Discord install root (default: %%LOCALAPPDATA%%\\Discord)")
    return parser


def run(args: argparse.Namespace) -> int:
    root = args.discord_root or DISCORD_ROOT

    if args.restore:
        if discord_running():
            print("Discord is running - close it completely (tray too), then run again.")
            return 1
        return restore_backups(root)

    exe = latest_phoenix(root)
    print("Phoenix build:", exe.parent.name)

    if not args.dry_run and not args.no_launch and not LAUNCHER.is_file():
        print(f"Error: {LAUNCHER} not found", file=sys.stderr)
        return 1

    evaluators = find_evaluators(exe)
    if not evaluators:
        print("Error: could not find any phoenix-app-access evaluator in " + str(exe),
              file=sys.stderr)
        return 1
    for va, (exps, count) in sorted(evaluators.items()):
        print(f"  evaluator {va:#x}  ({', '.join(sorted(exps))}), {count} refs")

    pe = pefile.PE(str(exe), fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    primary = max(evaluators, key=lambda va: evaluators[va][1])

    payload_original = PAYLOAD.read_bytes()
    payload_patched = render_payload(payload_original, primary, base)

    if args.dry_run:
        changed = patch_exe(exe, set(evaluators), dry_run=True)
        print("Discord.exe " + ("would be patched." if changed else "already patched."))
        print("payload.dll -> gate offset", hex(primary - base))
        return 0

    if discord_running():
        print("Discord is running - close it completely (tray too), then run again.")
        return 1

    changed = patch_exe(exe, set(evaluators))
    print("Discord.exe patched." if changed else "Discord.exe already patched.")
    write_payload(PAYLOAD, payload_original, payload_patched, root)
    print("payload.dll -> gate offset", hex(primary - base))

    if args.no_launch:
        return 0
    return subprocess.call([str(LAUNCHER)], cwd=str(HERE))


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
