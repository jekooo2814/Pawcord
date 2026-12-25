#!/usr/bin/env python3
"""Pawcord auto-fix + launch.

Finds the installed Phoenix build, locates the phoenix-app-access experiment
evaluator functions in Discord.exe, patches them to `mov al, 1; ret`, points
payload.dll's locate stub at the main evaluator, then starts launcher.exe.
Run after every Discord update. Idempotent.
"""

import os
import re
import struct
import subprocess
import sys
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
EXPERIMENT_RE = re.compile(rb"20\d\d-\d\d-phoenix-app-access(?:-desktop)?")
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


def latest_phoenix():
    cands = [p for p in DISCORD_ROOT.glob("phoenix-*") if (p / "Discord.exe").is_file()]
    if not cands:
        sys.exit("No Phoenix build found under " + str(DISCORD_ROOT))
    cands.sort(key=lambda p: tuple(int(x) for x in re.findall(r"\d+", p.name)))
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

    text = [s for s in sections if s[0] == ".text"][0]
    _, tva, _, traw, trs, _ = text
    code = exe_data[traw:traw + trs]

    ranges = read_pdata(exe_data, sections)
    starts = [r[0] for r in ranges]

    def find_func(rva):
        import bisect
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

    image_end = max(base + sva + srs for _n, sva, _vs, _r, srs, isexec in sections if not isexec)
    ro = [s for s in sections if s[0] == ".rdata"]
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


def patch_exe(exe_path, evaluators):
    exe_data = bytearray(Path(exe_path).read_bytes())
    pe = pefile.PE(str(exe_path), fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    sections = read_sections(pe)

    changed = False
    for va in evaluators:
        off = va_to_file_off(sections, base, va)
        if bytes(exe_data[off:off + 3]) != PATCH_BYTES:
            exe_data[off:off + 3] = PATCH_BYTES
            changed = True
    if changed:
        BACKUP_DIR.mkdir(exist_ok=True)
        import shutil
        bak = BACKUP_DIR / f"Discord-{Path(exe_path).parent.name}.exe.orig"
        if not bak.exists():
            shutil.copy2(exe_path, bak)
        with open(exe_path, "r+b") as f:
            f.write(exe_data)
    return changed


def patch_payload(primary_va, base):
    p = bytearray(PAYLOAD.read_bytes())
    if bytes(p[0xD0A0:0xD0A0 + len(STUB_MARKER)]) != STUB_MARKER:
        if p[0xD0A0:0xD0A0 + 3] == b"\x55\x41\x57":
            import shutil
            BACKUP_DIR.mkdir(exist_ok=True)
            bak = BACKUP_DIR / "payload.dll.orig"
            if not bak.exists():
                shutil.copy2(PAYLOAD, bak)
            stub = STUB_MARKER + struct.pack("<I", primary_va - base) + b"\xc3"
            p[0xD0A0:0xD0A0 + 16] = stub
        else:
            raise RuntimeError("payload.dll layout is unexpected")
    else:
        p[0xD0A0 + 11:0xD0A0 + 15] = struct.pack("<I", primary_va - base)

    if p[0x6DE2] == 0x02:
        p[0x6DE2] = 0x01
    if p[0x6E3C] == 0x02:
        p[0x6E3C] = 0x01
    if p[0x56E7D] == 0x02:
        p[0x56E7D] = 0x01

    with open(PAYLOAD, "r+b") as f:
        f.write(p)
    discord_payload = DISCORD_ROOT / "payload.dll"
    if discord_payload.exists():
        with open(discord_payload, "r+b") as f:
            f.write(p)


def main():
    running = subprocess.run(
        ["tasklist", "/FI", "IMAGENAME eq Discord.exe", "/NH"],
        capture_output=True, text=True
    ).stdout.lower()
    if "discord.exe" in running:
        print("Discord is running - close it completely (tray too), then run again.")
        return 1

    exe = latest_phoenix()
    print("Phoenix build:", exe.parent.name)
    evaluators = find_evaluators(exe)
    if not evaluators:
        sys.exit("Could not find any phoenix-app-access evaluator in " + str(exe))
    for va, (exps, count) in sorted(evaluators.items()):
        print(f"  evaluator {va:#x}  ({', '.join(sorted(exps))}), {count} refs")
    changed = patch_exe(exe, {va for va in evaluators})
    print("Discord.exe patched." if changed else "Discord.exe already patched.")

    pe = pefile.PE(str(exe), fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    primary = max(evaluators, key=lambda va: evaluators[va][1])
    patch_payload(primary, base)
    print("payload.dll -> gate offset", hex(primary - base))

    return subprocess.call([str(LAUNCHER)], cwd=str(HERE))


if __name__ == "__main__":
    sys.exit(main())
