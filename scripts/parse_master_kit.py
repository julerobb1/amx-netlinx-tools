#!/usr/bin/env python3
"""Read-only parser for an AMX NX Master .kit."""
import struct, os, sys

if len(sys.argv) < 2:
    raise SystemExit("usage: parse_master_kit.py <file.kit>")
path = sys.argv[1]
size = os.path.getsize(path)
print("kit_size", size)
f = open(path, "rb")

def at(off, n):
    f.seek(off)
    return f.read(n)

print("magic", at(0, 16).hex())

head = at(0, 0x400)
idx = head.find(b"\x0e\x02\x01")
names = []
if idx >= 0:
    ln = struct.unpack_from("<I", head, idx + 3)[0]
    raw = head[idx + 7:idx + 7 + ln]
    names = [n for n in raw.decode("utf-16le", "replace").split("\x00") if n]
    print("filelist_off", hex(idx), "len", ln, "names", names)

print("\n=== 08 02 01 in first 64k ===")
head = at(0, 65536)
i = 0
while True:
    j = head.find(b"\x08\x02\x01", i)
    if j < 0:
        break
    ln = struct.unpack_from("<I", head, j + 3)[0]
    print("  {:#x} len={} ({:#x}) end={:#x}".format(j, ln, ln, j + 7 + ln))
    i = j + 1

def classify(first):
    if first.startswith(b"\x1f\x8b"):
        return "gzip"
    if first.startswith(b"\x7fELF"):
        return "elf"
    if first.startswith(b"hsqs") or first.startswith(b"sqsh"):
        return "squashfs"
    if first.startswith(b"\x27\x05\x19\x56"):
        return "uimage"
    if first.startswith(b"HM"):
        return "HM-header"
    if len(first) >= 4 and first[3:4] == b"\xea":
        return "arm-code"
    if first.startswith(b"KIT_TYPE") or first.startswith(b"uboot") or first.startswith(b"Official"):
        return "text"
    if first.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if first.startswith(b"UBI#"):
        return "ubi"
    if first.startswith(b"070701"):
        return "cpio"
    return "unknown"

print("\n=== walk payloads from 0x200 ===")
payloads = []
off = 0x200
n = 0
while off + 7 <= size and n < 30:
    window_n = min(8192, size - off)
    win = at(off, window_n)
    rel = win.find(b"\x08\x02\x01")
    if rel < 0 or rel > 8000:
        print("STOP at {:#x}: no 08 02 01 in next {} bytes, head={}".format(off, window_n, win[:48].hex()))
        break
    tag = off + rel
    ln = struct.unpack_from("<I", at(tag + 3, 4), 0)[0]
    data_off = tag + 7
    data_end = data_off + ln
    first = at(data_off, 64)
    kind = classify(first)
    name = names[n] if n < len(names) else "?"
    # If first payload is small text (KIT metadata), don't consume a tsk name
    rec = {
        "index": n,
        "name_guess": name,
        "tag": tag,
        "data_off": data_off,
        "len": ln,
        "end": data_end,
        "kind": kind,
        "first": first[:32].hex(),
    }
    payloads.append(rec)
    print("payload[{}] name_guess={} tag={:#x} data={:#x} len={} ({:.2f} MiB) end={:#x} kind={} first={}".format(
        n, name, tag, data_off, ln, ln / 1024 / 1024, data_end, kind, first[:32].hex()))
    if data_end > size:
        print("  ERROR: payload overruns file by", data_end - size)
        break
    off = data_end
    n += 1

print("\n=== magic scan ===")
magics = {
    "gzip": b"\x1f\x8b\x08",
    "elf": b"\x7fELF",
    "uimage": b"\x27\x05\x19\x56",
    "squashfs_le": b"hsqs",
    "squashfs_be": b"sqsh",
    "cramfs": b"\x45\x3d\xcd\x28",
    "ubifs": b"\x31\x18\x10\x06",
    "ubi#": b"UBI#",
    "cpio_ascii": b"070701",
    "xz": b"\xfd7zXZ\x00",
    "bzh": b"BZh",
    "pkzip": b"PK\x03\x04",
    "HM": b"HM\x00",
    "fe000007": b"\xfe\x00\x00\x07",
    "ustar": b"ustar",
    "android_boot": b"ANDROID!",
}
found = {k: [] for k in magics}
pos = 0
CHUNK = 8 * 1024 * 1024
overlap = 64
prev = b""
while pos < size:
    chunk = at(pos, CHUNK)
    buf = prev + chunk
    base = pos - len(prev)
    for name, mag in magics.items():
        if len(found[name]) >= 15:
            continue
        start = 0
        while len(found[name]) < 15:
            i = buf.find(mag, start)
            if i < 0:
                break
            abs_off = base + i
            if not found[name] or abs_off != found[name][-1]:
                found[name].append(abs_off)
            start = i + 1
    pos += len(chunk)
    prev = chunk[-overlap:]
    if pos % (32 * 1024 * 1024) < CHUNK:
        print("  scanned {:.1f} MiB".format(pos / 1024 / 1024), flush=True)

for name, offs in found.items():
    more = " ..." if len(offs) >= 15 else ""
    print("  {}: {}{}".format(name, [hex(o) for o in offs], more))

print("\n=== ascii/utf16 name hits in first 2 MiB ===")
blob = at(0, 2 * 1024 * 1024)
for n in ["uboot.tsk", "kernel.tsk", "rootfs.tsk", "amxsysfs.tsk", "manifest.tsk", "NetLinx", "token", ".tkn"]:
    u = n.encode("utf-16le")
    a = n.encode("ascii")
    offs_u, offs_a = [], []
    i = 0
    while len(offs_u) < 5:
        j = blob.find(u, i)
        if j < 0:
            break
        offs_u.append(hex(j))
        i = j + 1
    i = 0
    while len(offs_a) < 5:
        j = blob.find(a, i)
        if j < 0:
            break
        offs_a.append(hex(j))
        i = j + 1
    print("  {}: utf16={} ascii={}".format(n, offs_u, offs_a))

f.close()
print("DONE")
