#!/usr/bin/env python3
import os, sys, hashlib

src = sys.argv[1]
dst = sys.argv[2]
os.makedirs(dst, exist_ok=True)
parts = [
    ("uboot.tsk", 0x267, 162596),
    ("kernel.tsk", 0x27EE2, 4043216),
    ("rootfs.tsk", 0x4031F9, 98856198),
    ("amxsysfs.tsk", 0x624A04A, 67700035),
    ("manifest.tsk", 0xA2DA6D8, 217),
]
chunk = 8 * 1024 * 1024
with open(src, "rb") as f:
    for name, off, ln in parts:
        outp = os.path.join(dst, name)
        print("writing", name, "off", hex(off), "len", ln, flush=True)
        h = hashlib.sha256()
        f.seek(off)
        left = ln
        with open(outp, "wb") as o:
            while left:
                n = min(chunk, left)
                b = f.read(n)
                if len(b) != n:
                    raise SystemExit("short read for %s" % name)
                o.write(b)
                h.update(b)
                left -= n
        print("  sha256", h.hexdigest(), "ok", os.path.getsize(outp), flush=True)
print("DONE")
