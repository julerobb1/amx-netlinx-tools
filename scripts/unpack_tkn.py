#!/usr/bin/env python3
"""Walk an AMX NetLinx .tkn, LZW-unpack every 05 03 01 / 08 04 01 section."""
from __future__ import annotations

import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tkn_lzw import lzw_decompress

MAGIC = bytes.fromhex("fe000007631333781a2cafb09bebff00")


def walk(data: bytes):
    assert data[:16] == MAGIC, "bad magic"
    names = []
    sections = []
    i = 16
    while i < len(data):
        # named object 08 02 01 len name
        if i + 7 <= len(data) and data[i : i + 3] == b"\x08\x02\x01":
            ln = struct.unpack_from("<I", data, i + 3)[0]
            if 0 < ln < 512 and i + 7 + ln <= len(data):
                raw = data[i + 7 : i + 7 + ln]
                try:
                    name = raw.split(b"\x00")[0].decode("ascii")
                except UnicodeDecodeError:
                    name = raw.hex()
                meta = None
                j = i + 7 + ln
                if j + 7 <= len(data) and data[j : j + 3] == b"\x08\x01\x01":
                    mlen = struct.unpack_from("<I", data, j + 3)[0]
                    if mlen == 40 and j + 7 + 40 <= len(data):
                        meta = list(struct.unpack_from("<10I", data, j + 7))
                names.append({"off": i, "name": name, "meta": meta})
                i = i + 7 + ln
                continue
        # packed section
        if (
            i + 14 <= len(data)
            and data[i : i + 3] == b"\x05\x03\x01"
            and data[i + 7 : i + 10] == b"\x08\x04\x01"
        ):
            unp = struct.unpack_from("<I", data, i + 3)[0]
            pk = struct.unpack_from("<I", data, i + 10)[0]
            start = i + 14
            # section index just before: 04 02 00 <u16> often ~41 bytes earlier
            sec_idx = None
            kind = None
            pre = data[max(16, i - 48) : i]
            p = pre.rfind(b"\x04\x02\x00")
            if p >= 0 and p + 5 <= len(pre):
                sec_idx = struct.unpack_from("<H", pre, p + 3)[0]
            # 05 00 XX just after 02 05 00 in preamble may be section kind
            q = pre.rfind(b"\x05\x00")
            if q >= 0 and q + 3 <= len(pre):
                kind = pre[q + 2]
            payload = data[start : start + pk]
            err = None
            try:
                out = lzw_decompress(payload, unp)
            except Exception as e:
                out = b""
                err = f"{type(e).__name__}: {e}"
            # optional trailing 05 05 01 checksum
            csum = None
            after = start + pk
            if after + 7 <= len(data) and data[after : after + 3] == b"\x05\x05\x01":
                csum = struct.unpack_from("<I", data, after + 3)[0]
            sections.append(
                {
                    "n": len(sections),
                    "hdr": i,
                    "data_off": start,
                    "unp": unp,
                    "pk": pk,
                    "sec_idx": sec_idx,
                    "kind": kind,
                    "csum": csum,
                    "err": err,
                    "out": out,
                    "owner": names[-1]["name"] if names else None,
                }
            )
            i = start + pk
            continue
        # Do not treat stray 08 xx as length-prefixed: a 05 05 01 checksum
        # can contain 08 04 00 and a false skip jumps over whole modules.
        i += 1
    return names, sections


def ascii_strings(data: bytes, min_len=4):
    hits = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        hits.append((m.start(), m.group().decode("ascii")))
    return hits


def utf16le_strings(data: bytes, min_len=4):
    hits = []
    # even-aligned and odd-aligned
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data):
        s = m.group().decode("utf-16le", "replace")
        hits.append((m.start(), s))
    return hits


DEVREF = re.compile(
    r"\b(\d{1,5}):(\d{1,5}):(\d{1,5})\b"
)
# NetLinx often also uses 0:1:0 etc.

def main():
    src = Path(sys.argv[1])
    outdir = Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    data = src.read_bytes()
    names, sections = walk(data)
    print(f"{src.name}: {len(names)} names, {len(sections)} sections")
    ok = sum(1 for s in sections if not s["err"])
    print(f"  unpacked ok: {ok}/{len(sections)}")
    # write map
    map_path = outdir / "sections.tsv"
    with map_path.open("w") as f:
        f.write("n\towner\tsec_idx\tkind\thdr\tdata_off\tpk\tunp\tcsum\tstatus\thead\n")
        for s in sections:
            head = s["out"][:24].hex() if s["out"] else ""
            st = "OK" if not s["err"] else s["err"]
            f.write(
                f"{s['n']}\t{s['owner']}\t{s['sec_idx']}\t{s['kind']}\t"
                f"{s['hdr']:#x}\t{s['data_off']:#x}\t{s['pk']}\t{s['unp']}\t"
                f"{s['csum']}\t{st}\t{head}\n"
            )
    # write unpacked blobs
    blobdir = outdir / "blobs"
    blobdir.mkdir(exist_ok=True)
    for s in sections:
        if s["out"]:
            (blobdir / f"sec_{s['n']:03d}_{s['unp']}b.bin").write_bytes(s["out"])
    names_path = outdir / "names.txt"
    with names_path.open("w") as f:
        for n in names:
            f.write(f"{n['off']:#x}\t{n['name']}\t{n['meta']}\n")
    print("wrote", map_path, names_path, blobdir)


if __name__ == "__main__":
    main()
