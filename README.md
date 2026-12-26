# amx-netlinx-tools

Python scripts for AMX NetLinx compiled tokens and NX master firmware kits.

## NetLinx .tkn

Unpack every compressed section of a `.tkn`:

```
python3 scripts/unpack_tkn.py file.tkn outdir
```

Decompile the token to readable NetLinx (`.axs` / `.axi`):

```
python3 scripts/nlx_decomp.py file.tkn outdir
```

The decompiler is static. Opcode behavior was recovered from the AMX master firmware `bw` binary. Output is reconstructed source, not the original project: comments, whitespace, and wait names are not stored in the token. Treat the result as uncompiled until it has been reviewed.

`button_map.py` writes a button-to-action table from decoded button events:

```
python3 scripts/button_map.py file.tkn out.tsv
```

## NX master .kit

`parse_master_kit.py` lists the payloads inside a master `.kit` without writing them:

```
python3 scripts/parse_master_kit.py file.kit
```

`extract_master_kit.py` writes `uboot.tsk`, `kernel.tsk`, `rootfs.tsk`, `amxsysfs.tsk`, and `manifest.tsk`. The offsets in that script are for the NX-X200 master kit layout it was written against:

```
python3 scripts/extract_master_kit.py file.kit outdir
```

## TP4

`tp4_extract.py` extracts an AMX FSF / TP4 panel file. It is a small port of fsfreader (GPLv3, A. Theofilu).

```
python3 scripts/tp4_extract.py file.TP4 outdir
```

## Other

`hx.py` is a hex dump helper:

```
python3 scripts/hx.py file [offset] [length]
```

No firmware images, panel files, or decompiled project output are included.
