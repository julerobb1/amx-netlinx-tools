import struct
def records(b):
    """Iterate '53 TT <u32 len> payload' records. len counts from the len field."""
    i = 0
    out = []
    while i + 6 <= len(b):
        if b[i] != 0x53: break
        t = b[i+1]; ln = struct.unpack_from('>I', b, i+2)[0]
        if t == 0 and ln == 0: break
        out.append((t, b[i+6:i+2+ln]))
        i += 2 + ln
    return out
def cstr(b):
    return b.split(b'\0')[0].decode('latin1')
