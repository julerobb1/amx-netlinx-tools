import struct
def table(b):
    """count-prefixed offset table: entry i (1-based) at 4*i + u32[4*i]."""
    n = struct.unpack_from('>I', b, 0)[0]
    return n, [None] + [4*i + struct.unpack_from('>I', b, 4*i)[0] for i in range(1, n+1)]
