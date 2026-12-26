"""AMX NetLinx TKN 12-bit MSB-first LZW (bw CIpUffHandler @ 0xc6f1c / get_code @ 0xc6ddc)."""

class BitReader:
    def __init__(self, data: bytes):
        self.data = data
        self.i = 0
        self.bitbuf = 0
        self.bitcount = 0

    def get_byte(self) -> int:
        if self.i >= len(self.data):
            raise EOFError(f'eof at {self.i}')
        b = self.data[self.i]
        self.i += 1
        return b

    def get_code(self) -> int:
        while self.bitcount <= 24:
            b = self.get_byte()
            self.bitbuf |= b << (24 - self.bitcount)
            self.bitcount += 8
        code = (self.bitbuf >> 20) & 0xFFF
        self.bitbuf = (self.bitbuf << 12) & 0xFFFFFFFF
        self.bitcount -= 12
        return code


def lzw_decompress(src: bytes, expected: int | None = None) -> bytes:
    br = BitReader(src)
    out = bytearray()
    parent = [0] * 4096
    suffix = [0] * 4096
    first = br.get_code()
    if first == 0xFFF:
        return bytes(out)
    if first > 0xFF:
        raise ValueError(f'first code {first} not a byte')
    out.append(first)
    prev = first
    next_code = 0x100
    while True:
        try:
            code = br.get_code()
        except EOFError:
            break
        if code == 0xFFF:
            break
        if code < next_code:
            if code <= 0xFF:
                s = bytes([code])
            else:
                c = code
                stack = bytearray()
                guard = 0
                while c > 0xFF:
                    stack.append(suffix[c])
                    c = parent[c]
                    guard += 1
                    if guard > 4096:
                        raise ValueError('dict loop')
                stack.append(c)
                stack.reverse()
                s = bytes(stack)
        else:
            c = prev
            stack = bytearray()
            guard = 0
            while c > 0xFF:
                stack.append(suffix[c])
                c = parent[c]
                guard += 1
                if guard > 4096:
                    raise ValueError('dict loop')
            stack.append(c)
            stack.reverse()
            s = bytes(stack) + bytes([stack[0]])
        out.extend(s)
        if next_code <= 0xFFE:
            parent[next_code] = prev
            suffix[next_code] = s[0]
            next_code += 1
        prev = code
        if expected is not None and len(out) > expected + 64:
            raise ValueError(f'overshoot {len(out)} > {expected}')
    if expected is not None and len(out) != expected:
        raise ValueError(f'len {len(out)} != expected {expected}')
    return bytes(out)
