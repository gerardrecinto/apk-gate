"""Read the binary AndroidManifest.xml inside an APK without aapt."""
import struct

TYPE_STRING, TYPE_REF, TYPE_INT, TYPE_BOOL = 0x03, 0x01, 0x10, 0x12


def _pool(data, off):
    _, hdr, size, count, _styles, flags, strings_start, _ = struct.unpack_from("<HHIIIIII", data, off)
    utf8 = bool(flags & 0x100)
    offsets = struct.unpack_from(f"<{count}I", data, off + hdr)
    base = off + strings_start
    out = []
    for o in offsets:
        p = base + o
        if utf8:
            p += 2 if data[p] & 0x80 == 0 else 3  # skip char length
            n = data[p]
            p += 1
            if n & 0x80:
                n = ((n & 0x7F) << 8) | data[p]
                p += 1
            out.append(data[p:p + n].decode("utf-8", "replace"))
        else:
            n = struct.unpack_from("<H", data, p)[0]
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, p + 2)[0]
                p += 2
            out.append(data[p + 2:p + 2 + 2 * n].decode("utf-16-le", "replace"))
    return out, size


class Element:
    def __init__(self, tag, attrs):
        self.tag, self.attrs, self.children = tag, attrs, []

    def find_all(self, tag):
        for c in self.children:
            if c.tag == tag:
                yield c
            yield from c.find_all(tag)


def parse(data):
    if struct.unpack_from("<H", data, 0)[0] != 0x0003:
        raise ValueError("not a binary AndroidManifest.xml")
    off = struct.unpack_from("<H", data, 2)[0]
    strings, root, stack = [], None, []
    end = struct.unpack_from("<I", data, 4)[0]
    while off < min(end, len(data)):
        ctype, hdr, size = struct.unpack_from("<HHI", data, off)
        if ctype == 0x0001:
            strings, _ = _pool(data, off)
        elif ctype == 0x0102:
            _ns, name, _astart, _asize, acount = struct.unpack_from("<iiHHH", data, off + 16)
            attrs = {}
            apos = off + 16 + 20
            for i in range(acount):
                _ns, aname, raw, _sz, _r0, dtype, val = struct.unpack_from("<iiiHBBI", data, apos + i * 20)
                if dtype == TYPE_STRING:
                    v = strings[val]
                elif dtype == TYPE_BOOL:
                    v = val != 0
                elif dtype == TYPE_INT:
                    v = struct.unpack("<i", struct.pack("<I", val))[0]
                elif raw >= 0:
                    v = strings[raw]
                else:
                    v = val
                attrs[strings[aname]] = v
            el = Element(strings[name], attrs)
            if stack:
                stack[-1].children.append(el)
            else:
                root = el
            stack.append(el)
        elif ctype == 0x0103:
            stack.pop()
        off += size
    return root
