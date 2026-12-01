"""Facts about an APK: manifest, native libraries, dex, size, signing. Standard library only."""
import struct, zipfile
from . import axml

SIG_BLOCK_MAGIC = b"APK Sig Block 42"
SCHEMES = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}
ABI64 = ("arm64-v8a", "x86_64", "riscv64")


def _local_data_offset(f, info):
    f.seek(info.header_offset)
    h = f.read(30)
    n, m = struct.unpack_from("<HH", h, 26)
    return info.header_offset + 30 + n + m


def elf_load_aligns(blob):
    """Return the p_align of every PT_LOAD segment, or None if this is not a 64-bit ELF."""
    if blob[:4] != b"\x7fELF" or blob[4] != 2:
        return None
    phoff = struct.unpack_from("<Q", blob, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", blob, 54)
    out = []
    for i in range(phnum):
        p_type, _fl, _off, _va, _pa, _fs, _ms, align = struct.unpack_from("<IIQQQQQQ", blob, phoff + i * phentsize)
        if p_type == 1:
            out.append(align)
    return out


def signing_schemes(path):
    """APK Signature Scheme versions found in the signing block, plus v1 if META-INF has a signature."""
    found = []
    with zipfile.ZipFile(path) as z:
        if any(n.startswith("META-INF/") and n.rsplit(".", 1)[-1] in ("RSA", "DSA", "EC") for n in z.namelist()):
            found.append("v1")
    with open(path, "rb") as f:
        data = f.read()
    at = data.rfind(SIG_BLOCK_MAGIC)
    if at > 8:
        size2 = struct.unpack_from("<Q", data, at - 8)[0]
        start = at + 16 - size2 - 8
        pos = start + 8
        while pos < at - 8:
            plen, pid = struct.unpack_from("<QI", data, pos)
            if pid in SCHEMES:
                found.append(SCHEMES[pid])
            pos += 8 + plen
    return found


def dex_methods(blob):
    return struct.unpack_from("<I", blob, 88)[0] if blob[:4] == b"dex\n" else 0


def inspect(path):
    facts = {"path": str(path), "size": 0, "categories": {}, "native": [], "dex": [], "manifest": None}
    cats = {"dex": 0, "native": 0, "resources": 0, "assets": 0, "other": 0}
    with zipfile.ZipFile(path) as z, open(path, "rb") as f:
        facts["size"] = f.seek(0, 2)
        for info in z.infolist():
            n = info.filename
            c = info.compress_size
            if n.endswith(".dex"):
                cats["dex"] += c
                facts["dex"].append({"name": n, "methods": dex_methods(z.read(n))})
            elif n.startswith("lib/") and n.endswith(".so"):
                cats["native"] += c
                abi = n.split("/")[1]
                blob = z.read(n)
                facts["native"].append({
                    "name": n, "abi": abi, "stored": info.compress_type == zipfile.ZIP_STORED,
                    "offset": _local_data_offset(f, info), "aligns": elf_load_aligns(blob), "size": info.file_size,
                })
            elif n.startswith("res/") or n == "resources.arsc":
                cats["resources"] += c
            elif n.startswith("assets/"):
                cats["assets"] += c
            else:
                cats["other"] += c
        facts["categories"] = cats
        if "AndroidManifest.xml" in z.namelist():
            root = axml.parse(z.read("AndroidManifest.xml"))
            app = next(root.find_all("application"), None)
            sdk = next(root.find_all("uses-sdk"), None)
            facts["manifest"] = {
                "package": root.attrs.get("package"),
                "min_sdk": (sdk.attrs.get("minSdkVersion") if sdk else None),
                "target_sdk": (sdk.attrs.get("targetSdkVersion") if sdk else None),
                "debuggable": bool(app and app.attrs.get("debuggable")),
                "cleartext": bool(app and app.attrs.get("usesCleartextTraffic")),
                "allow_backup": app.attrs.get("allowBackup", True) if app else True,
                "permissions": sorted(p.attrs.get("name", "") for p in root.find_all("uses-permission")),
            }
    facts["signing"] = signing_schemes(path)
    return facts
