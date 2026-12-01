"""Build two real, signed APKs with the Android command line tools: one that passes the
gate and one that breaks it. Needs an Android SDK with build-tools and a platform."""
import os, subprocess, shutil, zipfile, struct, pathlib, glob

ROOT = pathlib.Path(__file__).resolve().parent.parent
SDK = pathlib.Path(os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or pathlib.Path.home() / "Library/Android/sdk")
BT = sorted((SDK / "build-tools").iterdir())[-1]
PLATFORM = sorted(glob.glob(str(SDK / "platforms/android-*/android.jar")))[-1]
OUT = ROOT / "fixtures/out"
WORK = ROOT / "fixtures/.work"

VARIANTS = {
    "good": dict(target=35, debuggable="false", cleartext="false", align=16384, pad=40000,
                 perms='<uses-permission android:name="android.permission.INTERNET"/>'),
    "bad": dict(target=28, debuggable="true", cleartext="true", align=4096, pad=40000,
                perms='<uses-permission android:name="android.permission.INTERNET"/>\n'
                      '<uses-permission android:name="android.permission.READ_SMS"/>\n'
                      '<uses-permission android:name="android.permission.READ_CONTACTS"/>'),
}

def run(*a, **k):
    subprocess.run([str(x) for x in a], check=True, **k)

def native_lib(path, align, pad):
    blob = WORK / "payload.bin"
    blob.write_bytes(bytes((i * 31) & 0xFF for i in range(pad)))
    lld = BT / "lld-bin/lld"
    cmd = [lld, "-flavor", "gnu"] if lld.exists() else [shutil.which("ld.lld") or "ld.lld"]
    run(*cmd, "-m", "aarch64linux", "-shared", "-z", f"max-page-size={align}",
        "-b", "binary", "-o", path, "payload.bin", cwd=WORK)

def aligned_zip(out, entries, align):
    """Write a zip where stored .so files start on an `align` byte boundary."""
    with zipfile.ZipFile(out, "w") as z:
        for name, data, store in entries:
            info = zipfile.ZipInfo(name, (2024, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED if store else zipfile.ZIP_DEFLATED
            if store and name.endswith(".so"):
                pos = z.fp.tell() + 30 + len(name.encode())
                pad = (-pos) % align
                if pad:
                    pad = pad if pad >= 4 else pad + align
                    info.extra = struct.pack("<HH", 0xD935, pad - 4) + b"\0" * (pad - 4)
            z.writestr(info, data)

def build(name, v):
    d = WORK / name
    shutil.rmtree(d, ignore_errors=True)
    (d / "classes").mkdir(parents=True)
    manifest = (ROOT / "fixtures/AndroidManifest.xml.tmpl").read_text()
    for k, val in dict(PERMS=v["perms"], DEBUGGABLE=v["debuggable"], CLEARTEXT=v["cleartext"]).items():
        manifest = manifest.replace("$" + k, val)
    (d / "AndroidManifest.xml").write_text(manifest)
    run(BT / "aapt2", "link", "-o", d / "base.apk", "-I", PLATFORM, "--manifest", d / "AndroidManifest.xml",
        "--min-sdk-version", "26", "--target-sdk-version", v["target"])
    run("javac", "--release", "8", "-cp", PLATFORM, "-d", d / "classes", ROOT / "fixtures/src/com/example/demo/MainActivity.java")
    classes = [str(p) for p in (d / "classes").rglob("*.class")]
    run(BT / "d8", "--lib", PLATFORM, "--output", d, *classes)
    so = d / "libdemo.so"
    native_lib(so, v["align"], v["pad"])
    with zipfile.ZipFile(d / "base.apk") as z:
        entries = [(n, z.read(n), False) for n in z.namelist()]
    entries.append(("classes.dex", (d / "classes.dex").read_bytes(), False))
    entries.append(("lib/arm64-v8a/libdemo.so", so.read_bytes(), True))
    unsigned = d / "unsigned.apk"
    aligned_zip(unsigned, entries, v["align"])
    ks = WORK / "debug.keystore"
    if not ks.exists():
        run("keytool", "-genkeypair", "-keystore", ks, "-alias", "k", "-keyalg", "RSA", "-keysize", "2048",
            "-validity", "10000", "-storepass", "android", "-keypass", "android", "-dname", "CN=apk-gate fixture")
    OUT.mkdir(parents=True, exist_ok=True)
    final = OUT / f"{name}.apk"
    run(BT / "apksigner", "sign", "--ks", ks, "--ks-pass", "pass:android", "--min-sdk-version", "26",
        "--out", final, unsigned)
    print("built", final, final.stat().st_size, "bytes")

if __name__ == "__main__":
    WORK.mkdir(parents=True, exist_ok=True)
    for n, v in VARIANTS.items():
        build(n, v)
