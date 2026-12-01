import io, pathlib, struct, subprocess, sys, unittest, zipfile, tempfile
from apkgate import checks, inspect as insp, axml, cli

ROOT = pathlib.Path(__file__).resolve().parent.parent
GOOD, BAD = ROOT / "fixtures/out/good.apk", ROOT / "fixtures/out/bad.apk"


def ids(path):
    return {i for _, i, _ in checks.run(insp.inspect(path), {})[0]}


class RealApks(unittest.TestCase):
    def test_good_apk_passes(self):
        self.assertEqual(ids(GOOD), set())

    def test_bad_apk_fails_each_rule(self):
        self.assertEqual(ids(BAD), {"native-16kb", "debuggable", "cleartext", "target-sdk", "permissions"})

    def test_manifest_values(self):
        m = insp.inspect(BAD)["manifest"]
        self.assertEqual((m["package"], m["target_sdk"], m["debuggable"]), ("com.example.demo", 28, True))
        self.assertIn("android.permission.READ_SMS", m["permissions"])

    def test_signing_detected(self):
        self.assertIn("v2", insp.inspect(GOOD)["signing"])

    def test_dex_method_count(self):
        self.assertEqual(sum(d["methods"] for d in insp.inspect(GOOD)["dex"]), 7)

    def test_size_budget(self):
        findings, _ = checks.run(insp.inspect(GOOD), {"max_size_mb": 0.01})
        self.assertIn("size", {i for _, i, _ in findings})

    def test_signature_requirement(self):
        findings, _ = checks.run(insp.inspect(GOOD), {"require_signature": ["v4"]})
        self.assertIn("signing", {i for _, i, _ in findings})

    def test_cli_exit_codes(self):
        self.assertEqual(cli.main(["check", str(GOOD), "--policy", str(ROOT / "gate.toml")]), 0)
        self.assertEqual(cli.main(["check", str(BAD)]), 1)

    def test_diff_growth_budget(self):
        self.assertEqual(cli.main(["diff", str(BAD), str(GOOD), "--policy", str(ROOT / "gate.toml")]), 1)
        self.assertEqual(cli.main(["diff", str(GOOD), str(GOOD), "--policy", str(ROOT / "gate.toml")]), 0)


def fake_elf(aligns):
    hdr = bytearray(64)
    hdr[:5] = b"\x7fELF\x02"
    struct.pack_into("<Q", hdr, 32, 64)
    struct.pack_into("<HH", hdr, 54, 56, len(aligns))
    body = b"".join(struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, 0, 0, a) for a in aligns)
    return bytes(hdr) + body


class Units(unittest.TestCase):
    def test_elf_alignment_reads_every_load_segment(self):
        self.assertEqual(insp.elf_load_aligns(fake_elf([0x4000, 0x1000])), [0x4000, 0x1000])

    def test_elf32_is_ignored(self):
        self.assertIsNone(insp.elf_load_aligns(b"\x7fELF\x01" + bytes(60)))

    def test_not_a_manifest(self):
        with self.assertRaises(ValueError):
            axml.parse(b"<?xml")

    def test_compressed_lib_is_not_offset_checked(self):
        facts = {"manifest": {"debuggable": False, "cleartext": False, "target_sdk": 35, "permissions": []},
                 "native": [{"name": "lib/arm64-v8a/a.so", "abi": "arm64-v8a", "stored": False, "offset": 1, "aligns": [0x4000]}],
                 "dex": [], "size": 1, "signing": ["v2"]}
        self.assertEqual(checks.run(facts, {})[0], [])

    def test_32bit_abi_is_not_held_to_16kb(self):
        facts = {"manifest": {"debuggable": False, "cleartext": False, "target_sdk": 35, "permissions": []},
                 "native": [{"name": "lib/armeabi-v7a/a.so", "abi": "armeabi-v7a", "stored": True, "offset": 1, "aligns": [0x1000]}],
                 "dex": [], "size": 1, "signing": ["v2"]}
        self.assertEqual(checks.run(facts, {})[0], [])


if __name__ == "__main__":
    unittest.main()
