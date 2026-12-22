import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path

from modpack_doctor.doctor import scan, satisfies, InputError


class DoctorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.path = self.root / "pack.json"

    def tearDown(self):
        self.temp.cleanup()

    def archive(self, name, files):
        path = self.root / name
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
                for member, data in files:
                    z.writestr(member, data)
        return path

    def mod(self, name, path=None, **overrides):
        path = path or self.archive(name + ".zip", [(name + ".txt", "synthetic")])
        return {"id": name, "version": "1.0.0", "archive": path.name, "game_version": ">=1.0.0,<2.0.0",
                "dependencies": {}, "license": "MIT", "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                **overrides}

    def run_scan(self, mods, strict=False):
        self.path.write_text(json.dumps({"schema_version": 1, "target": {"game": "demo-game", "version": "1.2.0"}, "mods": mods}))
        return scan(self.path, strict)

    def codes(self, result):
        return {x["code"] for x in result["findings"]}

    def test_clean_pack(self):
        r = self.run_scan([self.mod("base"), self.mod("plugin", dependencies={"base": ">=1.0.0,<1.1.0"})], True)
        self.assertTrue(r["passed"])
        self.assertEqual(r["counts"], {"error": 0, "warning": 0})
        self.assertEqual(len(r["archives"]), 2)

    def test_dependency_missing(self):
        self.assertIn("missing_dependency", self.codes(self.run_scan([self.mod("a", dependencies={"missing":"*"})])))

    def test_dependency_mismatch(self):
        self.assertIn("dependency_version_mismatch", self.codes(self.run_scan([self.mod("a"), self.mod("b", dependencies={"a":">1.0.0"})])))

    def test_version_mismatch(self):
        self.assertIn("game_version_mismatch", self.codes(self.run_scan([self.mod("a", game_version="2.0.0")])))

    def test_invalid_constraint_even_when_first_fails(self):
        with self.assertRaises(InputError):
            satisfies("0.0.0", ">=1.0.0,bogus")
        self.assertIn("invalid_manifest", self.codes(self.run_scan([self.mod("a", game_version=">=9.0.0,bogus")])))

    def test_cycle(self):
        r = self.run_scan([self.mod("a", dependencies={"b":"*"}), self.mod("b", dependencies={"a":"*"})])
        self.assertIn("dependency_cycle", self.codes(r))

    def test_cross_mod_case_and_unicode_collision(self):
        a = self.archive("a.zip",[("Textures/Ｆile.TXT","one")])
        b = self.archive("b.zip",[("textures/file.txt","two")])
        self.assertIn("cross_mod_collision", self.codes(self.run_scan([self.mod("a",a), self.mod("b",b)])))

    def test_intra_archive_collision(self):
        a = self.archive("a.zip",[("A.txt","1"),("a.TXT","2")])
        self.assertIn("intra_archive_collision", self.codes(self.run_scan([self.mod("a",a)])))

    def test_prefix_conflict(self):
        a = self.archive("a.zip",[("conflict","1")])
        b = self.archive("b.zip",[("conflict/file.txt","2")])
        self.assertIn("file_directory_conflict", self.codes(self.run_scan([self.mod("a",a), self.mod("b",b)])))

    def test_unsafe_paths(self):
        a = self.archive("a.zip",[("../escape.txt","1"),("/absolute.txt","2"),("C:/escape.txt","3"),
                                  ("a\\..\\b","4"),("nul.txt","5"),("a./file.txt","6"),("x:ads","7")])
        r = self.run_scan([self.mod("a",a)])
        self.assertFalse(r["passed"])
        self.assertEqual(sum(x["code"]=="unsafe_path" for x in r["findings"]),7)
        self.assertFalse((self.root.parent/"escape.txt").exists())

    def test_symlink_member(self):
        info = zipfile.ZipInfo("symbolic_link")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        a = self.archive("a.zip",[(info,"target")])
        self.assertIn("special_member", self.codes(self.run_scan([self.mod("a",a)])))

    def test_checksum(self):
        path = self.archive("a.zip",[("asset.txt","synthetic")])
        r = self.run_scan([self.mod("a",path,sha256="a"*64)])
        self.assertIn("checksum_mismatch", self.codes(r))
        self.assertEqual(r["archives"][0]["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())

    def test_review_warnings(self):
        a = self.archive("a.zip",[("script.py","# harmless fixture; not executed"),("nested.zip","metadata fixture")])
        m = self.mod("a",a)
        del m["license"]
        del m["sha256"]
        r = self.run_scan([m])
        self.assertTrue(r["passed"])
        self.assertTrue({"license_missing","checksum_missing","executable_risk","nested_archive"} <= self.codes(r))
        self.assertFalse(self.run_scan([m], True)["passed"])

    def test_ratio_limit(self):
        a = self.archive("a.zip",[("repeated.txt",b"0" * (2 * 1024 * 1024))])
        self.assertIn("expansion_risk", self.codes(self.run_scan([self.mod("a",a)])))

    def test_malformed_zip(self):
        a = self.root/"a.zip"
        a.write_text("not zip")
        self.assertIn("invalid_archive", self.codes(self.run_scan([self.mod("a",a)])))

    def test_outside_archive(self):
        m = self.mod("a", archive="../outside.zip")
        self.assertIn("invalid_manifest",self.codes(self.run_scan([m])))

    @unittest.skipUnless(hasattr(os,"symlink"), "symlink unavailable")
    def test_symlink_archive(self):
        a = self.archive("a.zip",[("asset.txt","1")])
        symlink = self.root/"link.zip"
        try:
            symlink.symlink_to(a)
        except OSError:
            self.skipTest("symlink creation unavailable")
        self.assertIn("archive_path_invalid", self.codes(self.run_scan([self.mod("a",symlink)])))

    def test_duplicate_json(self):
        self.path.write_text('{"schema_version":1,"schema_version":1,"target":{},"mods":[]}')
        self.assertIn("invalid_manifest",self.codes(scan(self.path)))

    def test_cli_exit_and_json(self):
        self.run_scan([self.mod("a", dependencies={"b":"*"})])
        result = subprocess.run([sys.executable, "-m", "modpack_doctor", str(self.path)], capture_output=True, text=True)
        self.assertEqual(result.returncode,2)
        self.assertFalse(json.loads(result.stdout)["passed"])

    def test_trailing_data_rejected(self):
        a = self.archive("a.zip",[("asset.txt","1")])
        with a.open("ab") as f:
            f.write(b"unexpected")
        self.assertIn("invalid_archive",self.codes(self.run_scan([self.mod("a",a)])))

    def test_no_manifest(self):
        self.assertIn("invalid_manifest",self.codes(scan(self.path)))


if __name__ == "__main__":
    unittest.main()
