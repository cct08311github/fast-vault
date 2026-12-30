"""What version.py accepts. Runs on any system: python3 tools/test_version.py"""
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import version


class Version(unittest.TestCase):
    def setUp(self):
        target = version.ROOT / "target"
        target.mkdir(exist_ok=True)
        folder = tempfile.TemporaryDirectory(dir=target)
        self.addCleanup(folder.cleanup)
        self.work = pathlib.Path(folder.name)
        (self.work / ".cargo").mkdir()
        patch = mock.patch.object(version, "ROOT", self.work)
        patch.start()
        self.addCleanup(patch.stop)

    def given(self, full, short="1.2.3"):
        (self.work / "Cargo.toml").write_text(f'[workspace.package]\nversion = "{short}"', encoding="utf-8")
        config = self.work / ".cargo" / "config.toml"
        config.write_text(f'[env]\nFAST_VERSION = {{ value = "{full}", force = true }}', encoding="utf-8")

    def assert_refused(self, says):
        with self.assertRaises(SystemExit) as refused:
            version.version()
        self.assertIn(says, str(refused.exception.code))

    def test_four_parts_are_taken(self):
        self.given("1.2.3.4")
        self.assertEqual(version.version(), "1.2.3.4")

    def test_anything_else_is_refused(self):
        for full in ("1.2.3", "1.2.3.4.5", "1.2.3.04", "01.2.3.4", "1.2.3.４", "65536.2.3.4", "1.2.3.4-dev", ""):
            with self.subTest(full=full):
                self.given(full, full.rsplit(".", 1)[0])
                self.assert_refused("invalid version")

    def test_it_begins_with_the_version_of_cargo(self):
        for short in ("1.2.4", "1.2", "9.9.9"):
            with self.subTest(short=short):
                self.given("1.2.3.4", short)
                self.assert_refused("does not begin with")

    def test_a_missing_file_or_value_is_refused(self):
        for name in (".cargo/config.toml", "Cargo.toml"):
            with self.subTest(missing=name):
                self.given("1.2.3.4")
                (self.work / name).unlink()
                self.assert_refused("unreadable")
        for text in ("", "[env]\n", '[env]\nFAST_VERSION = "1.2.3.4"', "[env"):
            with self.subTest(config=text):
                self.given("1.2.3.4")
                (self.work / ".cargo" / "config.toml").write_text(text, encoding="utf-8")
                self.assert_refused("unreadable")


if __name__ == "__main__":
    unittest.main()
