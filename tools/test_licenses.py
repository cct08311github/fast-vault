"""Regression tests for the dependency check used by Windows release builds."""

import unittest
from unittest.mock import patch

if __package__:
    from . import licenses
else:
    import licenses


class ReleaseDependencies(unittest.TestCase):
    root = "fast-vault v1.0.0\n"

    def test_rejects_either_reference_dependency(self):
        for name in ("keepass", "chrono"):
            with self.subTest(package=name), patch.object(licenses, "cargo") as cargo:
                cargo.return_value = self.root + f"{name} v0.1.0\n"
                with self.assertRaisesRegex(SystemExit, name):
                    licenses.linked()

    def test_checks_build_tools_without_listing_them_as_linked(self):
        with patch.object(licenses, "cargo") as cargo:
            linked = self.root + "time v0.3.55\n"
            cargo.side_effect = [linked + "tool v1.0.0\n", linked]
            self.assertEqual(licenses.linked(), {("fast-vault", "1.0.0"), ("time", "0.3.55")})
            edges = []
            for call in cargo.call_args_list:
                args = call.args
                self.assertEqual(args[args.index("--target") + 1], "x86_64-pc-windows-msvc")
                edges.append(args[args.index("--edges") + 1])
            self.assertEqual(edges, ["normal,build", "normal,no-proc-macro"])

    def test_missing_release_package_stops_the_check(self):
        with patch.object(licenses, "cargo", return_value="time v0.3.55\n"):
            with self.assertRaisesRegex(SystemExit, "fast-vault"):
                licenses.linked()


if __name__ == "__main__":
    unittest.main()
