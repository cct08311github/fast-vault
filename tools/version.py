"""Prints the version of the program: FAST_VERSION of .cargo/config.toml, which the build gives to the program too.

Refuses a version that has not four parts, or whose first three are not the version in Cargo.toml.
"""
import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
# Four parts, without leading zeros: major, large feature, small feature or improvement, fix.
VERSION = re.compile(r"(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){3}")


def version():
    try:
        config = tomllib.loads((ROOT / ".cargo" / "config.toml").read_text(encoding="utf-8"))
        manifest = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        found = config["env"]["FAST_VERSION"]["value"]
        short = manifest["workspace"]["package"]["version"]
    except (OSError, ValueError, KeyError, TypeError):
        sys.exit("unreadable version of the program")
    if not isinstance(found, str) or not VERSION.fullmatch(found) or any(int(n) > 65535 for n in found.split(".")):
        sys.exit(f"missing or invalid version of the program: {found!r}")
    if found.rsplit(".", 1)[0] != short:
        sys.exit(f"the version {found} does not begin with {short} of Cargo.toml")
    return found


if __name__ == "__main__":
    print(version())
