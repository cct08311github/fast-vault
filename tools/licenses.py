#!/usr/bin/env python3
"""Writes licenses/third-party.txt: the licences of all that is linked into the
released program. With --check it writes nothing and fails if the file differs.

Only the standard library. The text does not depend on the computer: no local
paths, LF line ends, sorted.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "licenses" / "third-party.txt"
PACKAGE = "fast-vault"
TARGET = "x86_64-pc-windows-msvc"
# What a file with a licence in it is called, in any case.
NAMES = ("license", "licence", "copying", "copyright", "notice", "unlicense")

MIT = """MIT License

{holder}

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def cargo(*args):
    command = ["cargo", *args, "--locked"]
    return subprocess.run(
        command, cwd=ROOT, check=True, stdout=subprocess.PIPE, encoding="utf-8"
    ).stdout


def dependency_tree(edges):
    """Names and versions for the requested dependency kinds.

    `cargo tree` and not the graph of `cargo metadata`, which also has what only
    the features asked for by tests bring in.
    """
    tree = cargo(
        "tree", "--package", PACKAGE, "--target", TARGET,
        "--edges", edges, "--prefix", "none", "--format", "{p}",
    )
    found = set()
    for line in tree.splitlines():
        words = line.split()
        if words:
            found.add((words[0], words[1].removeprefix("v")))
    if not any(name == PACKAGE for name, _ in found):
        sys.exit(f"cargo tree did not include {PACKAGE}")
    return found


def linked():
    """Check the entire release build, but list only what is linked into the program."""
    # The exception in deny.toml is for tests only, never even a build script or macro.
    build = dependency_tree("normal,build")
    test_only = sorted({name for name, _ in build} & {"chrono", "keepass"})
    if test_only:
        sys.exit("test-only dependencies in the release build: " + ", ".join(test_only))
    return dependency_tree("normal,no-proc-macro")


def packages():
    """The third-party packages among them, as `cargo metadata` describes them."""
    data = json.loads(cargo("metadata", "--format-version", "1", "--filter-platform", TARGET))
    wanted = linked()
    found = [p for p in data["packages"] if (p["name"], p["version"]) in wanted]
    if len(found) != len(wanted):
        sys.exit("cargo tree and cargo metadata do not name the same packages")
    ours = [p for p in found if p["source"] is None]
    return sorted((p for p in found if p not in ours), key=lambda p: (p["name"], p["version"]))


def text_of(path):
    text = path.read_bytes().decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
    return text.strip("\n") + "\n"


def is_licence(name):
    return name.lower().startswith(NAMES) and not name.endswith((".rs", ".py"))


def licence_files(package):
    """(name, path) of the licence files that come with a package."""
    folder = Path(package["manifest_path"]).parent
    found = []
    for here, folders, files in os.walk(folder):
        folders.sort()
        for name in sorted(files):
            if is_licence(name):
                path = Path(here) / name
                found.append((path.relative_to(folder).as_posix(), path))
    if found or not package["source"].startswith("git+"):
        return found
    # A package of a repository with many of them: the licence is at its top.
    for parent in folder.parents:
        found = [(p.name, p) for p in sorted(parent.iterdir(), key=lambda p: p.name) if p.is_file() and is_licence(p.name)]
        if found or (parent / ".git").exists():
            return found
    return []


def standard(package):
    """For a package that brings no licence file: the standard text."""
    licence = package["license"] or ""
    words = licence.replace("(", " ").replace(")", " ").replace("/", " OR ").split()
    if "AND" not in words and "MIT" in words:
        holders = ", ".join(package["authors"])
        if not holders:
            sys.exit(f"{package['name']}: no licence file and nobody to name as holder of copyright")
        return [("標準 MIT 全文", MIT.format(holder=f"Copyright (c) {holders}"))]
    if "AND" not in words and "Apache-2.0" in words:
        return [("標準 Apache-2.0 全文", text_of(ROOT / "tools" / "Apache-2.0.txt"))]
    sys.exit(f"{package['name']}: no licence file, and no standard text for {licence!r}")


def source(package):
    if package["source"].startswith("git+"):
        return package["source"].removeprefix("git+")
    if not package["source"].startswith("registry+"):
        sys.exit(f"{package['name']}: unknown source")
    return f"https://crates.io/crates/{package['name']}/{package['version']}"


def generate():
    texts = {}  # text -> who it applies to, in order of first use
    listed = []

    def add(who, files):
        numbers = []
        for name, text in files:
            users = texts.setdefault(text, [])
            users.append(f"{who}（{name}）")
            numbers.append(f"{name} → 全文 {list(texts).index(text) + 1}")
        return numbers

    for package in packages():
        who = f"{package['name']} {package['version']}"
        entry = [who, f"  授權：{package['license']}", f"  來源：{source(package)}"]
        repository = package.get("repository")
        if repository and not package["source"].startswith("git+"):
            entry.append(f"  專案：{repository}")
        files = [(name, text_of(path)) for name, path in licence_files(package)]
        if not files:
            entry.append("  套件沒有附授權檔，以標準全文補上。")
            files = standard(package)
        entry += [f"  {line}" for line in add(who, files)]
        listed.append("\n".join(entry))

    who = "Rust 標準函式庫"
    entry = [
        who,
        "  授權：MIT OR Apache-2.0",
        "  來源：https://github.com/rust-lang/rust",
    ]
    files = [
        ("MIT 全文", MIT.format(holder="Copyright (c) The Rust Project Contributors")),
        ("Apache-2.0 全文", text_of(ROOT / "tools" / "Apache-2.0.txt")),
    ]
    entry += [f"  {line}" for line in add(who, files)]
    listed.append("\n".join(entry))

    rule = "=" * 78
    out = [
        "FastVault 使用的第三方元件與授權",
        "",
        f"範圍：發佈的 fast-vault（{TARGET}）連結的一般相依套件，不含只用於測試、建置的套件",
        "與程序巨集。本檔由 tools/licenses.py 產生，請勿手改。",
        "",
        rule,
        "一、元件清單",
        rule,
        "",
        "\n\n".join(listed),
        "",
        rule,
        "二、授權全文（相同的全文只印一次）",
        rule,
    ]
    for number, (text, users) in enumerate(texts.items(), 1):
        out += ["", rule, f"全文 {number}", "適用：" + "、".join(users), rule, "", text.rstrip("\n")]
    return ("\n".join(out) + "\n").encode("utf-8")


def main():
    if sys.argv[1:] not in ([], ["--check"]):
        sys.exit("usage: licenses.py [--check]")
    made = generate()
    if sys.argv[1:]:
        if not OUT.is_file() or OUT.read_bytes() != made:
            sys.exit("licenses/third-party.txt is out of date: run python tools/licenses.py")
        print("licenses/third-party.txt is up to date")
    else:
        OUT.parent.mkdir(exist_ok=True)
        OUT.write_bytes(made)
        print(f"wrote {OUT.relative_to(ROOT).as_posix()}")


if __name__ == "__main__":
    main()
