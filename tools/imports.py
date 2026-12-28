#!/usr/bin/env python3
"""Lists the DLLs a Windows program imports, at load or delayed, and fails if
one of them is a C or C++ runtime that a computer may not have. A file that
cannot be read as expected fails as well. Only the standard library.
"""

import fnmatch
import struct
import sys

RUNTIMES = ("vcruntime*", "msvcp*", "msvcr*", "ucrtbase*", "concrt*", "api-ms-win-crt-*")


class Unreadable(Exception):
    pass


def unpack(data, at, form):
    size = struct.calcsize(form)
    if at < 0 or at + size > len(data):
        raise Unreadable("a structure lies outside the file")
    return struct.unpack_from(form, data, at)


def imports(data):
    """The names in the import table and in the delayed import table."""
    if data[:2] != b"MZ":
        raise Unreadable("not a program: no MZ")
    pe = unpack(data, 0x3C, "<I")[0]
    if data[pe : pe + 4] != b"PE\0\0":
        raise Unreadable("not a program: no PE")
    count, optional_size = unpack(data, pe + 6, "<H12xH")
    optional = pe + 24
    magic = unpack(data, optional, "<H")[0]
    if magic == 0x20B:  # PE32+
        base = unpack(data, optional + 24, "<Q")[0]
        directories = optional + 112
    elif magic == 0x10B:  # PE32
        base = unpack(data, optional + 28, "<I")[0]
        directories = optional + 96
    else:
        raise Unreadable("unknown optional header")
    entries = unpack(data, directories - 4, "<I")[0]
    if directories + 8 * entries > optional + optional_size:
        raise Unreadable("more directories than the header holds")
    sections = [
        unpack(data, optional + optional_size + 40 * n + 8, "<IIII") for n in range(count)
    ]

    def offset(address):
        for _, start, size, at in sections:
            if start <= address < start + size:
                return at + address - start
        raise Unreadable(f"address {address:#x} is in no section of the file")

    def name(address):
        start = offset(address)
        end = data.find(b"\0", start, start + 256)
        text = data[start:end] if end > start else b""
        if not text or not all(0x20 < byte < 0x7F for byte in text):
            raise Unreadable("a DLL name that cannot be read")
        return text.decode("ascii")

    def table(number, form):
        """The entries of a table, up to the empty one that ends it."""
        if number >= entries:
            return
        address = unpack(data, directories + 8 * number, "<I")[0]
        if not address:
            return
        size = struct.calcsize(form)
        while True:
            entry = unpack(data, offset(address), form)
            if not any(entry):
                return
            yield entry
            address += size

    names = [name(entry[3]) for entry in table(1, "<5I")]
    for attributes, address, *_ in table(13, "<8I"):
        # Old linkers wrote addresses in memory and not relative ones.
        names.append(name(address if attributes & 1 else address - base))
    if not names:
        raise Unreadable("no imports at all, which no Windows program has")
    return names


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: imports.py PROGRAM")
    try:
        with open(sys.argv[1], "rb") as file:
            names = imports(file.read())
    except (OSError, Unreadable) as error:
        sys.exit(f"cannot read the imports: {error}")
    for name in names:
        print(name)
    runtimes = [n for n in names if any(fnmatch.fnmatchcase(n.lower(), p) for p in RUNTIMES)]
    if runtimes:
        sys.exit(f"needs a C runtime that may be missing: {', '.join(runtimes)}")


if __name__ == "__main__":
    main()
