#!/usr/bin/env python3
"""Argon2 vectors from the PHC reference C code (argon2-cffi), for tests/argon2.rs.

Run with a Python that has argon2-cffi; the seed is fixed, so the output is too.
"""
import pathlib
import random

from argon2.low_level import Type, hash_secret_raw

OUT = pathlib.Path(__file__).resolve().parent.parent / "crates/vault-core/tests/data/argon2_vectors.txt"


def main():
    rng = random.Random(20261224)
    lines = ["# type version m_kib t p password salt tag"]
    for i in range(240):
        kind = (Type.D, Type.ID)[i % 2]
        version = (0x10, 0x13)[i // 2 % 2]
        p = rng.randint(1, 8)
        low, high = 8 * p, 4096
        # Mostly small memory so the test stays fast, with some up to the maximum.
        m = rng.randint(low, high if i % 8 == 0 else 256)
        t = rng.randint(1, 5)
        password = rng.randbytes(32)
        salt = rng.randbytes(rng.randint(8, 64))
        tag = hash_secret_raw(password, salt, t, m, p, 32, kind, version)
        name = "d" if kind == Type.D else "id"
        lines.append(f"{name} {version} {m} {t} {p} {password.hex()} {salt.hex()} {tag.hex()}")
    OUT.write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
