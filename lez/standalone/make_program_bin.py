#!/usr/bin/env python3
"""Wraps a RISC Zero user ELF and a kernel ELF into a ProgramBinary (.bin).

Byte-for-byte what risc0-binfmt 3.0.6 `ProgramBinary::new(user_elf, kernel_elf).encode()`
writes (risc0-binfmt-3.0.6/src/elf.rs, `encode` and `ProgramBinaryHeader::encode`):

    b"R0BF" | u32le 1 | u32le len(header) | header | u32le len(user_elf) | user_elf | kernel_elf
    header = u32le 1 (one key-value pair) | u32le 8 | postcard(AbiVersion(V1Compat, "1.0.0"))

LEZ's wallet (`program-loader deploy --elf`) decodes this and refuses any kernel but
risc0-zkos-v1compat 2.2.3's V1COMPAT_ELF (lez/wallet/src/program_facades/program_loader.rs:174-178).

usage: make_program_bin.py <user.elf> <v1compat.elf> <out.bin>
       make_program_bin.py --split <program.bin>   (prints header, user ELF and kernel sizes)
"""
import hashlib
import struct
import sys

MAGIC = b"R0BF"
# postcard: enum variant 0 (AbiVersion), AbiKind variant 0 (V1Compat), semver as string "1.0.0"
HEADER = struct.pack("<II", 1, 8) + b"\x00\x00\x051.0.0"


def encode(user_elf: bytes, kernel_elf: bytes) -> bytes:
    return (MAGIC + struct.pack("<II", 1, len(HEADER)) + HEADER
            + struct.pack("<I", len(user_elf)) + user_elf + kernel_elf)


def split(blob: bytes):
    assert blob[:4] == MAGIC, "not a ProgramBinary"
    version, hlen = struct.unpack_from("<II", blob, 4)
    assert version == 1
    header = blob[12:12 + hlen]
    (ulen,) = struct.unpack_from("<I", blob, 12 + hlen)
    user = blob[16 + hlen:16 + hlen + ulen]
    kernel = blob[16 + hlen + ulen:]
    return header, user, kernel


def main() -> None:
    if len(sys.argv) == 3 and sys.argv[1] == "--split":
        header, user, kernel = split(open(sys.argv[2], "rb").read())
        print(f"header {header.hex()} user_elf {len(user)} bytes sha256 {hashlib.sha256(user).hexdigest()} "
              f"kernel {len(kernel)} bytes sha256 {hashlib.sha256(kernel).hexdigest()}")
        return
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    user = open(sys.argv[1], "rb").read()
    kernel = open(sys.argv[2], "rb").read()
    assert user[:4] == b"\x7fELF" and kernel[:4] == b"\x7fELF", "inputs must be ELF files"
    blob = encode(user, kernel)
    assert split(blob) == (HEADER, user, kernel)
    with open(sys.argv[3], "wb") as f:
        f.write(blob)
    print(f"{sys.argv[3]}: {len(blob)} bytes (user ELF {len(user)}, kernel {len(kernel)}), "
          f"sha256 {hashlib.sha256(blob).hexdigest()}")


if __name__ == "__main__":
    main()
