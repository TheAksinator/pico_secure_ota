#!/usr/bin/env python3
"""Generate the Checkpoint A test images (good and malformed hex files).

Run from the project root, after building and signing:
    cmake --build --preset dev
    python3 tools/sign.py sign
    python3 tests/make_test_images.py

Writes build/tests/<case>.hex. See tests/README.md for what each case checks.
"""

import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from sign import (HEADER_SIZE, IMAGE_BASE, SIGNED_BIN, SIGNED_HEX,  # noqa: E402
                  hex_record, write_hex)

APP_HEX = Path("build/app/app.hex")
OUT = Path("build/tests")


def flip_byte(image, offset):
    image = bytearray(image)
    image[offset] ^= 0xFF       # XOR: guaranteed to change the byte, whatever it was
    return bytes(image)


def data_lines(hex_lines):
    return [i for i, line in enumerate(hex_lines) if line[7:9] == "00"]


def raw_record(rec):
    # Like hex_record, but takes the record bytes as they are (including the
    # length byte, which may lie) and appends a correct checksum
    return ":" + (rec + bytes([-sum(rec) & 0xFF])).hex().upper() + "\n"


def main():
    image = SIGNED_BIN.read_bytes()
    signed = SIGNED_HEX.read_text().splitlines(keepends=True)
    OUT.mkdir(parents=True, exist_ok=True)

    def save(name, lines):
        (OUT / f"{name}.hex").write_text("".join(lines))
        print(f"  {OUT / name}.hex")

    def save_image(name, data, base=IMAGE_BASE):
        write_hex(OUT / f"{name}.hex", base, data)
        print(f"  {OUT / name}.hex")

    print("writing:")

    # --- Should boot -------------------------------------------------------
    save("01_good", signed)

    # --- Refused by verifyImage() at boot ----------------------------------
    save("02_unsigned", APP_HEX.read_text().splitlines(keepends=True))
    save_image("03_tampered_app", flip_byte(image, HEADER_SIZE + 0x1000))

    # img_size one page smaller: passes the range check, but the hash then
    # covers different bytes than the ones that were signed
    smaller = bytearray(image)
    img_size = struct.unpack_from("<I", smaller, 0x08)[0]
    struct.pack_into("<I", smaller, 0x08, img_size - 256)
    save_image("04_tampered_size", bytes(smaller))

    bad_hsize = bytearray(image)
    struct.pack_into("<H", bad_hsize, 0x06, 128)
    save_image("05_bad_header_size", bytes(bad_hsize))

    # --- Upload refused before anything is written -------------------------
    # (the previously uploaded app must still boot afterwards)
    save_image("06_wrong_base", image, base=0x01001000)     # the missing-zero typo
    save_image("07_wrong_start_block", image, base=0x10020000)  # type-04 1002, never a start
    save("08_eof_only", [hex_record(0x01, 0, b"")])
    save("09_no_start_record", signed[1:])                   # drop the type-04 1001 line

    # --- Upload aborted midway ---------------------------------------------
    # (header sector was already erased -> boots into upload mode)
    lines = list(signed)
    d = data_lines(lines)
    lines[d[4]], lines[d[5]] = lines[d[5]], lines[d[4]]       # 0x50 before 0x40
    save("10_backwards", lines)

    lines = list(signed)
    eof = len(lines) - 1
    lines[eof:eof] = [hex_record(0x04, 0, (0x1000).to_bytes(2, "big")),    # bootloader block
                      hex_record(0x00, 0x0000, b"\x00" * 16)]
    save("11_outside_region", lines)

    # --- Line rejected by the parser (no 'B', loader gives up) -------------
    # (inserted mid-upload, after the start record and a few data lines)
    lines = list(signed)
    d = data_lines(lines)
    long_line = lines[d[4]].rstrip("\n") + "0" * 300 + "\n"     # ~340 chars vs a 44 B buffer
    lines.insert(d[4], long_line)
    save("12_long_line", lines)

    # 16 real data bytes, but the length byte claims 0xFF; the checksum is
    # computed over the lying record, so it passes the checksum check
    lines = list(signed)
    d = data_lines(lines)
    rec = bytearray(bytes.fromhex(lines[d[4]].strip()[1:])[:-1])  # drop ':' and checksum
    rec[0] = 0xFF
    lines.insert(d[4], raw_record(bytes(rec)))
    save("13_bad_length", lines)


if __name__ == "__main__":
    main()
