#!/usr/bin/env python3
"""Upload every Checkpoint A test image and check the bootloader's response.

Run from the project root, with the bootloader flashed and minicom closed:
    python3 tests/make_test_images.py
    python3 tests/run_tests.py              all cases
    python3 tests/run_tests.py 03 10        only these cases

See tests/README.md for what each case checks.
"""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from loader import LineRejected, open_port, upload  # noqa: E402

TESTS = Path("build/tests")
LISTEN = 4      # seconds of UART output to collect after each upload (verify takes ~0.5 s)

BOOTS = ["Signature verification successful", "App running"]
BAD_HEADER = ["improper header", "waiting for upload"]
BAD_SIGNATURE = ["Signature verification failed", "waiting for upload"]
LINE_REJECTED = "LINE_REJECTED"     # the bootloader never acknowledges a line; loader gives up

# (case, lines that must appear in this order). Order matters: 06-09 need a good
# app from an earlier case, and every refused case destroys the app that was there.
# 12/13 are each followed by 01_good to prove the bootloader still works.
CASES = [
    ("01_good", BOOTS),
    ("06_wrong_base", BOOTS),
    ("07_wrong_start_block", BOOTS),
    ("08_eof_only", BOOTS),
    ("09_no_start_record", BOOTS),
    ("02_unsigned", BAD_HEADER),
    ("03_tampered_app", BAD_SIGNATURE),
    ("04_tampered_size", BAD_SIGNATURE),
    ("05_bad_header_size", BAD_HEADER),
    ("10_backwards", BAD_HEADER),
    ("11_outside_region", BAD_HEADER),
    ("12_long_line", LINE_REJECTED),
    ("01_good", BOOTS),     # the bootloader survived 12
    ("13_bad_length", LINE_REJECTED),
    ("01_good", BOOTS),     # survived 13; also leaves the board with a working app
]


def listen(ser, seconds):
    end = time.time() + seconds
    out = b""
    while time.time() < end:
        out += ser.read(ser.in_waiting or 1)
    return out.decode(errors="replace")


def check(output, expected):
    pos = 0
    for text in expected:
        pos = output.find(text, pos)
        if pos < 0:
            return False
    # A refused image must never reach the app
    return "App running" in expected or "App running" not in output


def main():
    only = sys.argv[1:]
    cases = [c for c in CASES if not only or c[0][:2] in only]
    passed = failed = 0

    with open_port() as ser:
        for name, expected in cases:
            lines = (TESTS / f"{name}.hex").read_text().splitlines(keepends=True)
            ser.timeout = 5             # waiting for the bootloader's 'A'/'B'
            try:
                upload(ser, lines, show_progress=False)
            except LineRejected as e:
                ok = expected == LINE_REJECTED
                passed += ok
                failed += not ok
                print(f"{'PASS' if ok else 'FAIL'}  {name}" + ("" if ok else f": {e}"))
                continue
            except TimeoutError as e:
                print(f"FAIL  {name}: {e}")
                failed += 1
                break       # the board is not answering; later cases can't run either
            if expected == LINE_REJECTED:
                print(f"FAIL  {name}: the bad line was accepted")
                failed += 1
                continue
            ser.timeout = 0.2           # short reads while collecting output
            output = listen(ser, LISTEN)
            ok = check(output, expected)
            passed += ok
            failed += not ok
            print(f"{'PASS' if ok else 'FAIL'}  {name}")
            if not ok:
                print("      expected, in order:", expected)
                print("      got:", " | ".join(l for l in output.splitlines() if l.strip()))

    skipped = len(cases) - passed - failed
    print(f"\n{passed} passed, {failed} failed" + (f", {skipped} not run" if skipped else ""))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
