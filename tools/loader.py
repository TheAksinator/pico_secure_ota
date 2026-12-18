#!/usr/bin/env python3
"""Upload an Intel HEX file to the serial bootloader.

Based on V. Hunter Adams' (vha3@cornell.edu) Python_loader.py.
Ideaflow License, see LICENSE-IDEAFLOW. Modified by Akhil Sankar for pico_secure_ota.

Run from the project root:
    python3 tools/loader.py                       uploads build/app/app_signed.hex
    python3 tools/loader.py build/tests/03_tampered_app.hex
Close minicom first: both would read the same serial port.
"""

import argparse
import time

import serial

DEFAULT_PORT = "/dev/serial/by-id/usb-Raspberry_Pi_Debug_Probe__CMSIS-DAP__E665485457556D30-if01"
DEFAULT_HEX = "build/app/app_signed.hex"
BAUD_RATE = 115200          # 4800 for Adams' infrared version
REPLY_TIMEOUT = 5           # seconds to wait for the bootloader's 'A'/'B'
RETRY_LIMIT = 10           # sends of the same line before giving up


class LineRejected(Exception):
    pass


def open_port(port=DEFAULT_PORT):
    return serial.Serial(port=port, baudrate=BAUD_RATE, parity=serial.PARITY_NONE,
                         stopbits=serial.STOPBITS_ONE, bytesize=serial.EIGHTBITS,
                         timeout=REPLY_TIMEOUT)


def read_reply(ser):
    reply = ser.read(1)
    if not reply:
        raise TimeoutError("no reply from the bootloader - is it in upload mode?")
    return reply


def upload(ser, lines, show_progress=True):
    # Send some hexlines with bad checksums to get into a known bootloader state
    for i in range(10):
        ser.write(b":020000041000EB\r")
        time.sleep(0.1)
        ser.read(1)

    # We've accumulated junk in the UART input buffer, clear it
    ser.reset_input_buffer()

    # Send one final bad checksum, which puts a single 'A' in our input buffer
    ser.write(b":020000041000EB\r")
    time.sleep(0.1)

    for counter, line in enumerate(lines, start=1):
        # Bootloader protocol: 'A' = "send me a line", 'B' = "that line passed its
        # checksum". A failed checksum gets no 'B', just the next 'A', so keep
        # sending the same line for as long as we read 'A' or until we exceed a
        # retry limit.
        retry = 0
        while True:
            if read_reply(ser) != b"A":
                break                   # 'B': the line was accepted
            if retry == RETRY_LIMIT:
                raise LineRejected(f"line {counter} rejected {RETRY_LIMIT} times: {line.strip()[:40]}")
            if show_progress:
                print(f" Progress: {counter * 100 // len(lines)} percent ", end="\r")
            ser.write(line.encode())
            retry += 1

    if show_progress:
        print()


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("hex", nargs="?", default=DEFAULT_HEX, help=f"default: {DEFAULT_HEX}")
    parser.add_argument("--port", default=DEFAULT_PORT)
    args = parser.parse_args()

    with open(args.hex) as f:
        lines = f.readlines()

    with open_port(args.port) as ser:
        upload(ser, lines)

        # Give the device a moment, then show what it says (it reboots after the upload)
        time.sleep(1)
        while ser.in_waiting > 0:
            print(ser.read(ser.in_waiting).decode(errors="replace"), end="")


if __name__ == "__main__":
    main()
