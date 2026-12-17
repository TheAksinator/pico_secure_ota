# pico_secure_ota

Software verified boot for the RP2040 (Raspberry Pi Pico W): the bootloader only runs application
images signed with ECDSA P-256. Images are uploaded over UART, and every image is checked on every boot.

This is **Checkpoint A** of a larger project: a secure over-the-air update system for the Pico W.
See [Roadmap](#roadmap).

## Credits

Built on **V. Hunter Adams' serial bootloader** for the RP2040
([Hunter-Adams-RP2040-Demos/Bootloaders/Serial_bootloader](https://github.com/vha3/Hunter-Adams-RP2040-Demos/tree/master/Bootloaders/Serial_bootloader)).
His code does the core of the bootloader: receiving Intel HEX over UART, the A/B handshake with
the Python loader, buffering and writing flash, and handing over to the application. The files
derived from his code carry his name and are under his license (see [License](#license)).

Added in this project:
- a signed image header, a signing tool, and signature verification at boot (using mbedtls from the Pico SDK)
- checks that reject malformed uploads before they reach flash 
- a fix for hex record addresses being ignored in Adams' original bootloader (gaps in the hex file shifted the app)
- a test suite of good and malicious images
- the port to the Pico W and the current Pico SDK (2.x)

## How it works

For a thorough explanation of how to write a custom bootloader for the RPi pico one can refer to [V. Hunter Adams' guide](https://vanhunteradams.com/Pico/Bootloader/Bootloader.html#Preliminary-reading).

### Flash layout

```
0x10000000  ┌──────────────────────────┐
            │ bootloader (64 KB)       │  boot2 + bootloader + mbedtls + public key
0x10010000  ├──────────────────────────┤
            │ image header (256 B)     │  magic bytes, sizes, version, signature
0x10010100  ├──────────────────────────┤
            │ application              │  vector table first (VTOR needs 256-byte alignment,
            │                          │  hence the header being exactly 256 B)
            │                          │
0x10200000  └──────────────────────────┘  end of 2 MB flash
```

### Image header

All fields little-endian.

| Offset | Field | Value |
|---|---|---|
| 0x00 | magic | `"POTA"` |
| 0x04 | header_version (u16) | 1 |
| 0x06 | header_size (u16) | 256 |
| 0x08 | img_size (u32) | application bytes after the header |
| 0x0C | img_version (u32) | 0 (reserved for anti-rollback) |
| 0x10–0xBF | reserved | zeros |
| 0xC0 | signature r | 32 bytes, big-endian |
| 0xE0 | signature s | 32 bytes, big-endian |

The signature covers `header[0x00..0xC0)` followed by the application, so the header fields are
signed too: changing `img_size` breaks the signature just like changing an application byte.

### Boot flow

```
reset
  │
  ├─ app asked for the bootloader? (watchdog scratch register) ──► upload mode
  │
  ├─ verifyImage():
  │     header sane? (magic, header_size, img_size within flash)
  │     SHA-256 over header[0..0xC0) + app
  │     ECDSA P-256 verify against the public key built into the bootloader
  │        │
  │        ├─ fail ──► upload mode
  │        └─ ok ──► GP14 grounded? ──► upload mode
  │                        └─ no ──► jump to the app
  │
upload mode: receive hex over UART, write flash, reboot (the new image is verified on that boot)
```

Only the **public** key is stored on the device. The private key remains on the build machine
(`keys/signing_key.pem`, git-ignored).

### Upload safety

The original loader trusted the addresses in the hex file. During testing, a hex file with a typo
in its base address overwrote the bootloader itself, and the board fell back to BOOTSEL mode. Now:

- data is only written after the record that starts the application region (after a type-04 record selecting the first block `0x1001`)
- a line outside the application region, or going backwards, aborts the upload
- an end-of-file record without an active upload writes nothing
- after the upload, the board reboots, so a new image goes through the same verification as any other boot

The running application returns control to the bootloader when it sees a `:` on the UART (the start
of a hex line), so uploads don't need a button press. Grounding GP14 does the same.

## Hardware

- Raspberry Pi Pico W
- Raspberry Pi Debug Probe (any 3.3 V USB-UART adapter works), connected to UART0: GP0 (TX), GP1 (RX), GND
- optional: a wire or button from GP14 to GND, to return to the bootloader by hand

## Build and use

Requirements: Pico SDK 2.x, `arm-none-eabi-gcc`, CMake, Python 3 with `cryptography` and `pyserial`.

```
cmake --preset dev
cmake --build --preset dev                 # builds build/bootloader and build/app
```

Once, generate a signing key (writes `keys/signing_key.pem` and `bootloader/pubkey.h`), then rebuild
so the bootloader contains the public key:

```
python3 tools/sign.py keygen
cmake --build --preset dev
```

Flash the bootloader once (hold BOOTSEL while plugging in, then copy
`build/bootloader/serial_bootloader.uf2` to the drive, or use picotool).

After every application build, sign and upload:

```
python3 tools/sign.py sign                 # -> build/app/app_signed.hex
python3 tools/sign.py verify               # optional: checks the signature on the host
python3 tools/loader.py                    # upload over UART (close any serial monitor first)
./read_probe_out.sh                        # watch the UART output
```

Expected output after a good upload:

```
(VERIFIED BOOT) Signature verification successful
App running
```

## Testing

`tests/` generates 11 good and malformed images from the current signed build and uploads each one
to the board, checking the bootloader's UART output:

```
python3 tests/make_test_images.py
python3 tests/run_tests.py
```

The cases cover unsigned images, a flipped application byte, a changed header field, and the
malformed uploads that could previously erase the bootloader. All 12 runs pass on hardware.
See [tests/README.md](tests/README.md) for what each case does and proves.

## Numbers

| | |
|---|---|
| Bootloader size | ~38.6 KB of its 64 KB (SHA-256 + ECDSA P-256 add ~21.7 KB) |
| ECDSA P-256 verify | 521 ms (Cortex-M0+ at 125 MHz, mbedtls, no assembly optimisations) |

## Security notes

**What this protects against:**
- running an unsigned or modified image delivered through the update channel
- corrupted or malformed uploads overwriting the bootloader
- an attacker who reads the flash: it only contains the public key, which can't be used to sign

**What it does not protect against:**
- **Physical access.** The RP2040 has no hardware secure boot: no signature check in the boot ROM,
  no OTP for keys, and BOOTSEL and SWD cannot be disabled. Anyone with the board in hand can replace
  the bootloader itself. This is *software* verified boot. The RP2350 (Pico 2) adds boot ROM
  signature checks and OTP, which would close this gap.
- **Downgrades.** An older, correctly signed image is accepted (`img_version` is reserved for this).
- **A failed upload.** There is a single application slot, and an upload erases it first. An
  interrupted or rejected upload leaves the board in upload mode with no application.
- **Confidentiality.** Images are signed, not encrypted.
- **A leaked private key**, fault injection and side channels.

**Known issue:** `getLine()` has no length limit, so an overlong hex line can overflow the line buffer
(marked `TODO` in `bootloader.c`).

## Roadmap

| Checkpoint | Goal | Status |
|---|---|---|
| A | Verified boot: signed images over UART | done |
| B | Fail-safe updates: A/B slots, power-cut safety, rollback to the last good image | planned |
| C | Over-the-air: anti-rollback versions, updates over Wi-Fi, threat model, RP2040 vs RP2350 | planned |

## License

This repository uses two licenses:

- **Files derived from V. Hunter Adams' serial bootloader** (`bootloader/bootloader.c`,
  `bootloader/CMakeLists.txt`, `app/app.c`, `tools/loader.py`) are under his
  [Ideaflow License](https://vanhunteradams.com/Ideaflow/About.html) and are published with his
  permission. See [LICENSE-IDEAFLOW](LICENSE-IDEAFLOW).
- **Everything else** is under the MIT License. See [LICENSE](LICENSE).

mbedtls is not included in this repository. It comes from the Pico SDK under its own license (Apache-2.0 or GPL-2.0-or-later).
