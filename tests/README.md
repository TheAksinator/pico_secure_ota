# Checkpoint A tests

Each case is a hex file uploaded through the bootloader with `tools/loader.py`. The files are
generated from the current signed build, so regenerate them after every app rebuild:

```
cmake --build --preset dev
python3 tools/sign.py sign
python3 tests/make_test_images.py      # -> build/tests/*.hex
```

After every upload the bootloader reboots, so the result shows on the UART.
For the "previous app still boots" cases, upload `01_good` first.

| # | Case | How it's made | Expected output | What it proves |
|---|---|---|---|---|
| 01 | good | `app_signed.hex` as is | `Signature verification successful`, `App running` | A correctly signed image boots |
| 02 | unsigned | plain `app.hex` (no header) | `Invalid image: improper header.`, waits for upload | Images without our header never run |
| 03 | tampered_app | one app byte flipped (offset 0x1100 in the image) | `Signature verification failed` | The signature covers every app byte |
| 04 | tampered_size | header `img_size` reduced by 256 | `Signature verification failed` | The header fields are signed too |
| 05 | bad_header_size | header `header_size` = 128 | `Invalid image: improper header.` | Header sanity checks run before the crypto |
| 06 | wrong_base | image hex addresses start at 0x01001000 (a missing-zero typo) | previous app boots | Data before a valid start-of-file is never written |
| 07 | wrong_start_block | image hex addresses start at 0x10020000 (type-04 `1002`) | previous app boots | Only the app's first block starts an upload |
| 08 | eof_only | just `:00000001FF` | previous app boots | EOF writes nothing unless an upload is active |
| 09 | no_start_record | `app_signed.hex` without its type-04 line | previous app boots | Data records before the start record are ignored |
| 10 | backwards | two data lines swapped (0x50 before 0x40) | `Invalid image: improper header.`, waits for upload | Lines going backwards abort the upload |
| 11 | outside_region | valid upload + a line at 0x10000000 before EOF | `Invalid image: improper header.`, waits for upload | Lines outside the app region abort the upload |
| 12 | long_line | a ~340-character line inserted mid-upload | line never acknowledged, loader gives up; the next `01_good` boots | Overlong lines can't overflow the 44-byte line buffer |
| 13 | bad_length | a 16-byte data line whose length byte claims 0xFF, with a matching checksum | line never acknowledged, loader gives up; the next `01_good` boots | The length byte is checked against the real line length before parsing |

Cases 06–11 are the bootloader-wiping bugs found during stage 1: before the upload checks, each of
them could erase or overwrite the bootloader itself (it ends up in BOOTSEL mode). Now they must leave
the bootloader working.

Why 10 and 11 end in upload mode rather than the old app: starting an upload erases the header
sector straight away, and the header page is only written at the very end. An aborted upload therefore
never leaves a valid-looking header behind.

Cases 12 and 13 are the parser bugs found while preparing the release: an overlong line overflowed
the line buffer, and a length byte larger than the data buffer overflowed that one. Both overwrite the
globals after the buffer, which include the upload state. A checksum doesn't stop case 13: anyone can
compute a valid checksum, so it only protects against transmission errors. The bootloader now rejects
both lines without acknowledging them, and the loader stops after 10 attempts at the same line.

Not covered yet: an image signed with a different key (needs a `--key` option in `sign.py`).
