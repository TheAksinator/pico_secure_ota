#!/usr/bin/env bash
# Open the Debug Probe's UART bridge (Pico GP0/GP1) at 115200 baud.
minicom -b 115200 -o -D /dev/serial/by-id/usb-Raspberry_Pi_Debug_Probe*-if01
