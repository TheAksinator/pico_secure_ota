/**
 * Copyright (c) 2020 Raspberry Pi (Trading) Ltd.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <stdio.h>
#include "pico/stdlib.h"

int main() {
      stdio_init_all();
      printf("UART echo test ready\n");
      while (true) {
          int c = getchar_timeout_us(1000000);   // wait up to 1 s for a character
          if (c == PICO_ERROR_TIMEOUT) {
              printf("waiting...\n");            // proves Pico -> Zero works
          } else {
              printf("got '%c' (0x%02x)\n", c, c); // proves Zero -> Pico works
          }
      }
}

