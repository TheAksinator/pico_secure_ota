/**
 * V. Hunter Adams (vha3@cornell.edu)
 * Ideaflow License, see LICENSE-IDEAFLOW.
 * Modified by Akhil Sankar for pico_secure_ota.
 */

#include <stdio.h>
#include "pico/stdlib.h"
#include "hardware/watchdog.h"

#define BOOTLOAD_PIN 14
#define UART_ID uart0


// GPIO ISR. Sends system back to bootloader
void rebootToBootloader() {
    watchdog_hw->scratch[0]=1 ;
    watchdog_reboot(0, 0, 1) ;
    while (true) {
        tight_loop_contents();
    }
}

void gpio_callback(uint gpio, uint32_t events) { rebootToBootloader(); }

// Main (runs on core 0)
int main() {

    // Route printf to UART0 (GP0/GP1), the same wire the bootloader uses
    stdio_init_all();

    // Initialize the return to loader pin
    gpio_init(BOOTLOAD_PIN) ;
    gpio_pull_up(BOOTLOAD_PIN) ;

    // Configure GPIO interrupt
    gpio_set_irq_enabled_with_callback(BOOTLOAD_PIN, GPIO_IRQ_EDGE_FALL, true, &gpio_callback);

    // Loop
    char count = 0;
    while (true) {
        if (count == 0) {
            printf("App running\n");
        }
        while (uart_is_readable(UART_ID)) {
            char c = uart_getc(UART_ID);
            if (c == ':') {
                rebootToBootloader();
            }
        }
        count = (count + 1) % 100;
        sleep_ms(10);

    }

}
