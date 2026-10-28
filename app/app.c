/**
 * V. Hunter Adams (vha3@cornell.edu)
 */

#include <stdio.h>
#include "pico/stdlib.h"
#include "hardware/watchdog.h"

#define BOOTLOAD_PIN 14


// GPIO ISR. Sends system back to bootloader
void gpio_callback() {
    watchdog_hw->scratch[0]=1 ;
    watchdog_reboot(0, 0, 1) ;
}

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
    while (true) {

        printf("App running\n");
        sleep_ms(1000);

    }

}
