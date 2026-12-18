/**
 * V. Hunter Adams (vha3@cornell.edu)
 * Ideaflow License, see LICENSE-IDEAFLOW.
 * Modified by Akhil Sankar for pico_secure_ota.
 */

#include <stdio.h>
#include <string.h>
#include "pico/stdlib.h"
#include "hardware/dma.h"
#include "hardware/uart.h"
#include "hardware/flash.h"
#include "hardware/watchdog.h"
#include "hardware/pwm.h"

#include "mbedtls/sha256.h"
#include "mbedtls/ecdsa.h"
#include "pubkey.h"

#define BOOTLOAD_PIN 14

// UART configurations
#define UART_ID     uart0
#define BAUD_RATE   115200
#define DATA_BITS   8
#define STOP_BITS   1
#define PARITY      UART_PARITY_NONE

// We are using pins 0 and 1
#define UART_TX_PIN 0
#define UART_RX_PIN 1

// PWM to pin 15
#define PWM_PIN 15

// Length of our line buffer (bytes)
#define BUFFER_LEN 44

// Sector and page sizes for flash memory
#define SECTOR_SIZE 4096
#define PAGE_SIZE   256

// Application program offset in flash (32*1024)
// This should agree with the linker script for the
// application program.
#define PROGRAM_OFFSET 65536 

// The app's vector table, after the 256-byte image header.
#define APP_OFFSET (PROGRAM_OFFSET + 256)

// Delay between lines
#define UART_DELAY 81
#define UART_SMALL_DELAY 2

// For keeping track of where we are in programming/erasing flash
uint32_t programming_address ;
uint32_t erasure_address ;

// Line buffer
char line_buffer[BUFFER_LEN] = {0x00} ;
char dest_buffer[BUFFER_LEN] = {0x00} ;

// We'll claim a DMA channel
int dma_chan_1 ; // Performs checksum
int dma_chan_2 ; // Clears buffer
int dma_chan_3 ; // Clears flashbuffer
int dma_chan_4 ; // Copies flashbuffer to first_page_buffer

// For counting characters received
int char_count ;

// For zeroing-out receive buffer
char zeroval = 0x00 ;

// Recieved hexline buffers
unsigned char num_bytes ;
unsigned short address ;
unsigned short upper_address = 0 ; // Upper 16 address bits, from the last type-04 record
unsigned char hextype ;
char data_buffer[16] = {0} ;
unsigned char checksum ;

// Have we received the first type-04 record? Should we be writing data?
bool upload_active = false;

// Flash memory buffer and index
unsigned char flashbuffer[PAGE_SIZE] = {0} ;
unsigned char flashdex = 0 ;

// We're going to program the first page LAST, so we don't
// accidentally vector into a partially-programmed application
unsigned char first_page = 0 ;
unsigned char first_page_buffer[PAGE_SIZE] = {0} ;

// Type definition for the image header for verified boot
typedef struct {
    unsigned char magic[4];
    uint16_t header_version;
    uint16_t header_size;
    uint32_t img_size;
    uint32_t img_version;
    uint8_t  reserved[0xC0 - 0x10];
    unsigned char signature[64];
} img_header_t;

_Static_assert(sizeof(img_header_t) == 256, "header must match sign.py");


// Retrieve and buffer a line (ASCII). Return true if successful, and false if line too long
// THIS IS THE ONLY PLACE WHERE UART STUFF HAPPENS.
// If you want to acquire a new program via some other input
// (light? audio? TCP/UDP? IR?), modify this function.
bool getLine(char* buffer) {

    // Clear the buffer (DMA for speed)
    dma_channel_set_write_addr(dma_chan_2, buffer, true) ;
    dma_channel_wait_for_finish_blocking(dma_chan_2) ;

    // Count characters as we receive them
    char_count = 0 ;

    // Here's where we'll buffer a single character
    // (the first one is a colon, throw it away)
    char ch ;
    do {
        ch = uart_getc(UART_ID) ;
    } while (ch!=':') ;

    // For as long as we don't see a newline or carriage return . . .
    // NOTE TO FUTURE SELF: program could get stuck here.
    do {
        // Go get a character
        ch = uart_getc(UART_ID) ;
        // Buffer that character if the buffer can fit it (leaving space for the null byte)
        if (++char_count < BUFFER_LEN) {
            *buffer++ = ch ;
        }
        
    } while ((ch!='\n') && (ch!='\r')) ;

    // Null-terminate the string
    *buffer++ = 0 ;
    return char_count < BUFFER_LEN;
}

// Tranforms line from ASCII to binary reprentation
void transformLine(char* buffer) {

    // Iterator, top nibble, bottom nibble
    int i ;
    char top ;
    char bottom ;

    // Each character is a nibble, so loop to half the
    // number of characters that we counted
    for (i=0; i<(char_count>>1); i++) {

        // Get the top nibble (careful of ASCII offsets)
        if (buffer[i<<1] < 'A') top = buffer[i<<1] - '0' ;
        else top = buffer[i<<1] - 'A' + 10 ;

        // Get the bottom nibble (careful of ASCII offsets)
        if (buffer[(i<<1)+1] < 'A') bottom = buffer[(i<<1)+1] - '0' ;
        else bottom = buffer[(i<<1)+1] - 'A' + 10 ;

        // Mask the two nibbles into a byte
        buffer[i] = (top<<4) | bottom ;
    }

    // Zero-out the rest of the buffer
    while(i<BUFFER_LEN) {
        buffer[i] = 0x00 ;
        i += 1 ;
    }

}

// Performs a checksum on the received hex line and checks if the line is safe to parse
int checkLine(char* source_buffer, char* destination_buffer) {

    // Reset the sniff register to zero
    dma_sniffer_set_data_accumulator(0x00000000) ;

    // Reset DMA read and write addresses, trigger and wait for finish
    dma_channel_set_read_addr(dma_chan_1, source_buffer, false) ;
    dma_channel_set_write_addr(dma_chan_1, destination_buffer, true) ;
    dma_channel_wait_for_finish_blocking(dma_chan_1) ;


    // Check that the line really has the length it claims
    uint8_t length = destination_buffer[0];
    if (char_count != 2 * length + 11 || length > sizeof(data_buffer)) {
        return -1;
    }


    // Return 2's complement of LSB of checksum. If zero, check passed
    return ((~(dma_hw->sniff_data) + 0x1) & 0x000000FF) ;
}

// Parse the verified line into length, address, type, data, and checksum
void parseLine(char* buffer) {

    // Iterator
    int i ;

    // Grab length, address, hextype
    num_bytes = buffer[0] ;
    address = (buffer[1]<<8) | buffer[2] ;
    hextype = buffer[3] ;

    // Grab the data
    for (i=0; i<num_bytes; i++) {
        data_buffer[i] = buffer[i+4] ;
    }

    // Grab the checksum
    checksum = buffer[num_bytes+4] ;
}

// Acquire a single hexline. Return 1 if valid, 0 if line is invalid 
int acquireLine(char* source_buffer, char* destination_buffer) {

    // Did the checksum pass?
    int valid ;

    // "Please send me a line"
    uart_putc(UART_ID, 'A') ;

    // Get a raw line of ASCII characters
    if (!getLine(source_buffer)) {
        return 0;
    }

    // Transform those ASCII characters to binary
    transformLine(source_buffer) ;

    // Perform a checksum
    valid = checkLine(source_buffer, destination_buffer) ;

    // If passed, parse the line. Else return 0.
    if (!valid) {
        // "Advance your line counter"
        uart_putc(UART_ID, 'B') ;
        parseLine(destination_buffer) ;
        return 1 ;
    }
    else {
        return 0 ;
    }
}

// Initializes erasure address and programming address.
// Clears the flashbuffer, zeroes the flashdex.
// Erases the first sector of flash, and increments erasure
// address by the sector size (4096 bytes).
static inline void handleFileStart() {

    // Reset the erasure pointer
    erasure_address = PROGRAM_OFFSET ;

    // Reset the programming pointer
    programming_address = PROGRAM_OFFSET ;

    // Clear the flashbuffer
    dma_channel_set_write_addr(dma_chan_3, flashbuffer, true) ;
    dma_channel_wait_for_finish_blocking(dma_chan_3) ;

    // Reset the flashdex to 0
    flashdex = 0 ;

    // Erase the first sector (4096 bytes)
    flash_range_erase(erasure_address, SECTOR_SIZE) ;

    // Increment the erasure pointer by 4096 bytes
    erasure_address += SECTOR_SIZE ;

}

// Buffer one byte into the flashbuffer. If the flashbuffer is full, then
// write the buffer to flash memory at the programming address. If there's
// no more space in the erased sector of flash memory, then erase the next
// sector before programming.
static inline void pushByte(unsigned char byte) {

        // Store the byte into the flashbuffer.
        // Increment the flashdex. This will overflow from 255->0.
        flashbuffer[flashdex++] = byte ;

        // Did we just overflow to zero? If so, it's time to program
        // the buffer into flash memory.
        if (!flashdex) {
            // Is there space remaining in the erased sector? 
            // If so . . .
            if (programming_address < erasure_address) {

                // If this is the first page, copy it to the first_page_buffer
                // and reset first_page
                if (first_page) {
                    // Copy contents of flashbuffer to first_page_buffer
                    dma_channel_set_read_addr(dma_chan_4, flashbuffer, false) ;
                    dma_channel_set_write_addr(dma_chan_4, first_page_buffer, true) ;
                    dma_channel_wait_for_finish_blocking(dma_chan_4) ;
                    // Reset first_page
                    first_page = 0 ;
                }
                else {
                    // Program flash memory at the programming address
                    flash_range_program(programming_address, flashbuffer, PAGE_SIZE) ;
                }

                // Increment the programming address by page size (256 bytes)
                programming_address += PAGE_SIZE ;

                // Clear the flashbuffer. Flashdex autowraps to 0.
                dma_channel_set_write_addr(dma_chan_3, flashbuffer, true) ;
                dma_channel_wait_for_finish_blocking(dma_chan_3) ;
            }

            // If not . . .
            else {
                // Erase the next sector (4096 bytes)
                flash_range_erase(erasure_address, SECTOR_SIZE) ;

                // Increment the erasure pointer by 4096 bytes
                erasure_address += SECTOR_SIZE ;

                // Program flash memory at the programming address
                flash_range_program(programming_address, flashbuffer, PAGE_SIZE) ;

                // Increment the programming address by page size (256 bytes)
                programming_address += PAGE_SIZE ;

                // Clear the flashbuffer. Flashdex autowraps to 0.
                dma_channel_set_write_addr(dma_chan_3, flashbuffer, true) ;
                dma_channel_wait_for_finish_blocking(dma_chan_3) ;
            }
        }
}

// After we've received a data hexline, buffer its bytes into flash.
// The hex file may skip addresses (e.g. alignment padding between
// sections), so fill any forward gap with zeros first. Otherwise
// everything after the gap lands too early.
static inline void handleData() {

    if (!upload_active) {
        return;
    }

    // Full address of this line, and of the next byte we'd write
    uint32_t line_address = ((uint32_t)upper_address << 16) | address ;
    uint32_t next_address = XIP_BASE + programming_address + flashdex ;

    // Reject lines that go backwards or fall outside
    // the application region instead of silently appending them.
    bool bad_address = line_address < XIP_BASE + PROGRAM_OFFSET || line_address > XIP_BASE + PICO_FLASH_SIZE_BYTES - num_bytes
        || line_address < next_address;

    if (bad_address) {
        upload_active = false;
        return;
    }

    // Pad a forward gap, but only within flash. This is safe
    // as the addresses have been checked
    while (next_address < line_address) {
        pushByte(0x00) ;
        next_address += 1 ;
    }

    // Loop thru the data in the line we just received . . .
    for (int i = 0; i<num_bytes; i++) {
        pushByte(data_buffer[i]) ;
    }
}

// We may have a partially-full buffer when we get the end of file hexline.
// If so, write that last buffer to flash memory.
static inline void writeLastBuffer() {
    if (flashdex ==0) {
        return;
    }

    // Program the final flashbuffer.
    // Is there space remaining in the erased sector?
    // If so . . .
    if (programming_address < erasure_address) {
        // Program flash memory at the programming address
        flash_range_program(programming_address, flashbuffer, PAGE_SIZE) ;
    }

    // If not . . .
    else {
        // Erase the next sector (4096 bytes)
        flash_range_erase(erasure_address, SECTOR_SIZE) ;
        // Program flash memory at the programming address
        flash_range_program(programming_address, flashbuffer, PAGE_SIZE) ;
    }

}

// We program the first page LAST, since we use it to figure out if there's
// a valid program to vector into.
static inline void writeFirstPage() {
    flash_range_program(PROGRAM_OFFSET, first_page_buffer, PAGE_SIZE) ;
}

// Before branching to our application, we want to disable interrupts
// and release any resources that we claimed for the bootloader.
static inline void cleanUp() {

    // Disable systick
    // hw_set_bits((io_rw_32 *)0xe000e010, 0xFFFFFFFF);

    // Turn off interrupts (NVIC ICER, NVIC ICPR)
    hw_set_bits((io_rw_32 *)0xe000e180, 0xFFFFFFFF);
    hw_set_bits((io_rw_32 *)0xe000e280, 0xFFFFFFFF);

    // SysTick->CTRL &= ~1;

    // Free-up DMA
    dma_channel_cleanup(dma_chan_1) ;
    dma_channel_unclaim(dma_chan_1) ;
    dma_channel_cleanup(dma_chan_2) ;
    dma_channel_unclaim(dma_chan_2) ;
    dma_channel_cleanup(dma_chan_3) ;
    dma_channel_unclaim(dma_chan_3) ;

    // Disable the sniffer
    dma_sniffer_disable() ;

    uart_puts(UART_ID, "Branching\n") ;

    // Release UART and GPIO
    uart_deinit(UART_ID) ;
    gpio_deinit(BOOTLOAD_PIN) ;

}

// Set VTOR register, set stack pointer, and jump to the reset
// vector in our application. Basically copied from crt0.S.
static inline void handleBranch() {

    // In an assembly snippet . . .
    // Set VTOR register, set stack pointer, and jump to reset
    asm volatile (
    "mov r0, %[start]\n"
    "ldr r1, =%[vtable]\n"
    "str r0, [r1]\n"
    "ldmia r0, {r0, r1}\n"
    "msr msp, r0\n"
    "bx r1\n"
    :
    : [start] "r" (XIP_BASE + APP_OFFSET), [vtable] "X" (PPB_BASE + M0PLUS_VTOR_OFFSET)
    :
    );
}


// Verify the image and its signature
static bool verifyImage() {

    const img_header_t* img_header = (const img_header_t *) (XIP_BASE + PROGRAM_OFFSET);
    if (memcmp(img_header->magic, "POTA", 4) != 0) {
        uart_puts(UART_ID, "(VERIFIED BOOT) Invalid image: improper header.\n");
        return false;
    }
    
    if (img_header->header_size != 256) {
        uart_puts(UART_ID, "(VERIFIED BOOT) Invalid image: improper header.\n");
        return false;
    }

    if (img_header->img_size == 0 || img_header->img_size > PICO_FLASH_SIZE_BYTES - APP_OFFSET) {
        uart_puts(UART_ID, "(VERIFIED BOOT) Invalid image: Improper image size\n");
        return false;
    }

    // Now we hash the header (except signature) together with the app
    unsigned char hash[32];

    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, (const unsigned char*)(XIP_BASE + PROGRAM_OFFSET), 0xC0);
    mbedtls_sha256_update(&ctx, (const unsigned char*)(XIP_BASE + APP_OFFSET), img_header->img_size);
    mbedtls_sha256_finish(&ctx, hash);
    mbedtls_sha256_free(&ctx);

    //Now we check the signature
    unsigned char point[65] ;
    // Load the curve and our public key (0x04 = uncompressed point: x then y)
    mbedtls_ecp_group grp ;
    mbedtls_ecp_point Q ;
    mbedtls_mpi r, s ;
    mbedtls_ecp_group_init(&grp) ;
    mbedtls_ecp_point_init(&Q) ;
    mbedtls_mpi_init(&r) ;
    mbedtls_mpi_init(&s) ;

    point[0] = 0x04 ;
    for (int i = 0; i < 64; i++) point[i+1] = PUBKEY[i] ;

    int ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) ;
    if (!ret) ret = mbedtls_ecp_point_read_binary(&grp, &Q, point, sizeof(point)) ;

    // first 32 bytes of signature are r, and the last 32 bytes are s
    if (!ret) ret = mbedtls_mpi_read_binary(&r, img_header->signature, 32) ;
    if (!ret) ret = mbedtls_mpi_read_binary(&s, img_header->signature + 32, 32) ;
    if (!ret) ret = mbedtls_ecdsa_verify(&grp, hash, sizeof(hash), &Q, &r, &s);

    mbedtls_mpi_free(&s) ;
    mbedtls_mpi_free(&r) ;
    mbedtls_ecp_point_free(&Q) ;
    mbedtls_ecp_group_free(&grp) ;

    if (ret) {
        uart_puts(UART_ID, "(VERIFIED BOOT) Signature verification failed\n");
        return false;
    } else {
        uart_puts(UART_ID, "(VERIFIED BOOT) Signature verification successful\n");
        return true;
    }
} 


// Convert a nibble to an ASCII value
unsigned char numToHex(unsigned char binary_value) {
    switch(binary_value)
    {
        case 0:
            return 48 ;
            break ;
        case 1:
            return 49 ;
            break ;
        case 2:
            return 50 ;
            break ;
        case 3:
            return 51 ;
            break ;
        case 4:
            return 52 ;
            break ;
        case 5:
            return 53 ;
            break ;
        case 6:
            return 54 ;
            break ;
        case 7:
            return 55 ;
            break ;
        case 8:
            return 56 ;
            break ;
        case 9:
            return 57 ;
            break ;
        case 10:
            return 65 ;
            break ;
        case 11:
            return 66 ;
            break ;
        case 12:
            return 67 ;
            break ;
        case 13:
            return 68 ;
            break ;
        case 14:
            return 69 ;
            break ;
        case 15:
            return 70 ;
            break ;
        default:
            return 0 ;
            break ;
    }
}


// Main (runs on core 0)
int main() {

    gpio_init(BOOTLOAD_PIN) ;
    gpio_pull_up(BOOTLOAD_PIN) ;

    // Initialize the UART channel
    uart_init(UART_ID, BAUD_RATE) ;

    // Set our data format
    uart_set_format(UART_ID, DATA_BITS, STOP_BITS, PARITY);

    // Turn off FIFO's - we want to do this character by character
    uart_set_fifo_enabled(UART_ID, false);

    // Set the TX and RX pins by using the function select on the GPIO
    gpio_set_function(UART_TX_PIN, GPIO_FUNC_UART);
    gpio_set_function(UART_RX_PIN, GPIO_FUNC_UART);

    gpio_pull_up(UART_RX_PIN) ;


    // Did the application send us back to the bootloader?
    // If so, reset WD scratch and go to the bootloader
    if (watchdog_hw->scratch[0]) {
        watchdog_hw->scratch[0] = 0 ;
    }

    // If not, verify the image against the signature to determine 
    // whether there's a verified application to which we can branch.
    else if (verifyImage()) {

                // If not, are we supposed to enter the bootloader anyway?
                if (gpio_get(BOOTLOAD_PIN)) {
                    uart_tx_wait_blocking(UART_ID);
                    uart_deinit(UART_ID);
                    gpio_deinit(BOOTLOAD_PIN) ;
                    handleBranch() ;
                }

    }
    // There isn't a valid application, go to the bootloader!

    // Initialize PWM
    // Tell GPIO 0 and 1 they are allocated to the PWM
    gpio_set_function(PWM_PIN, GPIO_FUNC_PWM);
    // Find out which PWM slice is connected to GPIO 0 (it's slice 0)
    uint slice_num = pwm_gpio_to_slice_num(PWM_PIN);
    // Set period of 4 cycles (0 to 3 inclusive)
    pwm_set_wrap(slice_num, 2232);
    // Set initial B output high for three cycles before dropping
    pwm_set_chan_level(slice_num, PWM_CHAN_B, 1116);
    // Set the PWM running
    pwm_set_enabled(slice_num, true);


    // Claim a few DMA channels
    dma_chan_1 = dma_claim_unused_channel(true) ;
    dma_chan_2 = dma_claim_unused_channel(true) ;
    dma_chan_3 = dma_claim_unused_channel(true) ;
    dma_chan_4 = dma_claim_unused_channel(true) ;

    // Configure the first channel (performs checksum)
    dma_channel_config c1 = dma_channel_get_default_config(dma_chan_1);
    channel_config_set_transfer_data_size(&c1, DMA_SIZE_8);
    channel_config_set_read_increment(&c1, true); 
    channel_config_set_write_increment(&c1, true); 

    dma_channel_configure(
        dma_chan_1,         // Channel to be configured
        &c1,                // The configuration we just created
        dest_buffer,        // write address
        line_buffer,        // The initial read address
        BUFFER_LEN,         // Number of transfers; in this case each is 1 byte.
        false               // Don't start immediately.
    );

    // Configure the second channel (clears ascii buffer)
    dma_channel_config c2 = dma_channel_get_default_config(dma_chan_2); 
    channel_config_set_transfer_data_size(&c2, DMA_SIZE_8);
    channel_config_set_read_increment(&c2, false); 
    channel_config_set_write_increment(&c2, true); 

    dma_channel_configure(
        dma_chan_2,         // Channel to be configured
        &c2,                // The configuration we just created
        line_buffer,        // write address
        &zeroval,           // read address
        BUFFER_LEN,         // Number of transfers; in this case each is 1 byte.
        false               // Don't start immediately.
    );

    // Configure the sniffer!
    dma_sniffer_enable(dma_chan_1, 0x0F, true);
    hw_set_bits(&dma_hw->sniff_data, 0x0);

    // Configure the third channel (clears flashbuffer)
    dma_channel_config c3 = dma_channel_get_default_config(dma_chan_3); 
    channel_config_set_transfer_data_size(&c3, DMA_SIZE_8);
    channel_config_set_read_increment(&c3, false); 
    channel_config_set_write_increment(&c3, true); 

    dma_channel_configure(
        dma_chan_3,         // Channel to be configured
        &c3,                // The configuration we just created
        flashbuffer,        // write address
        &zeroval,           // read address
        PAGE_SIZE,          // Number of transfers; in this case each is 1 byte.
        false               // Don't start immediately.
    );

    // Configure the fourth channel (copies flashbuffer to first_page_buffer)
    dma_channel_config c4 = dma_channel_get_default_config(dma_chan_4);
    channel_config_set_transfer_data_size(&c4, DMA_SIZE_8); 
    channel_config_set_read_increment(&c4, true); 
    channel_config_set_write_increment(&c4, true); 

    dma_channel_configure(
        dma_chan_4,         // Channel to be configured
        &c4,                // The configuration we just created
        first_page_buffer,  // write address
        flashbuffer,        // read address
        PAGE_SIZE,          // Number of transfers; in this case each is 1 byte.
        false               // Don't start immediately.
    );

    // Waiting for start of program

    uart_puts(UART_ID, "Bootloader: waiting for upload\n");

    // Loop
    while (true) {


        // Go acquire and parse a new hexline, making sure it passes checksum
        if (acquireLine(line_buffer, dest_buffer)) {

            // Which type of hexline did we receive?
            switch(hextype)
            {
                // DATA
                case 0x00:
                    handleData() ;
                    break ;

                // END OF FILE
                case 0x01:

                    // Write last buffer
                    if (upload_active) {
                        writeLastBuffer() ;
                        writeFirstPage() ;
                    }
                    cleanUp() ;

                    // Stop the PWM running
                    pwm_set_enabled(slice_num, false);
                    gpio_deinit(PWM_PIN) ;

                    watchdog_reboot(0, 0, 0);

                    while(true) { tight_loop_contents(); }

                // EXTENDED LINEAR ADDRESS
                // Sets the upper 16 address bits. A file emits one of these
                // again whenever it crosses a 64 KB boundary, so only the
                // one selecting the app's first block means "start of file".
                case 0x04:
                    upper_address = ((unsigned char)data_buffer[0] << 8) |
                                     (unsigned char)data_buffer[1] ;
                    if (upper_address == ((XIP_BASE + PROGRAM_OFFSET) >> 16)) {
                        first_page = 1 ;
                        handleFileStart() ;
                        upload_active = true;
                    }
                    break ;

                // ANYTHING ELSE
                default:
                    break ;
            }
        }
        else {
            // Our checksum has failed! 
        }
    }
}

