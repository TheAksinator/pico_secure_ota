add_executable(app)

target_sources(app PRIVATE app.c)

# Build for 0x10008000 (after the bootloader) and without boot2
pico_add_linker_script_override_path(app ${CMAKE_CURRENT_LIST_DIR}/linker
    FILES pico_flash_region.ld section_boot2.incl)

# hardware_watchdog for the "return to bootloader" reset on GP14
target_link_libraries(app pico_stdlib hardware_watchdog)

# printf over UART0 (GP0/GP1), not USB
pico_enable_stdio_usb(app 0)
pico_enable_stdio_uart(app 1)

# create map/bin/hex file etc.
pico_add_extra_outputs(app)
