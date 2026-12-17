# V. Hunter Adams (vha3@cornell.edu)
# Ideaflow License, see LICENSE-IDEAFLOW.
# Modified by Akhil Sankar for pico_secure_ota.

add_compile_options(-Wall
        -Wno-format          # int != int32_t as far as the compiler is concerned because gcc has int32_t as long int
        -Wno-unused-function # we have some for the docs that aren't called
        -Wno-maybe-uninitialized
        -Os)

add_executable(serial_bootloader)

target_sources(serial_bootloader PRIVATE bootloader.c)

pico_add_linker_script_override_path(serial_bootloader ${CMAKE_CURRENT_LIST_DIR}/linker
    FILES pico_flash_region.ld)

# Pull in our pico_stdlib which pulls in commonly used features
target_link_libraries(serial_bootloader pico_stdlib hardware_dma hardware_uart hardware_flash hardware_watchdog hardware_pwm)

# mbedtls for signature verification.
target_link_libraries(serial_bootloader pico_mbedtls)

# So the SDK's pico_mbedtls_config.h finds our bootloader/mbedtls_config.h
target_include_directories(serial_bootloader PRIVATE ${CMAKE_CURRENT_LIST_DIR})

# create map/bin/hex file etc.
pico_add_extra_outputs(serial_bootloader)
