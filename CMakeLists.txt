cmake_minimum_required(VERSION 3.13)

# initialise the SDK based on PICO_SDK_PATH
# note: this must happen before project()
include(pico_sdk_import.cmake)

project(pico_secure_ota C CXX ASM)

# initialise the Raspberry Pi Pico SDK
pico_sdk_init()

# Adding subdirectories

add_subdirectory(bootloader)
add_subdirectory(app)
