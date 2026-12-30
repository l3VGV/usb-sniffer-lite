# Generated Cmake Pico project file

cmake_minimum_required(VERSION 3.13)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

#if(NOT CMAKE_BUILD_TYPE)
#    set(CMAKE_BUILD_TYPE Release)
#endif()

if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    # Apply -ggdb3 ONLY to this specific file
    set_source_files_properties(usb_snif_l2.c PROPERTIES 
        COMPILE_FLAGS "-ggdb3"
    )
endif()

# Initialise pico_sdk from installed location
# (note this can come from environment, CMake cache etc)

# == DO NOT EDIT THE FOLLOWING LINES for the Raspberry Pi Pico VS Code Extension to work ==
if(WIN32)
    set(USERHOME $ENV{USERPROFILE})
else()
    set(USERHOME $ENV{HOME})
endif()
set(sdkVersion 1.5.1)
set(toolchainVersion 13_2_Rel1)
set(picotoolVersion 2.0.0)
set(picoVscode ${USERHOME}/.pico-sdk/cmake/pico-vscode.cmake)
if (EXISTS ${picoVscode})
    include(${picoVscode})
endif()
# ====================================================================================
set(PICO_BOARD pico CACHE STRING "Board type")

# Pull in Raspberry Pi Pico SDK (must be before project)
include(pico_sdk_import.cmake)

project(usb_snif_l2 C CXX ASM)

# Initialise the Raspberry Pi Pico SDK
pico_sdk_init()

# Add executable. Default name is the project name, version 0.1

add_executable(usb_snif_l2 usb_snif_l2.c usb_descriptors.c lz4.c)

pico_set_program_name(usb_snif_l2 "usb_snif_l2")
pico_set_program_version(usb_snif_l2 "0.1")

# Dynamically switch binary execution style based on your active build profile
#if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    #pico_set_binary_type(usb_snif_l2 no_flash)
    pico_set_binary_type(usb_snif_l2 default)
#else()
    #pico_set_binary_type(usb_snif_l2 copy_to_ram)
#endif()

# Modify the below lines to enable/disable output over UART/USB

# Redirect ALL standard printf statements to the SWD/Semihosting pipeline
#if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    pico_enable_stdio_uart(usb_snif_l2 1)
#else()
#    pico_enable_stdio_uart(usb_snif_l2 0)
#endif()
pico_enable_stdio_usb(usb_snif_l2 0)


# Add the standard library to the build
target_link_libraries(usb_snif_l2
        pico_stdlib)

# Add the standard include files to the build
target_include_directories(usb_snif_l2 PRIVATE
        ${CMAKE_CURRENT_LIST_DIR}
)

# Add any user requested libraries
target_link_libraries(usb_snif_l2 
        hardware_dma
        hardware_pio
        hardware_interp
        hardware_timer
        hardware_watchdog
        hardware_clocks
        pico_multicore
        tinyusb_device
        tinyusb_board
        pico_unique_id  
        )

string(APPEND CMAKE_EXE_LINKER_FLAGS "-Wl,--print-memory-usage")

pico_add_extra_outputs(usb_snif_l2 cdc_device)

target_compile_definitions(usb_snif_l2 PRIVATE
    PICO_STACK_SIZE=4096
    PICO_CORE1_STACK_SIZE=4096
)

