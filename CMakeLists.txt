cmake_minimum_required(VERSION 3.16)
project(tcp_udp_packet_analyzer LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Enable compiler warnings
if(MSVC)
    add_compile_options(/W4)
else()
    add_compile_options(-Wall -Wextra -pedantic -O3)
endif()

# Directories
set(SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/src)
set(THIRDPARTY_DIR ${CMAKE_CURRENT_SOURCE_DIR}/thirdparty)

# Source files
set(SOURCES
    ${SRC_DIR}/main.cpp
    ${SRC_DIR}/capture.cpp
    ${SRC_DIR}/parser.cpp
    ${SRC_DIR}/flow_tracker.cpp
    ${SRC_DIR}/icmp_analyzer.cpp
    ${SRC_DIR}/scan_detector.cpp
    ${SRC_DIR}/metrics.cpp
    ${SRC_DIR}/utils.cpp
)

# Header files
set(HEADERS
    ${SRC_DIR}/capture.h
    ${SRC_DIR}/parser.h
    ${SRC_DIR}/flow_tracker.h
    ${SRC_DIR}/icmp_analyzer.h
    ${SRC_DIR}/scan_detector.h
    ${SRC_DIR}/metrics.h
    ${SRC_DIR}/utils.h
)

# Main Executable
add_executable(analyzer ${SOURCES} ${HEADERS})

# Include directories
target_include_directories(analyzer PRIVATE ${SRC_DIR} ${THIRDPARTY_DIR})

# Thread support
find_package(Threads REQUIRED)
target_link_libraries(analyzer PRIVATE Threads::Threads)

# Setup Libpcap / Npcap dependency
if(WIN32)
    # Windows Npcap SDK setup
    set(NPCAP_SDK_DIR "${THIRDPARTY_DIR}/npcap-sdk")
    target_include_directories(analyzer PRIVATE "${NPCAP_SDK_DIR}/Include")
    
    # Select architecture lib folder
    if(CMAKE_SIZEOF_VOID_P EQUAL 8)
        set(NPCAP_LIB_DIR "${NPCAP_SDK_DIR}/Lib/x64")
    else()
        set(NPCAP_LIB_DIR "${NPCAP_SDK_DIR}/Lib")
    endif()
    
    # Find libraries
    find_library(WPCAP_LIB NAMES wpcap PATHS ${NPCAP_LIB_DIR} NO_DEFAULT_PATH)
    find_library(PACKET_LIB NAMES Packet PATHS ${NPCAP_LIB_DIR} NO_DEFAULT_PATH)
    
    if(NOT WPCAP_LIB OR NOT PACKET_LIB)
        message(FATAL_ERROR "Npcap SDK libraries not found in ${NPCAP_LIB_DIR}")
    endif()
    
    target_link_libraries(analyzer PRIVATE ${WPCAP_LIB} ${PACKET_LIB} ws2_32)
    target_compile_definitions(analyzer PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00)
else()
    # Linux/Unix setup
    find_library(PCAP_LIB NAMES pcap REQUIRED)
    target_link_libraries(analyzer PRIVATE ${PCAP_LIB})
endif()
