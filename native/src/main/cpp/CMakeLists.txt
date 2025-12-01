# For more information about using CMake with Android Studio, read the
# documentation: https://d.android.com/studio/projects/add-native-code.html.
# For more examples on how to use CMake, see https://github.com/android/ndk-samples.

# Sets the minimum CMake version required for this project.
cmake_minimum_required(VERSION 3.22.1)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Hardening Flags
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wformat -Werror=format-security")
set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,-z,relro -Wl,-z,now -Wl,--no-undefined")

project("zero")

include_directories(
    tun
    core
    tcp
    analysis
    jni
)

add_library(${CMAKE_PROJECT_NAME} SHARED
        jni/native_interface.cpp
        tun/tun_io.cpp
        core/epoll_loop.cpp
        core/socket_bridge.cpp
        core/nat_table.cpp
        core/connection_entry.cpp
        core/socket_bridge.cpp
        core/policy_manager.cpp
        core/connection_worker_pool.cpp
        core/crash_handler.cpp
        core/garbage_collector.cpp
        core/mmap_logger.cpp
        tcp/tcp_reasm.cpp
        tcp/user_tcp.cpp
        tcp/user_tcp_v6.cpp
        udp/user_udp.cpp
        udp/user_udp_v6.cpp
        analysis/detection_bridge.cpp
)

# Map Android ABI to Rust target triple
if (ANDROID_ABI STREQUAL "arm64-v8a")
    set(RUST_TARGET "aarch64-linux-android")
elseif(ANDROID_ABI STREQUAL "armeabi-v7a")
    set(RUST_TARGET "armv7-linux-androideabi")
elseif(ANDROID_ABI STREQUAL "x86")
    set(RUST_TARGET "i686-linux-android")
elseif(ANDROID_ABI STREQUAL "x86_64")
    set(RUST_TARGET "x86_64-linux-android")
else()
    message(FATAL_ERROR "Unsupported ABI: ${ANDROID_ABI}")
endif()

# Define path to the static library produced by Cargo
set(ANALYSIS_LIB_PATH ${CMAKE_SOURCE_DIR}/../../../../analysis/target/${RUST_TARGET}/release/libzero_analysis.a)

# Add the pre-built static library
add_library(zero_analysis STATIC IMPORTED)
set_target_properties(zero_analysis PROPERTIES IMPORTED_LOCATION ${ANALYSIS_LIB_PATH})


target_link_libraries(${CMAKE_PROJECT_NAME}
        android
        log
        c++
        z
        m
        zero_analysis
)

# Note: Unit tests are located in ../../../tests/
# To build them, a separate executable target would be required, usually run via adb shell.