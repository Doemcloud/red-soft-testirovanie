cmake_minimum_required(VERSION 3.16)
project(aleksey VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ── aleksey CLI ───────────────────────────────────────────────────────────────
add_executable(aleksey
    src/main.cpp
    src/qmp_client.cpp
)
target_include_directories(aleksey PRIVATE src)

# ── TCG Plugin ────────────────────────────────────────────────────────────────
# Требует QEMU headers: -DQEMU_INCLUDE_DIR=/path/to/qemu/include
if(DEFINED QEMU_INCLUDE_DIR)
    add_library(rst_plugin SHARED src/tcg_plugin.c)
    target_include_directories(rst_plugin PRIVATE ${QEMU_INCLUDE_DIR})
    target_compile_options(rst_plugin PRIVATE -fPIC)
    set_target_properties(rst_plugin PROPERTIES
        PREFIX ""
        OUTPUT_NAME "rst_plugin"
    )
    message(STATUS "TCG plugin will be built (QEMU headers: ${QEMU_INCLUDE_DIR})")
else()
    message(WARNING "QEMU_INCLUDE_DIR not set — TCG plugin will NOT be built")
endif()

install(TARGETS aleksey DESTINATION bin)
