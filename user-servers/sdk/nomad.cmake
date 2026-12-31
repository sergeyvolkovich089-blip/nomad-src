# CMake toolchain file of the Nomad SDK, for native C and C++20 programs:
#   cmake -S . -B build -G Ninja -DCMAKE_TOOLCHAIN_FILE=<sdk>/share/cmake/nomad.cmake
# The compiler is the SDK's nomad-clang; it needs the zig named in share/zig-version,
# in PATH or in $ZIG.
set(CMAKE_SYSTEM_NAME Nomad)
set(CMAKE_SYSTEM_PROCESSOR x86_64)

get_filename_component(NOMAD_SDK "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
set(NOMAD_SDK "${NOMAD_SDK}" CACHE PATH "Nomad SDK")
set(CMAKE_C_COMPILER "${NOMAD_SDK}/bin/nomad-clang" compile)
set(CMAKE_CXX_COMPILER "${NOMAD_SDK}/bin/nomad-clang" compile --cxx)

# The scanner for C++20 modules is another compiler, which does not know these.
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)

# Platform/Nomad.cmake: how things are linked.
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_LIST_DIR}")

# Nothing of the machine that builds: its libraries are for another system.
set(CMAKE_FIND_ROOT_PATH "${NOMAD_SDK}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
