# Cross-building for Nomad (native C++ runtime, no libposix):
#   cmake -S . -B build-nomad -G Ninja -DCMAKE_TOOLCHAIN_FILE=cmake/nomad.cmake \
#         -DNOMAD_SDK=<nomad>/out/common/sdk -DGIRAFFA_HOST_FLATC=<flatc of this machine>
# The SDK's own toolchain file, and what this project must not look for.
list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES NOMAD_SDK)

if(NOT NOMAD_SDK AND DEFINED ENV{NOMAD_SDK})
    set(NOMAD_SDK "$ENV{NOMAD_SDK}")
endif()
if(NOT EXISTS "${NOMAD_SDK}/share/cmake/nomad.cmake")
    message(FATAL_ERROR "NOMAD_SDK must name the SDK (scripts/build.py sdk), got \"${NOMAD_SDK}\"")
endif()
include("${NOMAD_SDK}/share/cmake/nomad.cmake")

set(CMAKE_DISABLE_FIND_PACKAGE_PkgConfig ON)
set(CMAKE_DISABLE_FIND_PACKAGE_Vulkan ON)
set(CMAKE_DISABLE_FIND_PACKAGE_OpenGL ON)
