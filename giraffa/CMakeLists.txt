cmake_minimum_required(VERSION 3.24)

project(GiraffaDesktop
    VERSION 0.1.0
    LANGUAGES C CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(GiraffaHelpers)

# Где лежат исходники чужих библиотек, которых нет в этом дереве. В Nomad их
# скачивает сборка: версии закреплены в user-servers/ports/giraffa/recipe.toml.
set(GIRAFFA_EXTERN_DIR "${CMAKE_SOURCE_DIR}/extern" CACHE PATH "Sources of the third-party libraries")
if(NOT EXISTS "${GIRAFFA_EXTERN_DIR}/harfbuzz/CMakeLists.txt")
    message(FATAL_ERROR "No third-party sources in GIRAFFA_EXTERN_DIR (${GIRAFFA_EXTERN_DIR}): see tools/ci.sh")
endif()

# Регистр букв (to_upper и т. п.): Boost.Locale либо своя таблица Unicode.
if(NOT NOMAD AND EXISTS "${GIRAFFA_EXTERN_DIR}/boost/CMakeLists.txt")
    option(GIRAFFA_USE_BOOST_LOCALE "Case conversion by Boost.Locale" ON)
else()
    option(GIRAFFA_USE_BOOST_LOCALE "Case conversion by Boost.Locale" OFF)
endif()

# Сторонние библиотеки
add_subdirectory(extern)

# ASan + UBSan для собственного кода (используется tools/ci.sh --full)
option(GIRAFFA_SANITIZE "Build GiraffaDesktop with AddressSanitizer + UBSan" OFF)
if(GIRAFFA_SANITIZE AND NOT MSVC)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer
                        -fno-sanitize-recover=undefined)
    add_link_options(-fsanitize=address,undefined)
endif()

# Где программы ищут настройки, темы, шрифты и друг друга, когда работают.
if(NOMAD)
    set(GIRAFFA_RUNTIME_ROOT "/system/giraffa" CACHE STRING "Directory of the installed desktop")
    set(GIRAFFA_RUNTIME_APPS_DIR "${GIRAFFA_RUNTIME_ROOT}/apps")
    # nomad-clang links these by itself, so CMake has to be told of them.
    foreach(_lib crt1.o libc.a libmalloc.a libc++.a)
        list(APPEND GIRAFFA_RUNTIME_LIBS "${NOMAD_SDK}/lib/${_lib}")
    endforeach()
else()
    set(GIRAFFA_RUNTIME_ROOT "${CMAKE_SOURCE_DIR}")
    set(GIRAFFA_RUNTIME_APPS_DIR "${GIRAFFA_APPS_DIR}")
endif()

# Модули проекта
add_subdirectory(shared)
add_subdirectory(toolkit)
add_subdirectory(display)
add_subdirectory(examples)

if(NOMAD)
    include(cmake/GiraffaToolkit.cmake)
endif()

option(GIRAFFA_BUILD_TESTS "Build GiraffaDesktop tests" ON)
if(GIRAFFA_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
