set(INPUT_SOURCES src/input_source.cxx src/table_keymap.cxx)
set(INPUT_DEPENDS)

# The layouts are the system's: its library on Nomad, its sources elsewhere.
if(NOMAD)
    list(APPEND INPUT_DEPENDS "${NOMAD_SDK}/lib/libkeymap.a")
else()
    set(KEYMAP_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../user-servers/native/libkeymap")
    add_library(nomad_keymap STATIC "${KEYMAP_DIR}/src/keymap.c" "${KEYMAP_DIR}/src/layouts.c")
    target_include_directories(nomad_keymap PUBLIC "${KEYMAP_DIR}/include")
    set_target_properties(nomad_keymap PROPERTIES C_STANDARD 23 POSITION_INDEPENDENT_CODE ON)
    list(APPEND INPUT_DEPENDS nomad_keymap)
endif()

# Optional xkbcommon (Linux): the text Wayland apps read their keymap from.
find_package(PkgConfig QUIET)
set(GIRAFFA_XKBCOMMON_ENABLED OFF)
if(PkgConfig_FOUND)
    pkg_check_modules(XKBCOMMON QUIET IMPORTED_TARGET xkbcommon)
    if(XKBCOMMON_FOUND)
        set(GIRAFFA_XKBCOMMON_ENABLED ON)
        list(APPEND INPUT_SOURCES src/xkb_keymap_service.cxx)
        list(APPEND INPUT_DEPENDS PkgConfig::XKBCOMMON)
    endif()
endif()

giraffa_add_module(input
    SOURCES
        ${INPUT_SOURCES}
    DEPENDS
        ${INPUT_DEPENDS}
)

if(GIRAFFA_XKBCOMMON_ENABLED)
    target_compile_definitions(input PRIVATE GIRAFFA_HAS_XKBCOMMON=1)
endif()
