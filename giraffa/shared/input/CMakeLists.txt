set(INPUT_SOURCES src/input_source.cxx)
set(INPUT_DEPENDS)

# Optional xkbcommon keymap service (Linux). Without it the built-in
# BasicKeymap table is used (any OS).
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
