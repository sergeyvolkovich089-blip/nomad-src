# Wayland server frontend: runs ordinary Wayland apps inside GiraffaDesktop.
# Linux-only and optional: built when libwayland-server, wayland-protocols and
# wayland-scanner are present; defines GIRAFFA_HAS_WAYLAND_SERVER for users.
find_package(PkgConfig QUIET)
set(GIRAFFA_WAYLAND_SERVER_ENABLED OFF)
if(PkgConfig_FOUND)
    pkg_check_modules(WL_SERVER QUIET IMPORTED_TARGET wayland-server xkbcommon)
    pkg_check_modules(WL_PROTOS QUIET wayland-protocols)
    find_program(WL_SCANNER_EXE wayland-scanner)
    if(WL_SERVER_FOUND AND WL_PROTOS_FOUND AND WL_SCANNER_EXE)
        pkg_get_variable(WL_PROTOS_DIR wayland-protocols pkgdatadir)
        set(WL_XDG_XML "${WL_PROTOS_DIR}/stable/xdg-shell/xdg-shell.xml")
        if(EXISTS "${WL_XDG_XML}")
            set(GIRAFFA_WAYLAND_SERVER_ENABLED ON)
        endif()
    endif()
endif()

if(NOT GIRAFFA_WAYLAND_SERVER_ENABLED)
    message(STATUS "wayland_frontend: wayland-server / wayland-protocols / wayland-scanner missing — Wayland apps disabled")
    return()
endif()

set(WL_GEN "${CMAKE_CURRENT_BINARY_DIR}/generated")
file(MAKE_DIRECTORY "${WL_GEN}")

# wayland-scanner: <name>-server-protocol.h + <name>-protocol.c per protocol.
set(WL_PROTOCOL_SOURCES)
function(giraffa_wl_protocol name xml)
    set(h "${WL_GEN}/${name}-server-protocol.h")
    set(c "${WL_GEN}/${name}-protocol.c")
    add_custom_command(OUTPUT "${h}"
        COMMAND "${WL_SCANNER_EXE}" server-header "${xml}" "${h}"
        DEPENDS "${xml}" VERBATIM)
    add_custom_command(OUTPUT "${c}"
        COMMAND "${WL_SCANNER_EXE}" private-code "${xml}" "${c}"
        DEPENDS "${xml}" VERBATIM)
    set(WL_PROTOCOL_SOURCES ${WL_PROTOCOL_SOURCES} "${h}" "${c}" PARENT_SCOPE)
endfunction()

giraffa_wl_protocol(xdg-shell "${WL_XDG_XML}")
giraffa_wl_protocol(xdg-decoration
    "${WL_PROTOS_DIR}/unstable/xdg-decoration/xdg-decoration-unstable-v1.xml")
giraffa_wl_protocol(tablet-v2 "${WL_PROTOS_DIR}/stable/tablet/tablet-v2.xml")
giraffa_wl_protocol(cursor-shape-v1
    "${WL_PROTOS_DIR}/staging/cursor-shape/cursor-shape-v1.xml")
giraffa_wl_protocol(xdg-activation-v1
    "${WL_PROTOS_DIR}/staging/xdg-activation/xdg-activation-v1.xml")
set(WL_XDG_CODE "${WL_GEN}/xdg-shell-protocol.c")

giraffa_add_module(wayland_frontend
    SOURCES
        src/frontend.cxx
        src/scene_bridge.cxx
        ${WL_PROTOCOL_SOURCES}
    DEPENDS
        Giraffa::raster
        PkgConfig::WL_SERVER
)
target_include_directories(wayland_frontend PRIVATE "${WL_GEN}")
target_compile_definitions(wayland_frontend PUBLIC GIRAFFA_HAS_WAYLAND_SERVER=1)

# For tests: client-side headers from the same XML files.
set(WL_CLIENT_HEADERS)
foreach(pair
        "xdg-shell|${WL_XDG_XML}"
        "xdg-decoration|${WL_PROTOS_DIR}/unstable/xdg-decoration/xdg-decoration-unstable-v1.xml"
        "cursor-shape-v1|${WL_PROTOS_DIR}/staging/cursor-shape/cursor-shape-v1.xml"
        "xdg-activation-v1|${WL_PROTOS_DIR}/staging/xdg-activation/xdg-activation-v1.xml")
    string(REPLACE "|" ";" parts "${pair}")
    list(GET parts 0 name)
    list(GET parts 1 xml)
    set(h "${WL_GEN}/${name}-client-protocol.h")
    add_custom_command(OUTPUT "${h}"
        COMMAND "${WL_SCANNER_EXE}" client-header "${xml}" "${h}"
        DEPENDS "${xml}" VERBATIM)
    list(APPEND WL_CLIENT_HEADERS "${h}")
endforeach()
add_custom_target(wayland_frontend_client_protocol DEPENDS ${WL_CLIENT_HEADERS})
set(GIRAFFA_WL_GENERATED_DIR "${WL_GEN}" CACHE INTERNAL "")
set(GIRAFFA_WL_XDG_CODE "${WL_XDG_CODE}" CACHE INTERNAL "")
