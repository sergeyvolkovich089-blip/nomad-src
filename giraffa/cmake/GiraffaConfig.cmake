# find_package(Giraffa): the client side of the desktop, as cmake/GiraffaToolkit.cmake
# installed it into the Nomad SDK.
#
#   Giraffa::foundation — the system without windows (foundation/foundation.hxx)
#   Giraffa::libdisplay — windows (connection.hxx, surface.hxx)
#   Giraffa::ui         — fields the user types into (ui/text_field.hxx)
#   Giraffa::config     — an app's settings and the themes
#   Giraffa::ipc, Giraffa::i18n, Giraffa::imaging, Giraffa::objects, Giraffa::protocol — what they stand on
get_filename_component(_giraffa_root "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)

function(_giraffa_library name)
    if(TARGET Giraffa::${name})
        return()
    endif()
    set(archive "${_giraffa_root}/lib/giraffa/lib${name}.a")
    if(EXISTS "${archive}")
        add_library(Giraffa::${name} STATIC IMPORTED)
        set_target_properties(Giraffa::${name} PROPERTIES IMPORTED_LOCATION "${archive}")
    else()
        add_library(Giraffa::${name} INTERFACE IMPORTED)
    endif()
    set_target_properties(Giraffa::${name} PROPERTIES
        INTERFACE_INCLUDE_DIRECTORIES "${_giraffa_root}/include"
        INTERFACE_LINK_LIBRARIES "${ARGN}")
endfunction()

_giraffa_library(protocol)
_giraffa_library(ipc Giraffa::protocol "${_giraffa_root}/lib/libnomad.a")
set_target_properties(Giraffa::ipc PROPERTIES INTERFACE_COMPILE_DEFINITIONS GIRAFFA_HAS_SESSION_IPC=1)
_giraffa_library(i18n Giraffa::protocol)
_giraffa_library(objects)
if(EXISTS "${_giraffa_root}/lib/giraffa/libwebpdecoder.a")
    _giraffa_library(imaging "${_giraffa_root}/lib/giraffa/libwebpdecoder.a")
else()
    _giraffa_library(imaging)
endif()
_giraffa_library(config)
_giraffa_library(foundation Giraffa::config Giraffa::i18n Giraffa::imaging Giraffa::objects "${_giraffa_root}/lib/libnomad.a")
_giraffa_library(ui)
_giraffa_library(libdisplay Giraffa::protocol Giraffa::ipc Giraffa::i18n Giraffa::objects)
