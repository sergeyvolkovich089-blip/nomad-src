# The terminal of Nomad: its shell, nsh, and the programs nsh starts. The
# console itself is the system's (libconsole), as in the login on the bare
# screen; this program gives it a window.
giraffa_add_module(giraffa_console
    EXECUTABLE
    SOURCES
        main.cxx
    DEPENDS
        Giraffa::libdisplay
        "${NOMAD_SDK}/lib/libconsole.a"
        "${NOMAD_SDK}/lib/libnomad.a"
)

giraffa_add_app_manifest(giraffa_console
    ID giraffa-console
    NAME "Terminal"
    ICON terminal
    CATEGORY System
)
