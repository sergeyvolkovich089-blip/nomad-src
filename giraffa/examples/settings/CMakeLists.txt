# The pages that talk to the system's servers. Off Nomad they are shown over
# made-up ones, for a look at them (GIRAFFA_DEMO_SYSTEM=1).
if(NOMAD)
    set(SETTINGS_SYSTEM system_nomad.cxx)
    set(SETTINGS_DEPENDS "${NOMAD_SDK}/lib/libnomad.a")
else()
    set(SETTINGS_SYSTEM system_demo.cxx)
    set(SETTINGS_DEPENDS nomad_netconf)
    set(NETCONF_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../user-servers/native/libnomad-c")
    add_library(nomad_netconf STATIC "${NETCONF_DIR}/src/netconf.c")
    target_include_directories(nomad_netconf PUBLIC "${NETCONF_DIR}/include" "${NETCONF_DIR}/../../include")
    set_target_properties(nomad_netconf PROPERTIES C_STANDARD 23)
endif()

giraffa_add_module(giraffa_settings
    EXECUTABLE
    SOURCES
        main.cxx
        settings_view.cxx
        network_page.cxx
        users_page.cxx
        ${SETTINGS_SYSTEM}
    DEPENDS
        Giraffa::ui
        ${SETTINGS_DEPENDS}
        Giraffa::libdisplay
        Giraffa::apps
        Giraffa::config
        Giraffa::vfs
        Giraffa::input
)

target_compile_definitions(giraffa_settings PRIVATE
    GIRAFFA_PROJECT_ROOT="${GIRAFFA_RUNTIME_ROOT}"
    GIRAFFA_DEFAULT_APPS_DIR="${GIRAFFA_RUNTIME_APPS_DIR}"
)


giraffa_add_app_manifest(giraffa_settings
    ID giraffa-settings
    NAME "Settings"
    ICON settings
    CATEGORY "System"
    SINGLE_INSTANCE
)
