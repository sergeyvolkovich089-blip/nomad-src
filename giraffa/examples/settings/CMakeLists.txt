giraffa_add_module(giraffa_settings
    EXECUTABLE
    SOURCES
        main.cxx
        settings_view.cxx
    DEPENDS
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
