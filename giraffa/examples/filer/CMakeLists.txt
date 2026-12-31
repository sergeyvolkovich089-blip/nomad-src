giraffa_add_module(giraffa_filer
    EXECUTABLE
    SOURCES
        main.cxx
        apps_view.cxx
        folder_art.cxx
    DEPENDS
        Giraffa::libdisplay
        Giraffa::apps
        Giraffa::config
        Giraffa::vfs
)

target_compile_definitions(giraffa_filer PRIVATE
    GIRAFFA_PROJECT_ROOT="${GIRAFFA_RUNTIME_ROOT}"
    GIRAFFA_DEFAULT_APPS_DIR="${GIRAFFA_RUNTIME_APPS_DIR}"
)

giraffa_add_app_manifest(giraffa_filer
    ID giraffa-filer
    NAME "Filer"
    ICON folder
    CATEGORY "System"
    ACCEPTS giraffa/fs.dir
    STATE_PERSISTENCE
)

giraffa_add_app_settings(
    ID giraffa-filer
    FILE giraffa-filer.giraffa-settings
)
