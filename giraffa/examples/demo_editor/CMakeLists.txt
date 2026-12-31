giraffa_add_module(giraffa_demo_editor
    EXECUTABLE
    SOURCES
        main.cxx
    DEPENDS
        Giraffa::libdisplay
)

giraffa_add_app_manifest(giraffa_demo_editor
    ID giraffa-demo-editor
    NAME "Live Notes"
    ICON notes
    CATEGORY "Office"
    ACCEPTS text/markdown text/plain
    STATE_PERSISTENCE
)
