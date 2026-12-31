giraffa_add_module(giraffa_widget_sysmon
    EXECUTABLE
    SOURCES
        main.cxx
    DEPENDS
        Giraffa::libdisplay
)

giraffa_add_app_manifest(giraffa_widget_sysmon
    ID giraffa-widget-sysmon
    NAME "System Monitor"
    ICON sysmon
    WIDGET
    SLOTS rail desktop
    SIZE medium
    STATE_PERSISTENCE
)
