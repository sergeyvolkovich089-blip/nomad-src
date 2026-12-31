giraffa_add_module(giraffa_widget_clock
    EXECUTABLE
    SOURCES
        main.cxx
    DEPENDS
        Giraffa::libdisplay
        Giraffa::config
)

giraffa_add_app_manifest(giraffa_widget_clock
    ID giraffa-widget-clock
    NAME "Clock & Date"
    ICON clock
    WIDGET
    SLOTS rail desktop
    SIZE small
    STATE_PERSISTENCE
)

giraffa_add_app_settings(
    ID giraffa-widget-clock
    FILE giraffa-widget-clock.giraffa-settings
)
