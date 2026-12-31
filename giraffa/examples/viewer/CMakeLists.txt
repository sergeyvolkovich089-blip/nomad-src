giraffa_add_module(giraffa_viewer
    EXECUTABLE
    SOURCES
        main.cxx
        photo.cxx
    DEPENDS
        Giraffa::ui
        Giraffa::foundation
        Giraffa::input
        Giraffa::libdisplay
)

# The kinds of picture DataTypes reads: a program is chosen by the exact name.
giraffa_add_app_manifest(giraffa_viewer
    ID giraffa-viewer
    NAME "Pictures"
    ICON picture
    CATEGORY "Graphics"
    ACCEPTS image/png image/jpeg image/gif image/webp image/bmp
)
