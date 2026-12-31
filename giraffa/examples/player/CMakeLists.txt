giraffa_add_module(giraffa_player
    EXECUTABLE
    SOURCES
        cover.cxx
        main.cxx
        player_view.cxx
        playlist.cxx
    DEPENDS
        Giraffa::ui
        Giraffa::foundation
        Giraffa::input
        Giraffa::libdisplay
)

# The kinds of sound DataTypes reads: a program is chosen by the exact name.
giraffa_add_app_manifest(giraffa_player
    ID giraffa-player
    NAME "Music"
    ICON music
    CATEGORY "Media"
    ACCEPTS audio/mpeg audio/flac audio/ogg audio/wav
    SINGLE_INSTANCE
)
