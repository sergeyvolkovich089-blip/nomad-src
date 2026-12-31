# The system for programs without their windows: values, objects with
# properties, files, settings, network, datatypes (README.md).
if(NOMAD)
    set(FOUNDATION_SYSTEM src/net_nomad.cxx src/process_nomad.cxx src/sound_nomad.cxx)
    set(FOUNDATION_DEPENDS "${NOMAD_SDK}/lib/libnomad.a")
else()
    set(FOUNDATION_SYSTEM src/net_posix.cxx src/process_posix.cxx src/sound_posix.cxx)
endif()

giraffa_add_module(foundation
    SOURCES
        src/archive.cxx
        src/bundle.cxx
        src/datatypes.cxx
        src/date.cxx
        src/digest.cxx
        src/files.cxx
        src/http.cxx
        src/json.cxx
        src/locale.cxx
        src/log.cxx
        src/notifications.cxx
        src/object.cxx
        src/player.cxx
        src/preferences.cxx
        src/run_loop.cxx
        src/sound_files.cxx
        src/sound_libs.c
        src/sound_tags.cxx
        src/url.cxx
        src/value.cxx
        ${FOUNDATION_SYSTEM}
    DEPENDS
        Giraffa::config
        Giraffa::i18n
        Giraffa::imaging
        Giraffa::objects
        ${FOUNDATION_DEPENDS}
)

# The decoders of MP3, FLAC and Ogg Vorbis, compiled in sound_libs.c.
target_include_directories(foundation SYSTEM PRIVATE "${CMAKE_SOURCE_DIR}/extern/dr_libs" "${CMAKE_SOURCE_DIR}/extern/stb")
if(NOT MSVC)
    set_source_files_properties(src/sound_libs.c PROPERTIES COMPILE_OPTIONS "-w;-O2")
endif()
