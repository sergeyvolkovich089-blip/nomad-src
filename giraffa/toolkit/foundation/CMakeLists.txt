# The system for programs without their windows: values, objects with
# properties, files, settings, network, datatypes (README.md).
if(NOMAD)
    set(FOUNDATION_SYSTEM src/net_nomad.cxx src/process_nomad.cxx)
    set(FOUNDATION_DEPENDS "${NOMAD_SDK}/lib/libnomad.a")
else()
    set(FOUNDATION_SYSTEM src/net_posix.cxx src/process_posix.cxx)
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
        src/preferences.cxx
        src/run_loop.cxx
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
