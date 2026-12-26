set(APPS_SOURCES
    src/app_registry.cxx
    src/project_open.cxx
    src/app_resources.cxx
    src/session_env_launcher.cxx
)

# GIRAFFA_ENABLE_POSIX_IPC is declared in shared/ipc (ON on UNIX).
if(GIRAFFA_ENABLE_POSIX_IPC)
    list(APPEND APPS_SOURCES src/posix_launcher.cxx)
endif()

set(APPS_DEPENDS
    Giraffa::config
    Giraffa::vfs
)
if(NOMAD)
    list(APPEND APPS_SOURCES src/nomad_launcher.cxx)
    list(APPEND APPS_DEPENDS "${NOMAD_SDK}/lib/libnomad.a")
endif()

giraffa_add_module(apps
    SOURCES
        ${APPS_SOURCES}
    DEPENDS
        ${APPS_DEPENDS}
)

if(GIRAFFA_ENABLE_POSIX_IPC)
    target_compile_definitions(apps PUBLIC GIRAFFA_HAS_POSIX_LAUNCHER=1)
endif()
