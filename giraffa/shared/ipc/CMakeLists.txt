option(GIRAFFA_ENABLE_POSIX_IPC "Build POSIX AF_UNIX/memfd IPC backend" ${UNIX})

set(IPC_SOURCES
    src/in_memory_transport.cxx
    src/packet_stream.cxx
)
set(IPC_DEPENDS Giraffa::protocol)

if(GIRAFFA_ENABLE_POSIX_IPC)
    list(APPEND IPC_SOURCES src/posix_transport.cxx src/posix_session.cxx)
elseif(NOMAD)
    list(APPEND IPC_SOURCES src/nomad_transport.cxx src/nomad_memory.cxx)
    list(APPEND IPC_DEPENDS "${NOMAD_SDK}/lib/libnomad.a")
endif()

giraffa_add_module(ipc
    SOURCES
        ${IPC_SOURCES}
    DEPENDS
        ${IPC_DEPENDS}
)

if(GIRAFFA_ENABLE_POSIX_IPC)
    target_compile_definitions(ipc PUBLIC GIRAFFA_HAS_POSIX_IPC=1)
endif()
# session_transport.hxx has an implementation: apps can reach the desktop.
if(GIRAFFA_ENABLE_POSIX_IPC OR NOMAD)
    target_compile_definitions(ipc PUBLIC GIRAFFA_HAS_SESSION_IPC=1)
endif()
