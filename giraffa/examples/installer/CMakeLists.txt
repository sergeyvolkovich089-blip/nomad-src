# The engine is Nomad's own (user-servers/native/libinstall). Off Nomad it
# works on disks in memory, for a look at the pages and for the test.
set(LIBINSTALL_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../user-servers/native/libinstall")
add_library(nomad_install STATIC "${LIBINSTALL_DIR}/src/install.c" "${LIBINSTALL_DIR}/src/places.c")
target_include_directories(nomad_install PUBLIC "${LIBINSTALL_DIR}/include")
set_target_properties(nomad_install PROPERTIES C_STANDARD 23)
if(NOMAD)
    target_sources(nomad_install PRIVATE "${LIBINSTALL_DIR}/src/system.c")
    target_link_libraries(nomad_install PUBLIC "${NOMAD_SDK}/lib/libnomad.a")
    set(INSTALLER_SYSTEM system_nomad.cxx)
    set(INSTALLER_AUTOSTART AUTOSTART)
else()
    target_include_directories(nomad_install PUBLIC "${LIBINSTALL_DIR}/../../include" "${LIBINSTALL_DIR}/../libnomad-c/include")
    set(INSTALLER_SYSTEM system_demo.cxx)
endif()

giraffa_add_module(giraffa_installer
    EXECUTABLE
    SOURCES
        main.cxx
        installer.cxx
        installer_view.cxx
        ${INSTALLER_SYSTEM}
    DEPENDS
        Giraffa::ui
        Giraffa::foundation
        nomad_install
        Giraffa::libdisplay
)

giraffa_add_app_manifest(giraffa_installer
    ID giraffa-installer
    NAME "Install Nomad"
    ICON installer
    CATEGORY "System"
    SINGLE_INSTANCE
    ${INSTALLER_AUTOSTART}
)
