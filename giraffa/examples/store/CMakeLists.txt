# The package manager is srv-pkg; off Nomad it is made up, for a look at the
# pages (GIRAFFA_DEMO_SYSTEM=admin) and for the test.
if(NOMAD)
    set(STORE_SYSTEM packages_nomad.cxx)
    set(STORE_DEPENDS "${NOMAD_SDK}/lib/libnomad.a")
else()
    set(STORE_SYSTEM packages_demo.cxx)
endif()

giraffa_add_module(giraffa_store
    EXECUTABLE
    SOURCES
        main.cxx
        catalog.cxx
        store.cxx
        store_view.cxx
        ${STORE_SYSTEM}
    DEPENDS
        Giraffa::ui
        Giraffa::foundation
        ${STORE_DEPENDS}
        Giraffa::libdisplay
        Giraffa::apps
)

giraffa_add_app_manifest(giraffa_store
    ID giraffa-store
    NAME "Store"
    ICON store
    CATEGORY "System"
    SINGLE_INSTANCE
)
