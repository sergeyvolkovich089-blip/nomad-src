giraffa_add_module(i18n
    SOURCES
        src/translator.cxx
        src/unicode_case.cxx
    DEPENDS
        Giraffa::protocol
)

if(GIRAFFA_USE_BOOST_LOCALE)
    target_link_libraries(i18n PUBLIC Boost::locale)
    target_compile_definitions(i18n PRIVATE GIRAFFA_HAS_BOOST_LOCALE=1)
endif()
