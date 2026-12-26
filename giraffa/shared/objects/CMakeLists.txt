giraffa_add_module(objects
    SOURCES
        src/presentations.cxx
        src/flow_transformer.cxx
        src/action_registry.cxx
        src/library_loader.cxx
        src/datatype_registry.cxx
)

if(UNIX AND NOT APPLE)
    target_link_libraries(objects PRIVATE ${CMAKE_DL_LIBS})
endif()
