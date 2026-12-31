if(NOMAD)
    # Программы здесь статические, плагины загрузить нельзя: разборщик входит
    # в саму программу, под именем своего формата.
    add_library(ppm_datatype STATIC ppm_datatype.c)
    target_link_libraries(ppm_datatype PRIVATE Giraffa::objects)
    target_compile_definitions(ppm_datatype PRIVATE giraffa_datatype_query=giraffa_datatype_ppm)
    return()
endif()
add_library(ppm_datatype MODULE ppm_datatype.c)
target_include_directories(ppm_datatype PRIVATE
    "${CMAKE_SOURCE_DIR}/shared/objects/include"
)
set_target_properties(ppm_datatype PROPERTIES
    C_STANDARD 11
    C_VISIBILITY_PRESET hidden
    PREFIX ""
    OUTPUT_NAME "ppm"
    SUFFIX ".datatype"
    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/datatypes"
)
