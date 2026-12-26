if(NOMAD)  # разборщики форматов — плагины, а программы здесь статические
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
