giraffa_add_module(imaging
    SOURCES
        src/decoder.cxx
)

# stb_image as LunaSVG brings it: nanovg's own copy is of 2016.
target_include_directories(imaging SYSTEM PRIVATE "${CMAKE_SOURCE_DIR}/extern/lunasvg/plutovg/source")

if(TARGET WebP::webpdecoder)
    target_link_libraries(imaging PRIVATE WebP::webpdecoder)
    target_compile_definitions(imaging PRIVATE GIRAFFA_HAS_WEBP=1)
endif()
