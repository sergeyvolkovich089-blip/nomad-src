# Nomad: static PIE programs, linked by the SDK's driver.
set(NOMAD TRUE)
set(CMAKE_EXECUTABLE_SUFFIX "")
set(CMAKE_STATIC_LIBRARY_PREFIX "lib")
set(CMAKE_STATIC_LIBRARY_SUFFIX ".a")
set_property(GLOBAL PROPERTY TARGET_SUPPORTS_SHARED_LIBS FALSE)
# nomad-clang chooses the code model (-fPIE); the linker is ld.lld itself,
# so compiler-style link flags have no meaning.
foreach(_lang C CXX)
    set(CMAKE_${_lang}_COMPILE_OPTIONS_PIC "")
    set(CMAKE_${_lang}_COMPILE_OPTIONS_PIE "")
endforeach()
set(CMAKE_C_LINK_EXECUTABLE
    "\"${NOMAD_SDK}/bin/nomad-clang\" link <OBJECTS> <LINK_LIBRARIES> -o <TARGET>")
set(CMAKE_CXX_LINK_EXECUTABLE
    "\"${NOMAD_SDK}/bin/nomad-clang\" link --cxx <OBJECTS> <LINK_LIBRARIES> -o <TARGET>")
