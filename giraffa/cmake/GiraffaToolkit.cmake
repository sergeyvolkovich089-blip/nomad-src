# The part of this project that other programs build on, for the Nomad SDK:
#   cmake --install <build> --component toolkit --prefix <dir>
# leaves headers, static libraries and the CMake package `Giraffa` there.
set(_toolkit protocol ipc i18n objects imaging config foundation libdisplay ui)

foreach(_module ${_toolkit})
    get_target_property(_dir ${_module} SOURCE_DIR)
    install(DIRECTORY "${_dir}/include/" DESTINATION include COMPONENT toolkit)
    get_target_property(_type ${_module} TYPE)
    if(_type STREQUAL "STATIC_LIBRARY")
        install(TARGETS ${_module} ARCHIVE DESTINATION lib/giraffa COMPONENT toolkit)
    endif()
endforeach()
# The decoder Giraffa::imaging is built with.
if(TARGET WebP::webpdecoder)
    install(FILES "$<TARGET_FILE:WebP::webpdecoder>" DESTINATION lib/giraffa COMPONENT toolkit)
endif()
# What flatc made of the protocol, and the header library it includes.
get_target_property(_dir protocol BINARY_DIR)
install(DIRECTORY "${_dir}/generated/" DESTINATION include COMPONENT toolkit FILES_MATCHING PATTERN "*.h")
install(DIRECTORY "${GIRAFFA_EXTERN_DIR}/flatbuffers/include/flatbuffers" DESTINATION include
        COMPONENT toolkit FILES_MATCHING PATTERN "*.h" PATTERN "pch" EXCLUDE)
install(FILES "${CMAKE_CURRENT_LIST_DIR}/GiraffaConfig.cmake" DESTINATION lib/cmake/Giraffa COMPONENT toolkit)
