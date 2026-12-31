# CMake toolchain file: LLVM for Nomad itself, a native C++ program.
#   -DNOMAD_SDK=<sdk> -DNOMAD_ZIG=<zig> -DNOMAD_SYSTEM=<out>/system
# The commands are nomad-clang's own, taken once: LLVM is thousands of files.
list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES NOMAD_SDK NOMAD_ZIG NOMAD_SYSTEM)
include("${NOMAD_SDK}/share/cmake/nomad.cmake")

foreach(_lang C CXX)
    set(_flag "")
    if(_lang STREQUAL "CXX")
        set(_flag --cxx)
    endif()
    # -o /dev/null: nomad-clang wants an input; the word itself is dropped.
    execute_process(
        COMMAND "${CMAKE_COMMAND}" -E env "ZIG=${NOMAD_ZIG}" "NOMAD_SDK=${NOMAD_SDK}"
            "${NOMAD_SDK}/bin/nomad-clang" --print compile ${_flag} --
        OUTPUT_VARIABLE _words OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
    string(REPLACE "\n" ";" _words "${_words}")
    list(REMOVE_ITEM _words "--" "-c")
    # The compilers' own system headers go before the SDK's.
    list(FIND _words "-isystem" _at)
    list(INSERT _words ${_at} "-isystem" "${CMAKE_CURRENT_LIST_DIR}/../system/include")
    set(CMAKE_${_lang}_COMPILER ${_words})
endforeach()

set(CMAKE_CXX_STANDARD_LIBRARIES_INIT
    "${NOMAD_SYSTEM}/libsystem.a ${NOMAD_SDK}/lib/libpad.a ${NOMAD_SDK}/lib/libnomad.a")
set(CMAKE_C_STANDARD_LIBRARIES_INIT "${CMAKE_CXX_STANDARD_LIBRARIES_INIT}")

# What the system headers hold. LLVM asks by linking C programs, and the
# library below them is C++.
foreach(_have FUTIMENS GETPAGESIZE GETRUSAGE ISATTY PREAD SYSCONF)
    set(HAVE_${_have} 1 CACHE INTERNAL "")
endforeach()
# There are no limits to ask for or to raise.
set(CLANG_HAVE_RLIMITS 0 CACHE INTERNAL "")
