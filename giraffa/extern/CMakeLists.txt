# ---------------------------------------------------------------------------
# Boost.Locale
#
# extern/boost — урезанный официальный CMake-дистрибутив Boost 1.93.0
# (boost-1.93.0-cmake.tar.xz): только Boost.Locale и его зависимости.
# Бэкенды: ICU — если найден в системе, иначе iconv + std + posix.
# ---------------------------------------------------------------------------
if(GIRAFFA_USE_BOOST_LOCALE)
    set(BOOST_INCLUDE_LIBRARIES locale CACHE STRING "Boost libraries to build")
    set(BOOST_ENABLE_CMAKE ON CACHE BOOL "")
    set(BUILD_TESTING OFF)  # только для Boost, в области видимости extern/

    add_subdirectory("${GIRAFFA_EXTERN_DIR}/boost" boost EXCLUDE_FROM_ALL SYSTEM)
endif()
# Использование: target_link_libraries(<target> PRIVATE Boost::locale)

# ---------------------------------------------------------------------------
# nanovg (extern/nanovg) — своя CMake-обёртка, premake не используется.
#
#   nanovg::nanovg  — ядро (nanovg.c + fontstash + stb_truetype; картинки разбирает shared/imaging)
#   nanovg::gl      — OpenGL-бэкенд из nanovg_gl.h (только если найден OpenGL).
#                     Реализацию подключайте в одном .cpp:
#                       #define NANOVG_GL3_IMPLEMENTATION
#                       #include <nanovg_gl.h>
#                     Перед этим должен быть подключён загрузчик GL (glad/GLEW) или GL/gl.h.
# ---------------------------------------------------------------------------
if(NOMAD)
    # Чужие библиотеки на C ждут <strings.h> и <memory.h>, а libc из SDK — чистый ISO C.
    include_directories(SYSTEM "${CMAKE_CURRENT_SOURCE_DIR}/nomad_compat")
    if(NOT TARGET m)
        add_library(m INTERFACE)  # математика внутри libc SDK, отдельной libm нет
    endif()
endif()

add_library(nanovg STATIC "${GIRAFFA_EXTERN_DIR}/nanovg/src/nanovg.c")
add_library(nanovg::nanovg ALIAS nanovg)
target_include_directories(nanovg SYSTEM PUBLIC "${GIRAFFA_EXTERN_DIR}/nanovg/src")
set_target_properties(nanovg PROPERTIES
    C_STANDARD 99
    POSITION_INDEPENDENT_CODE ON)
target_compile_definitions(nanovg PRIVATE NVG_NO_STB)
if(NOT MSVC)
    target_compile_options(nanovg PRIVATE -w)   # чужой код: без предупреждений
    target_link_libraries(nanovg PUBLIC m)
endif()

set(OpenGL_GL_PREFERENCE GLVND)
find_package(OpenGL QUIET)
if(OpenGL_FOUND)
    add_library(nanovg_gl INTERFACE)
    add_library(nanovg::gl ALIAS nanovg_gl)
    target_link_libraries(nanovg_gl INTERFACE nanovg::nanovg OpenGL::GL)
    message(STATUS "nanovg: OpenGL backend available (nanovg::gl)")
else()
    message(STATUS "nanovg: OpenGL not found — only nanovg::nanovg (install mesa-libGL-devel for nanovg::gl)")
endif()

# ---------------------------------------------------------------------------
# Vulkan-бэкенд nanovg (extern/nanovg_vulkan)
#
# nanovg_vk.h и шейдеры (уже скомпилированные в SPIR-V) взяты из
# https://github.com/danilw/nanovg_vulkan, коммит df7c7a8.
# Ядро nanovg берётся из extern/nanovg.
#
#   nanovg::vk — реализация уже скомпилирована; в коде достаточно
#                  #include <vulkan/vulkan.h>
#                  #include <nanovg_vk.h>
#                Нельзя подключать в одном файле с nanovg_gl.h.
# ---------------------------------------------------------------------------
find_package(Vulkan QUIET)
if(Vulkan_FOUND)
    add_library(nanovg_vk STATIC nanovg_vulkan/src/nanovg_vk.cpp)
    add_library(nanovg::vk ALIAS nanovg_vk)
    target_include_directories(nanovg_vk SYSTEM PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/nanovg_vulkan/src")
    target_link_libraries(nanovg_vk PUBLIC nanovg::nanovg Vulkan::Vulkan)
    set_target_properties(nanovg_vk PROPERTIES POSITION_INDEPENDENT_CODE ON)
    if(NOT MSVC)
        target_compile_options(nanovg_vk PRIVATE -w)
    endif()
    message(STATUS "nanovg: Vulkan backend available (nanovg::vk)")
else()
    message(STATUS "nanovg: Vulkan not found — no nanovg::vk (install vulkan-headers vulkan-loader-devel)")
endif()

# ---------------------------------------------------------------------------
# LunaSVG (extern/lunasvg) — растеризация SVG.
# https://github.com/sammycage/lunasvg, тег v3.5.0; plutovg идёт в комплекте.
#
#   lunasvg::lunasvg  — #include <lunasvg.h>
# ---------------------------------------------------------------------------
set(LUNASVG_BUILD_EXAMPLES OFF CACHE BOOL "Build LunaSVG examples")
if(NOMAD)  # поиск системных шрифтов обходит каталоги через POSIX
    set(PLUTOVG_DISABLE_FONT_FACE_CACHE_LOAD ON CACHE BOOL "" FORCE)
endif()
add_subdirectory(lunasvg EXCLUDE_FROM_ALL SYSTEM)

# ---------------------------------------------------------------------------
# FlatBuffers (extern/flatbuffers) — сериализация IPC-протокола и кодогенератор.
#
#   flatbuffers::flatbuffers — рантайм-библиотека (#include <flatbuffers/flatbuffers.h>)
#   flatc                    — компилятор .fbs схем (используется в giraffa_add_flatbuffers)
# ---------------------------------------------------------------------------
set(FLATBUFFERS_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(FLATBUFFERS_INSTALL OFF CACHE BOOL "" FORCE)
set(FLATBUFFERS_BUILD_FLATLIB ON CACHE BOOL "" FORCE)
# При кросс-сборке flatc запускается на машине сборки, его путь даёт GIRAFFA_HOST_FLATC.
if(GIRAFFA_HOST_FLATC)
    set(FLATBUFFERS_BUILD_FLATC OFF CACHE BOOL "" FORCE)
    add_executable(flatc IMPORTED GLOBAL)
    set_target_properties(flatc PROPERTIES IMPORTED_LOCATION "${GIRAFFA_HOST_FLATC}")
elseif(CMAKE_CROSSCOMPILING)
    message(FATAL_ERROR "GIRAFFA_HOST_FLATC must name a flatc that runs on this machine")
else()
    set(FLATBUFFERS_BUILD_FLATC ON CACHE BOOL "" FORCE)
endif()
set(FLATBUFFERS_BUILD_SHAREDLIB OFF CACHE BOOL "" FORCE)
set(FLATBUFFERS_BUILD_FLATHASH OFF CACHE BOOL "" FORCE)
set(FLATBUFFERS_BUILD_BENCHMARKS OFF CACHE BOOL "" FORCE)

if(NOMAD)
    # Программам нужны только заголовки, а util.cpp библиотеки — это POSIX.
    add_library(flatbuffers INTERFACE)
    target_include_directories(flatbuffers SYSTEM INTERFACE "${GIRAFFA_EXTERN_DIR}/flatbuffers/include")
else()
    add_subdirectory("${GIRAFFA_EXTERN_DIR}/flatbuffers" flatbuffers EXCLUDE_FROM_ALL SYSTEM)
endif()
if(TARGET flatbuffers AND NOT TARGET flatbuffers::flatbuffers)
    add_library(flatbuffers::flatbuffers ALIAS flatbuffers)
endif()
if(NOT MSVC)
    if(TARGET flatbuffers AND NOT NOMAD)
        target_compile_options(flatbuffers PRIVATE -w)
    endif()
    if(TARGET flatc AND NOT GIRAFFA_HOST_FLATC)
        target_compile_options(flatc PRIVATE -w)
    endif()
endif()

# ---------------------------------------------------------------------------
# litehtml (extern/litehtml) — HTML5/CSS layout & style engine (Mode 2).
#
#   litehtml::litehtml — #include <litehtml.h>
# ---------------------------------------------------------------------------
set(LITEHTML_BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(LITEHTML_ENABLE_LINT OFF CACHE BOOL "" FORCE)
set(LITEHTML_BUILD_UNIT_TESTS OFF CACHE BOOL "" FORCE)
set(LITEHTML_BUILD_RENDER_BENCHMARK OFF CACHE BOOL "" FORCE)
set(LITEHTML_BUILD_CONTAINER_CAIRO OFF CACHE BOOL "" FORCE)
set(LITEHTML_BUILD_CONTAINER_PANGO OFF CACHE BOOL "" FORCE)
set(LITEHTML_BUILD_RENDER2PNG OFF CACHE BOOL "" FORCE)
set(LITEHTML_BUILD_DRAW_BUFFER OFF CACHE BOOL "" FORCE)
set(LITEHTML_BUILD_WEBPAGE OFF CACHE BOOL "" FORCE)
set(LITEHTML_BUILD_GTKMM4 OFF CACHE BOOL "" FORCE)
set(EXTERNAL_GUMBO OFF CACHE BOOL "" FORCE)

add_subdirectory("${GIRAFFA_EXTERN_DIR}/litehtml" litehtml EXCLUDE_FROM_ALL SYSTEM)
if(TARGET litehtml AND NOT TARGET litehtml::litehtml)
    add_library(litehtml::litehtml ALIAS litehtml)
endif()
if(NOT MSVC)
    if(TARGET litehtml)
        target_compile_options(litehtml PRIVATE -w)
    endif()
    if(TARGET gumbo)
        target_compile_options(gumbo PRIVATE -w)
    endif()
endif()

# ---------------------------------------------------------------------------
# HarfBuzz (extern/harfbuzz) — OS-agnostic OpenType text shaping & metrics.
#
#   harfbuzz::harfbuzz — #include <hb.h>, #include <hb-ot.h>
# ---------------------------------------------------------------------------
set(HB_CMAKE_SHOW_NOTICE OFF CACHE BOOL "" FORCE)
set(HB_HAVE_CAIRO OFF CACHE BOOL "" FORCE)
set(HB_HAVE_FREETYPE OFF CACHE BOOL "" FORCE)
set(HB_HAVE_GRAPHITE2 OFF CACHE BOOL "" FORCE)
set(HB_HAVE_GLIB OFF CACHE BOOL "" FORCE)
set(HB_HAVE_ICU OFF CACHE BOOL "" FORCE)
set(HB_HAVE_GOBJECT OFF CACHE BOOL "" FORCE)
set(HB_HAVE_INTROSPECTION OFF CACHE BOOL "" FORCE)
set(HB_BUILD_UTILS OFF CACHE BOOL "" FORCE)
set(HB_BUILD_SUBSET OFF CACHE BOOL "" FORCE)
set(HB_BUILD_RASTER OFF CACHE BOOL "" FORCE)
set(HB_BUILD_VECTOR OFF CACHE BOOL "" FORCE)
set(HB_BUILD_GPU OFF CACHE BOOL "" FORCE)
set(HB_BUILD_TESTS OFF CACHE BOOL "" FORCE)

add_subdirectory("${GIRAFFA_EXTERN_DIR}/harfbuzz" harfbuzz EXCLUDE_FROM_ALL SYSTEM)
if(TARGET harfbuzz AND NOT TARGET harfbuzz::harfbuzz)
    add_library(harfbuzz::harfbuzz ALIAS harfbuzz)
endif()
if(NOT MSVC AND TARGET harfbuzz)
    target_compile_options(harfbuzz PRIVATE -w)
endif()

# ---------------------------------------------------------------------------
# libwebp (extern/libwebp) — декодирование WebP (подключает shared/imaging).
#   WebP::webpdecoder — #include <webp/decode.h>
# ---------------------------------------------------------------------------
if(EXISTS "${GIRAFFA_EXTERN_DIR}/libwebp/CMakeLists.txt")
    set(WEBP_BUILD_ANIM_UTILS OFF CACHE BOOL "" FORCE)
    set(WEBP_BUILD_CWEBP OFF CACHE BOOL "" FORCE)
    set(WEBP_BUILD_DWEBP OFF CACHE BOOL "" FORCE)
    set(WEBP_BUILD_GIF2WEBP OFF CACHE BOOL "" FORCE)
    set(WEBP_BUILD_IMG2WEBP OFF CACHE BOOL "" FORCE)
    set(WEBP_BUILD_VWEBP OFF CACHE BOOL "" FORCE)
    set(WEBP_BUILD_WEBPINFO OFF CACHE BOOL "" FORCE)
    set(WEBP_BUILD_LIBWEBPMUX OFF CACHE BOOL "" FORCE)
    set(WEBP_BUILD_WEBPMUX OFF CACHE BOOL "" FORCE)
    set(WEBP_BUILD_EXTRAS OFF CACHE BOOL "" FORCE)
    set(WEBP_BUILD_WEBP_JS OFF CACHE BOOL "" FORCE)
    set(WEBP_BUILD_FUZZTEST OFF CACHE BOOL "" FORCE)
    if(NOMAD)  # потоки libwebp — это pthread, в нативном SDK его нет
        set(WEBP_USE_THREAD OFF CACHE BOOL "" FORCE)
    else()
        set(WEBP_USE_THREAD ON CACHE BOOL "" FORCE)
    endif()
    set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
    add_subdirectory("${GIRAFFA_EXTERN_DIR}/libwebp" libwebp EXCLUDE_FROM_ALL SYSTEM)
    foreach(_t webpdecoder webp webpdspdecode webputilsdecode sharpyuv)
        if(TARGET ${_t} AND NOT MSVC)
            target_compile_options(${_t} PRIVATE -w)
        endif()
    endforeach()
    if(TARGET webpdecoder AND NOT TARGET WebP::webpdecoder)
        add_library(WebP::webpdecoder ALIAS webpdecoder)
    endif()
    message(STATUS "extern: libwebp available (WebP::webpdecoder)")
endif()

# ---------------------------------------------------------------------------
# SQLite3 amalgamation (extern/sqlite) — опциональный бэкенд индекса/кэша/брокера.
#   sqlite::sqlite3 — #include <sqlite3.h>
# ---------------------------------------------------------------------------
if(NOT NOMAD AND EXISTS "${GIRAFFA_EXTERN_DIR}/sqlite/sqlite3.c")
    add_library(sqlite3_lib STATIC "${GIRAFFA_EXTERN_DIR}/sqlite/sqlite3.c")
    add_library(sqlite::sqlite3 ALIAS sqlite3_lib)
    target_include_directories(sqlite3_lib SYSTEM PUBLIC "${GIRAFFA_EXTERN_DIR}/sqlite")
    set_target_properties(sqlite3_lib PROPERTIES
        C_STANDARD 99
        POSITION_INDEPENDENT_CODE ON
        EXCLUDE_FROM_ALL ON)
    target_compile_definitions(sqlite3_lib PRIVATE
        SQLITE_THREADSAFE=1
        SQLITE_OMIT_LOAD_EXTENSION=1)
    if(NOT MSVC)
        target_compile_options(sqlite3_lib PRIVATE -w)
        find_package(Threads QUIET)
        if(Threads_FOUND)
            target_link_libraries(sqlite3_lib PUBLIC Threads::Threads)
        endif()
    endif()
    message(STATUS "extern: SQLite3 amalgamation available (sqlite::sqlite3)")
endif()

# ---------------------------------------------------------------------------
# libvterm (extern/libvterm) — эмулятор VT100/ANSI без GUI (для терминала/Listener).
#   vterm::vterm — #include <vterm.h>
# ---------------------------------------------------------------------------
if(EXISTS "${GIRAFFA_EXTERN_DIR}/libvterm/src/vterm.c")
    add_library(vterm_lib STATIC
        "${GIRAFFA_EXTERN_DIR}/libvterm/src/encoding.c"
        "${GIRAFFA_EXTERN_DIR}/libvterm/src/keyboard.c"
        "${GIRAFFA_EXTERN_DIR}/libvterm/src/mouse.c"
        "${GIRAFFA_EXTERN_DIR}/libvterm/src/parser.c"
        "${GIRAFFA_EXTERN_DIR}/libvterm/src/pen.c"
        "${GIRAFFA_EXTERN_DIR}/libvterm/src/screen.c"
        "${GIRAFFA_EXTERN_DIR}/libvterm/src/state.c"
        "${GIRAFFA_EXTERN_DIR}/libvterm/src/unicode.c"
        "${GIRAFFA_EXTERN_DIR}/libvterm/src/vterm.c"
    )
    add_library(vterm::vterm ALIAS vterm_lib)
    target_include_directories(vterm_lib SYSTEM
        PUBLIC  "${GIRAFFA_EXTERN_DIR}/libvterm/include"
        PRIVATE "${GIRAFFA_EXTERN_DIR}/libvterm/src")
    set_target_properties(vterm_lib PROPERTIES
        C_STANDARD 99
        POSITION_INDEPENDENT_CODE ON
        EXCLUDE_FROM_ALL ON)
    if(NOT MSVC)
        target_compile_options(vterm_lib PRIVATE -w)
    endif()
    message(STATUS "extern: libvterm available (vterm::vterm)")
endif()

# ---------------------------------------------------------------------------
# libarchive (extern/libarchive) — чтение/запись архивов (под ArchiveVfsBackend).
#   archive_static — #include <archive.h>, <archive_entry.h>
# ---------------------------------------------------------------------------
if(NOT NOMAD AND EXISTS "${GIRAFFA_EXTERN_DIR}/libarchive/CMakeLists.txt")
    set(ENABLE_TEST OFF CACHE BOOL "" FORCE)
    set(ENABLE_TAR OFF CACHE BOOL "" FORCE)
    set(ENABLE_CPIO OFF CACHE BOOL "" FORCE)
    set(ENABLE_CAT OFF CACHE BOOL "" FORCE)
    set(ENABLE_UNZIP OFF CACHE BOOL "" FORCE)
    set(ENABLE_INSTALL OFF CACHE BOOL "" FORCE)
    set(ENABLE_OPENSSL OFF CACHE BOOL "" FORCE)
    set(ENABLE_CNG OFF CACHE BOOL "" FORCE)
    set(ENABLE_MBEDTLS OFF CACHE BOOL "" FORCE)
    set(ENABLE_NETTLE OFF CACHE BOOL "" FORCE)
    set(ENABLE_LIBXML2 OFF CACHE BOOL "" FORCE)
    set(ENABLE_EXPAT OFF CACHE BOOL "" FORCE)
    set(ENABLE_PCREPOSIX OFF CACHE BOOL "" FORCE)
    set(ENABLE_PCRE2POSIX OFF CACHE BOOL "" FORCE)
    set(ENABLE_LibGCC OFF CACHE BOOL "" FORCE)
    set(ENABLE_ACL OFF CACHE BOOL "" FORCE)
    set(ENABLE_XATTR OFF CACHE BOOL "" FORCE)
    set(ENABLE_ICONV OFF CACHE BOOL "" FORCE)
    set(ENABLE_WERROR OFF CACHE BOOL "" FORCE)
    set(BUILD_TESTING OFF)
    add_subdirectory("${GIRAFFA_EXTERN_DIR}/libarchive" libarchive EXCLUDE_FROM_ALL SYSTEM)
    if(TARGET archive_static)
        set_target_properties(archive_static PROPERTIES EXCLUDE_FROM_ALL ON)
        if(NOT MSVC)
            target_compile_options(archive_static PRIVATE -w)
        endif()
        if(NOT TARGET LibArchive::LibArchive)
            add_library(LibArchive::LibArchive ALIAS archive_static)
        endif()
    endif()
    message(STATUS "extern: libarchive available (LibArchive::LibArchive)")
endif()
