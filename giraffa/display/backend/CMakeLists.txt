find_package(PkgConfig QUIET)

set(BACKEND_SOURCES
    src/libinput_source.cxx
    src/software_renderer.cxx
    src/snapshot_backend.cxx
)
set(BACKEND_DEPENDS
    Giraffa::input
    Giraffa::raster
    lunasvg::lunasvg
)
if(NOMAD)  # экран srv-display, клавиатуры и мыши srv-input
    list(APPEND BACKEND_SOURCES src/nomad_backend.cxx)
    list(APPEND BACKEND_DEPENDS "${NOMAD_SDK}/lib/libnomad.a")
endif()

# ---------------------------------------------------------------------------
# Optional native libinput + libudev support
# ---------------------------------------------------------------------------
set(GIRAFFA_LIBINPUT_ENABLED OFF)
if(PkgConfig_FOUND)
    pkg_check_modules(LIBINPUT QUIET IMPORTED_TARGET libinput libudev)
    if(LIBINPUT_FOUND)
        set(GIRAFFA_LIBINPUT_ENABLED ON)
        list(APPEND BACKEND_DEPENDS PkgConfig::LIBINPUT)
        message(STATUS "backend: libinput + libudev enabled (LibinputSource active)")
    else()
        message(STATUS "backend: libinput-devel/libudev-devel not found — LibinputSource compiled in stub mode")
    endif()
endif()

# ---------------------------------------------------------------------------
# Vulkan 2D Compositor Engine (available whenever nanovg::vk is enabled)
# ---------------------------------------------------------------------------
set(GIRAFFA_VULKAN_COMPOSITOR_ENABLED OFF)
if(TARGET nanovg::vk)
    set(GIRAFFA_VULKAN_COMPOSITOR_ENABLED ON)
    list(APPEND BACKEND_SOURCES src/vulkan_compositor.cxx)
    list(APPEND BACKEND_DEPENDS nanovg::vk)
    message(STATUS "backend: VulkanCompositor enabled (layers, Dual-Kawase blur, post-process)")
endif()

# ---------------------------------------------------------------------------
# Nested Wayland + Vulkan (nanovg::vk) host backend
# ---------------------------------------------------------------------------
set(GIRAFFA_WAYLAND_VK_ENABLED OFF)
if(PkgConfig_FOUND AND TARGET nanovg::vk)
    pkg_check_modules(WAYLAND_HOST QUIET IMPORTED_TARGET wayland-client wayland-cursor xkbcommon)
    pkg_check_modules(WAYLAND_PROTOCOLS QUIET wayland-protocols)
    find_program(WAYLAND_SCANNER_EXE wayland-scanner)

    if(WAYLAND_HOST_FOUND AND WAYLAND_PROTOCOLS_FOUND AND WAYLAND_SCANNER_EXE)
        pkg_get_variable(WL_PROTO_DIR wayland-protocols pkgdatadir)
        set(XDG_SHELL_XML "${WL_PROTO_DIR}/stable/xdg-shell/xdg-shell.xml")

        if(EXISTS "${XDG_SHELL_XML}")
            set(XDG_GEN_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated")
            file(MAKE_DIRECTORY "${XDG_GEN_DIR}")
            set(XDG_HDR "${XDG_GEN_DIR}/xdg-shell-client-protocol.h")
            set(XDG_SRC "${XDG_GEN_DIR}/xdg-shell-client-protocol.c")

            add_custom_command(
                OUTPUT "${XDG_HDR}"
                COMMAND "${WAYLAND_SCANNER_EXE}" client-header "${XDG_SHELL_XML}" "${XDG_HDR}"
                DEPENDS "${XDG_SHELL_XML}"
                COMMENT "wayland-scanner: generating xdg-shell-client-protocol.h"
                VERBATIM
            )
            add_custom_command(
                OUTPUT "${XDG_SRC}"
                COMMAND "${WAYLAND_SCANNER_EXE}" private-code "${XDG_SHELL_XML}" "${XDG_SRC}"
                DEPENDS "${XDG_SHELL_XML}"
                COMMENT "wayland-scanner: generating xdg-shell-client-protocol.c"
                VERBATIM
            )

            set(GIRAFFA_WAYLAND_VK_ENABLED ON)
            list(APPEND BACKEND_SOURCES src/wayland_vulkan_backend.cxx "${XDG_SRC}" "${XDG_HDR}")
            list(APPEND BACKEND_DEPENDS nanovg::vk PkgConfig::WAYLAND_HOST)
            message(STATUS "backend: Nested Wayland + Vulkan (nanovg::vk) enabled")
        endif()
    else()
        message(STATUS "backend: Wayland host libraries or wayland-scanner missing — WaylandVulkanBackend disabled")
    endif()
endif()

giraffa_add_module(backend
    SOURCES
        ${BACKEND_SOURCES}
    DEPENDS
        ${BACKEND_DEPENDS}
)

if(GIRAFFA_LIBINPUT_ENABLED)
    target_compile_definitions(backend PUBLIC GIRAFFA_HAS_LIBINPUT=1)
endif()

if(GIRAFFA_VULKAN_COMPOSITOR_ENABLED)
    target_compile_definitions(backend PUBLIC GIRAFFA_HAS_VULKAN_COMPOSITOR=1)
endif()

if(GIRAFFA_WAYLAND_VK_ENABLED)
    target_compile_definitions(backend PUBLIC GIRAFFA_HAS_WAYLAND_VULKAN=1)
    target_include_directories(backend PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
endif()
