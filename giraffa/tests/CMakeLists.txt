giraffa_add_module(packet_stream_test EXECUTABLE
    SOURCES
        packet_stream_test.cxx
    DEPENDS
        Giraffa::ipc
)

add_test(NAME packet_stream_test COMMAND packet_stream_test)

giraffa_add_module(protocol_ipc_test EXECUTABLE
    SOURCES
        protocol_ipc_test.cxx
    DEPENDS
        Giraffa::libdisplay
)

add_test(NAME protocol_ipc_test COMMAND protocol_ipc_test)

giraffa_add_module(raster_engine_test EXECUTABLE
    SOURCES
        raster_engine_test.cxx
    DEPENDS
        Giraffa::raster
        Giraffa::libdisplay
)

target_compile_definitions(raster_engine_test PRIVATE
    GIRAFFA_PROJECT_ROOT="${CMAKE_SOURCE_DIR}"
    GIRAFFA_TEST_FONT_PATH="${CMAKE_SOURCE_DIR}/fonts/Roboto-Regular.ttf"
)

add_test(NAME raster_engine_test COMMAND raster_engine_test)

giraffa_add_module(i18n_presentations_test EXECUTABLE
    SOURCES
        i18n_presentations_test.cxx
    DEPENDS
        Giraffa::raster
        Giraffa::libdisplay
)

target_compile_definitions(i18n_presentations_test PRIVATE
    GIRAFFA_TEST_FONT_PATH="${CMAKE_SOURCE_DIR}/fonts/Roboto-Regular.ttf"
)

add_test(NAME i18n_presentations_test COMMAND i18n_presentations_test)

giraffa_add_module(input_pipeline_test EXECUTABLE
    SOURCES
        input_pipeline_test.cxx
    DEPENDS
        Giraffa::raster
        Giraffa::input
)

target_compile_definitions(input_pipeline_test PRIVATE
    GIRAFFA_TEST_FONT_PATH="${CMAKE_SOURCE_DIR}/fonts/Roboto-Regular.ttf"
)

add_test(NAME input_pipeline_test COMMAND input_pipeline_test)

giraffa_add_module(window_manager_test EXECUTABLE
    SOURCES
        window_manager_test.cxx
    DEPENDS
        Giraffa::wm_core
)

target_compile_definitions(window_manager_test PRIVATE
    GIRAFFA_TEST_FONT_PATH="${CMAKE_SOURCE_DIR}/fonts/Roboto-Regular.ttf"
)

add_test(NAME window_manager_test COMMAND window_manager_test)

giraffa_add_module(backend_input_test EXECUTABLE
    SOURCES
        backend_input_test.cxx
    DEPENDS
        Giraffa::backend
)

add_test(NAME backend_input_test COMMAND backend_input_test)

giraffa_add_module(software_renderer_test EXECUTABLE
    SOURCES
        software_renderer_test.cxx
    DEPENDS
        Giraffa::backend
)

target_compile_definitions(software_renderer_test PRIVATE
    GIRAFFA_TEST_FONT_PATH="${CMAKE_SOURCE_DIR}/fonts/Roboto-Regular.ttf"
)

add_test(NAME software_renderer_test COMMAND software_renderer_test)

giraffa_add_module(config_vfs_test EXECUTABLE
    SOURCES
        config_vfs_test.cxx
    DEPENDS
        Giraffa::config
        Giraffa::vfs
        Giraffa::raster
        Giraffa::wm_core
)

target_compile_definitions(config_vfs_test PRIVATE
    GIRAFFA_PROJECT_ROOT="${CMAKE_SOURCE_DIR}"
)

add_test(NAME config_vfs_test COMMAND config_vfs_test)

giraffa_add_module(theme_engine_test EXECUTABLE
    SOURCES
        theme_engine_test.cxx
    DEPENDS
        Giraffa::config
        Giraffa::raster
)

target_compile_definitions(theme_engine_test PRIVATE
    GIRAFFA_PROJECT_ROOT="${CMAKE_SOURCE_DIR}"
)

add_test(NAME theme_engine_test COMMAND theme_engine_test)

giraffa_add_module(project_snapshot_test EXECUTABLE
    SOURCES
        project_snapshot_test.cxx
    DEPENDS
        Giraffa::wm_core
        Giraffa::libdisplay
        Giraffa::vfs
)

add_test(NAME project_snapshot_test COMMAND project_snapshot_test)

giraffa_add_module(client_isolation_test EXECUTABLE
    SOURCES
        client_isolation_test.cxx
    DEPENDS
        Giraffa::raster
        Giraffa::libdisplay
)

add_test(NAME client_isolation_test COMMAND client_isolation_test)

giraffa_add_module(apps_test EXECUTABLE
    SOURCES
        apps_test.cxx
    DEPENDS
        Giraffa::apps
)

add_test(NAME apps_test COMMAND apps_test)

giraffa_add_module(apps_view_test EXECUTABLE
    SOURCES
        apps_view_test.cxx
        ${CMAKE_SOURCE_DIR}/examples/filer/apps_view.cxx
    DEPENDS
        Giraffa::apps
        Giraffa::input
)
target_include_directories(apps_view_test PRIVATE ${CMAKE_SOURCE_DIR}/examples/filer)

add_test(NAME apps_view_test COMMAND apps_view_test)

giraffa_add_module(folder_art_test EXECUTABLE
    SOURCES
        folder_art_test.cxx
        ${CMAKE_SOURCE_DIR}/examples/filer/folder_art.cxx
    DEPENDS
        Giraffa::raster
        Giraffa::vfs
)
target_include_directories(folder_art_test PRIVATE ${CMAKE_SOURCE_DIR}/examples/filer)
target_compile_definitions(folder_art_test PRIVATE
    GIRAFFA_TEST_FONT_PATH="${CMAKE_SOURCE_DIR}/fonts/Roboto-Regular.ttf"
)

add_test(NAME folder_art_test COMMAND folder_art_test)

giraffa_add_module(resources_test EXECUTABLE
    SOURCES
        resources_test.cxx
    DEPENDS
        Giraffa::raster
        Giraffa::apps
        Giraffa::vfs
)

target_compile_definitions(resources_test PRIVATE
    GIRAFFA_PROJECT_ROOT="${CMAKE_SOURCE_DIR}"
    GIRAFFA_DEFAULT_APPS_DIR="${GIRAFFA_APPS_DIR}"
)

add_test(NAME resources_test COMMAND resources_test)

giraffa_add_module(session_manager_test EXECUTABLE
    SOURCES
        session_manager_test.cxx
    DEPENDS
        Giraffa::wm_core
)

target_compile_definitions(session_manager_test PRIVATE
    GIRAFFA_PROJECT_ROOT="${CMAKE_SOURCE_DIR}"
    GIRAFFA_BUILD_DATATYPES_DIR="${CMAKE_BINARY_DIR}/datatypes"
)

add_test(NAME session_manager_test COMMAND session_manager_test)

find_package(PkgConfig QUIET)
if(TARGET wayland_frontend AND PkgConfig_FOUND)
    pkg_check_modules(WL_CLIENT_TEST QUIET IMPORTED_TARGET wayland-client)
    if(WL_CLIENT_TEST_FOUND)
        giraffa_add_module(wayland_frontend_test EXECUTABLE
            SOURCES
                wayland_frontend_test.cxx
            DEPENDS
                Giraffa::wayland_frontend
                Giraffa::wm_core
                PkgConfig::WL_CLIENT_TEST
        )
        add_dependencies(wayland_frontend_test wayland_frontend_client_protocol)
        target_include_directories(wayland_frontend_test PRIVATE "${GIRAFFA_WL_GENERATED_DIR}")
        target_compile_definitions(wayland_frontend_test PRIVATE
            GIRAFFA_TEST_FONT_PATH="${CMAKE_SOURCE_DIR}/fonts/Roboto-Regular.ttf")
        add_test(NAME wayland_frontend_test COMMAND wayland_frontend_test)
    endif()
endif()

giraffa_add_module(settings_view_test EXECUTABLE
    SOURCES
        settings_view_test.cxx
        ${CMAKE_SOURCE_DIR}/examples/settings/settings_view.cxx
    DEPENDS
        Giraffa::apps
        Giraffa::config
        Giraffa::ui
)
target_include_directories(settings_view_test PRIVATE ${CMAKE_SOURCE_DIR}/examples/settings)

add_test(NAME settings_view_test COMMAND settings_view_test)

# The pages that talk to the system's servers, over servers of the test.
giraffa_add_module(system_pages_test EXECUTABLE
    SOURCES
        system_pages_test.cxx
        ${CMAKE_SOURCE_DIR}/examples/settings/settings_view.cxx
        ${CMAKE_SOURCE_DIR}/examples/settings/network_page.cxx
        ${CMAKE_SOURCE_DIR}/examples/settings/users_page.cxx
    DEPENDS
        Giraffa::apps
        Giraffa::config
        Giraffa::ui
        nomad_netconf
)
target_include_directories(system_pages_test PRIVATE ${CMAKE_SOURCE_DIR}/examples/settings)
add_test(NAME system_pages_test COMMAND system_pages_test)

# The store, over a package manager in memory.
giraffa_add_module(store_test EXECUTABLE
    SOURCES
        store_test.cxx
        ${CMAKE_SOURCE_DIR}/examples/store/catalog.cxx
        ${CMAKE_SOURCE_DIR}/examples/store/packages_demo.cxx
        ${CMAKE_SOURCE_DIR}/examples/store/store.cxx
        ${CMAKE_SOURCE_DIR}/examples/store/store_view.cxx
    DEPENDS
        Giraffa::apps
        Giraffa::foundation
        Giraffa::raster
        Giraffa::ui
)
target_include_directories(store_test PRIVATE ${CMAKE_SOURCE_DIR}/examples/store)
add_test(NAME store_test COMMAND store_test)

# The picture viewer without its window.
giraffa_add_module(viewer_test EXECUTABLE
    SOURCES
        viewer_test.cxx
        ${CMAKE_SOURCE_DIR}/examples/viewer/photo.cxx
    DEPENDS
        Giraffa::foundation
)
target_include_directories(viewer_test PRIVATE ${CMAKE_SOURCE_DIR}/examples/viewer)
add_test(NAME viewer_test COMMAND viewer_test)

# The music player without its window; the page is laid out as the desktop does.
giraffa_add_module(music_test EXECUTABLE
    SOURCES
        music_test.cxx
        ${CMAKE_SOURCE_DIR}/examples/player/cover.cxx
        ${CMAKE_SOURCE_DIR}/examples/player/player_view.cxx
        ${CMAKE_SOURCE_DIR}/examples/player/playlist.cxx
    DEPENDS
        Giraffa::foundation
        Giraffa::raster
        Giraffa::ui
)
target_include_directories(music_test PRIVATE ${CMAKE_SOURCE_DIR}/examples/player)
target_compile_definitions(music_test PRIVATE
    SOUND_FILES="${CMAKE_CURRENT_SOURCE_DIR}/sounds/"
    GIRAFFA_THEMES="${CMAKE_SOURCE_DIR}/themes"
    GIRAFFA_FONT="${CMAKE_SOURCE_DIR}/fonts/Roboto-Regular.ttf")
add_test(NAME music_test COMMAND music_test)

# The installer: Nomad's engine over disks in memory.
giraffa_add_module(installer_test EXECUTABLE
    SOURCES
        installer_test.cxx
        ${CMAKE_SOURCE_DIR}/examples/installer/installer.cxx
        ${CMAKE_SOURCE_DIR}/examples/installer/installer_view.cxx
        ${CMAKE_SOURCE_DIR}/examples/installer/system_demo.cxx
    DEPENDS
        Giraffa::foundation
        Giraffa::raster
        Giraffa::ui
        nomad_install
)
target_include_directories(installer_test PRIVATE ${CMAKE_SOURCE_DIR}/examples/installer)
add_test(NAME installer_test COMMAND installer_test)

# Real-GPU regression test for NanoVG's Vulkan backend (skips without a GPU).
if(TARGET nanovg::vk)
    add_executable(nanovg_vk_atlas_test nanovg_vk_atlas_test.cxx)
    target_link_libraries(nanovg_vk_atlas_test PRIVATE nanovg::vk)
    target_compile_definitions(nanovg_vk_atlas_test PRIVATE
        GIRAFFA_TEST_FONT_PATH="${CMAKE_SOURCE_DIR}/fonts/Roboto-Regular.ttf")
    add_test(NAME nanovg_vk_atlas_test COMMAND nanovg_vk_atlas_test)
    # The GPU driver and D-Bus leak on their own; memory errors still fail.
    set_tests_properties(nanovg_vk_atlas_test PROPERTIES
        ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1")

    add_executable(vulkan_compositor_test vulkan_compositor_test.cxx)
    target_link_libraries(vulkan_compositor_test PRIVATE Giraffa::backend)
    add_test(NAME vulkan_compositor_test COMMAND vulkan_compositor_test)
    set_tests_properties(vulkan_compositor_test PROPERTIES
        ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1")
endif()

giraffa_add_module(wallpaper_source_test EXECUTABLE
    SOURCES
        wallpaper_source_test.cxx
    DEPENDS
        Giraffa::wm_core
)
add_test(NAME wallpaper_source_test COMMAND wallpaper_source_test)

giraffa_add_module(image_test EXECUTABLE
    SOURCES
        image_test.cxx
    DEPENDS
        Giraffa::imaging
)

add_test(NAME image_test COMMAND image_test)

giraffa_add_module(foundation_test EXECUTABLE
    SOURCES
        foundation_test.cxx
    DEPENDS
        Giraffa::foundation
)

add_test(NAME foundation_test COMMAND foundation_test)

giraffa_add_module(sound_test EXECUTABLE
    SOURCES
        sound_test.cxx
    DEPENDS
        Giraffa::foundation
)
target_compile_definitions(sound_test PRIVATE SOUND_FILES="${CMAKE_CURRENT_SOURCE_DIR}/sounds/")

add_test(NAME sound_test COMMAND sound_test)

giraffa_add_module(player_test EXECUTABLE
    SOURCES
        player_test.cxx
    DEPENDS
        Giraffa::foundation
)
target_compile_definitions(player_test PRIVATE SOUND_FILES="${CMAKE_CURRENT_SOURCE_DIR}/sounds/")

add_test(NAME player_test COMMAND player_test)
