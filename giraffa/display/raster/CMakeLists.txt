giraffa_add_module(raster
    SOURCES
        src/display_list.cxx
        src/nanovg_canvas.cxx
        src/software_canvas.cxx
        src/frame_damage.cxx
        src/font_engine.cxx
        src/resource_store.cxx
        src/image_decoder.cxx
        src/glass.cxx
        src/document_surface.cxx
        src/surface_content.cxx
        src/window_theme.cxx
        src/window_chrome.cxx
        src/raster_worker.cxx
        src/scene.cxx
        src/shell_surface.cxx
        src/raster_engine.cxx
    DEPENDS
        Giraffa::protocol
        Giraffa::ipc
        Giraffa::i18n
        Giraffa::objects
        Giraffa::input
        Giraffa::config
        litehtml::litehtml
        harfbuzz::harfbuzz
        lunasvg::lunasvg
        nanovg::nanovg
)

if(TARGET WebP::webpdecoder)
    target_link_libraries(raster PRIVATE WebP::webpdecoder)
    target_compile_definitions(raster PUBLIC GIRAFFA_HAS_WEBP=1)
endif()
