# giraffa_add_module(<name>
#     [EXECUTABLE]              — собрать программу вместо библиотеки
#     [SOURCES <file>...]       — исходники (пути относительно каталога модуля);
#                                 если не заданы, берутся src/*.c, src/*.cpp, src/*.cxx
#     [INCLUDE_DIRS <dir>...]   — include-каталоги (по умолчанию: include, src)
#     [DEPENDS <target>...])    — зависимости
#
# Библиотека без исходников создаётся как INTERFACE (только заголовки).
function(giraffa_add_module name)
    cmake_parse_arguments(ARG "EXECUTABLE" "" "SOURCES;INCLUDE_DIRS;DEPENDS" ${ARGN})

    if(NOT ARG_INCLUDE_DIRS)
        foreach(dir include src)
            if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${dir}")
                list(APPEND ARG_INCLUDE_DIRS "${dir}")
            endif()
        endforeach()
    endif()

    if(ARG_SOURCES)
        set(sources ${ARG_SOURCES})
    else()
        file(GLOB_RECURSE sources CONFIGURE_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/src/*.c"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cxx")
    endif()

    if(ARG_EXECUTABLE)
        add_executable(${name} ${sources})
        set_property(TARGET ${name} APPEND PROPERTY LINK_DEPENDS ${GIRAFFA_RUNTIME_LIBS})
        set(scope PRIVATE)
    elseif(sources)
        add_library(${name} ${sources})
        add_library(Giraffa::${name} ALIAS ${name})
        set(scope PUBLIC)
    else()
        add_library(${name} INTERFACE)
        add_library(Giraffa::${name} ALIAS ${name})
        set(scope INTERFACE)
    endif()

    foreach(dir ${ARG_INCLUDE_DIRS})
        target_include_directories(${name} ${scope} "${CMAKE_CURRENT_SOURCE_DIR}/${dir}")
    endforeach()

    if(ARG_DEPENDS)
        target_link_libraries(${name} ${scope} ${ARG_DEPENDS})
    endif()
endfunction()

# giraffa_add_flatbuffers(<name>
#     SCHEMAS <file.fbs>...         — пути к .fbs схемам (относительно каталога модуля)
#     [INCLUDE_DIRS <dir>...]       — каталоги поиска include для flatc (-I)
#     [OUTPUT_SUBDIR <subdir>]      — подкаталог в build-директории (по умолчанию: giraffa/protocol)
#     [FLATC_ARGS <arg>...])        — дополнительные флаги flatc
#
# Создаёт INTERFACE-таргет <name> и алиас Giraffa::<name>,
# генерирующий C++-заголовки через flatc и линкующий flatbuffers::flatbuffers.
function(giraffa_add_flatbuffers name)
    cmake_parse_arguments(ARG "" "OUTPUT_SUBDIR" "SCHEMAS;INCLUDE_DIRS;FLATC_ARGS" ${ARGN})

    if(NOT ARG_SCHEMAS)
        message(FATAL_ERROR "giraffa_add_flatbuffers(${name}): SCHEMAS is required")
    endif()

    if(NOT ARG_OUTPUT_SUBDIR)
        set(ARG_OUTPUT_SUBDIR "giraffa/protocol")
    endif()

    set(gen_root "${CMAKE_CURRENT_BINARY_DIR}/generated")
    set(gen_dir "${gen_root}/${ARG_OUTPUT_SUBDIR}")
    file(MAKE_DIRECTORY "${gen_dir}")

    set(include_flags)
    foreach(inc_dir ${ARG_INCLUDE_DIRS})
        if(IS_ABSOLUTE "${inc_dir}")
            list(APPEND include_flags -I "${inc_dir}")
        else()
            list(APPEND include_flags -I "${CMAKE_CURRENT_SOURCE_DIR}/${inc_dir}")
        endif()
    endforeach()

    set(all_schema_abs)
    foreach(schema ${ARG_SCHEMAS})
        if(IS_ABSOLUTE "${schema}")
            list(APPEND all_schema_abs "${schema}")
        else()
            list(APPEND all_schema_abs "${CMAKE_CURRENT_SOURCE_DIR}/${schema}")
        endif()
    endforeach()

    set(generated_headers)
    foreach(schema_abs ${all_schema_abs})
        get_filename_component(schema_name "${schema_abs}" NAME_WE)
        set(out_header "${gen_dir}/${schema_name}_generated.h")

        add_custom_command(
            OUTPUT "${out_header}"
            COMMAND $<TARGET_FILE:flatc>
                --cpp
                --scoped-enums
                --cpp-std c++17
                --gen-compare
                ${include_flags}
                ${ARG_FLATC_ARGS}
                -o "${gen_dir}"
                "${schema_abs}"
            DEPENDS flatc ${all_schema_abs}
            COMMENT "Generating FlatBuffers C++ header for ${schema_name}.fbs"
            VERBATIM
        )
        list(APPEND generated_headers "${out_header}")
    endforeach()

    add_custom_target(${name}_codegen DEPENDS ${generated_headers})

    add_library(${name} INTERFACE)
    add_library(Giraffa::${name} ALIAS ${name})
    add_dependencies(${name} ${name}_codegen)
    target_include_directories(${name} INTERFACE "${gen_root}")
    target_link_libraries(${name} INTERFACE flatbuffers::flatbuffers)
endfunction()

# giraffa_add_app_manifest(<target>
#     ID <app_id>
#     NAME <display name>
#     [ICON <icon>]
#     [ACCEPTS <type>...]
#     [STATE_PERSISTENCE]
#     [SINGLE_INSTANCE]
#     [AUTOSTART]              # сеанс открывает её сам, когда начинается
#     [WIDGET [SLOTS <rail|desktop|tray|quick-settings>...] [SIZE small|medium|large]])
#
# Генерирует ${GIRAFFA_APPS_DIR}/<app_id>.giraffa-app с exec = путь к собранному
# <target> (свой для каждого каталога сборки: build/, build-asan/, ...), на Nomad —
# место установленной программы.
# Каталог манифестов доверенный: сессия запускает приложения только по ним.
set(GIRAFFA_APPS_DIR "${CMAKE_BINARY_DIR}/apps" CACHE INTERNAL "Generated .giraffa-app dir")

function(giraffa_add_app_manifest target)
    cmake_parse_arguments(ARG "STATE_PERSISTENCE;SINGLE_INSTANCE;AUTOSTART;WIDGET" "ID;NAME;ICON;CATEGORY;SIZE" "ACCEPTS;SLOTS" ${ARGN})
    if(NOT ARG_ID OR NOT ARG_NAME)
        message(FATAL_ERROR "giraffa_add_app_manifest(${target}): ID and NAME are required")
    endif()

    set(accepts "")
    foreach(t ${ARG_ACCEPTS})
        if(accepts)
            string(APPEND accepts ", ")
        endif()
        string(APPEND accepts "\"${t}\"")
    endforeach()
    set(persist false)
    if(ARG_STATE_PERSISTENCE)
        set(persist true)
    endif()
    set(single false)
    if(ARG_SINGLE_INSTANCE)
        set(single true)
    endif()
    set(autostart "")
    if(ARG_AUTOSTART)
        set(autostart "autostart = true\n")
    endif()
    set(role "app")
    if(ARG_WIDGET)
        set(role "widget")
    endif()
    set(widget_section "")
    if(ARG_WIDGET)
        set(slots "")
        foreach(sl ${ARG_SLOTS})
            if(slots)
                string(APPEND slots ", ")
            endif()
            string(APPEND slots "\"${sl}\"")
        endforeach()
        set(size "${ARG_SIZE}")
        if(NOT size)
            set(size "medium")
        endif()
        set(widget_section "\n[widget]\nslots = [${slots}]\nsize = \"${size}\"\n")
    endif()
    set(category "${ARG_CATEGORY}")
    if(NOT category)
        if(ARG_WIDGET)
            set(category "Widgets")
        else()
            set(category "Utilities")
        endif()
    endif()

    # Where the installed program will be.
    set(exec "$<TARGET_FILE:${target}>")
    if(NOMAD)
        set(exec "${GIRAFFA_RUNTIME_ROOT}/bin/$<TARGET_FILE_NAME:${target}>")
    endif()

    file(GENERATE
        OUTPUT "${GIRAFFA_APPS_DIR}/${ARG_ID}.giraffa-app"
        CONTENT "# Generated by CMake (giraffa_add_app_manifest). Do not edit.
[app]
id = \"${ARG_ID}\"
name = \"${ARG_NAME}\"
icon = \"${ARG_ICON}\"
category = \"${category}\"
role = \"${role}\"
exec = [\"${exec}\"]
accepts = [${accepts}]
state_persistence = ${persist}
single_instance = ${single}
${autostart}${widget_section}")
endfunction()

# giraffa_add_app_settings(
#     ID <app_id>
#     FILE <schema_file>)
#
# Копирует декларативную схему настроек <schema_file> в
# ${GIRAFFA_APPS_DIR}/<app_id>.giraffa-settings, чтобы приложение Settings
# автоматически подхватило её даже когда само приложение не запущено.
function(giraffa_add_app_settings)
    cmake_parse_arguments(ARG "" "ID;FILE" "" ${ARGN})
    if(NOT ARG_ID OR NOT ARG_FILE)
        message(FATAL_ERROR "giraffa_add_app_settings: ID and FILE are required")
    endif()
    set(src_file "${ARG_FILE}")
    if(NOT IS_ABSOLUTE "${src_file}")
        set(src_file "${CMAKE_CURRENT_SOURCE_DIR}/${src_file}")
    endif()
    file(MAKE_DIRECTORY "${GIRAFFA_APPS_DIR}")
    configure_file("${src_file}" "${GIRAFFA_APPS_DIR}/${ARG_ID}.giraffa-settings" COPYONLY)
endfunction()
