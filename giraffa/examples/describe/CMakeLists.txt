# Команда оболочки: чем система считает файл. Её исходник — пример Foundation
# в SDK (share/examples/foundation, build/steps.py full_sdk).
giraffa_add_module(giraffa_describe
    EXECUTABLE
    SOURCES
        main.cxx
    DEPENDS
        Giraffa::foundation
)
set_target_properties(giraffa_describe PROPERTIES OUTPUT_NAME describe)
