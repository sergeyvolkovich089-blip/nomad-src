giraffa_add_flatbuffers(protocol_schema
    SCHEMAS
        schemas/common.fbs
        schemas/pixel_mode.fbs
        schemas/document_mode.fbs
        schemas/input.fbs
        schemas/presentations.fbs
        schemas/messages.fbs
    INCLUDE_DIRS
        schemas
    OUTPUT_SUBDIR
        giraffa/protocol
)

giraffa_add_module(protocol
    DEPENDS
        Giraffa::protocol_schema
)
