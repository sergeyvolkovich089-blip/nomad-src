#ifndef GIRAFFA_OBJECTS_DATATYPE_ABI_H
#define GIRAFFA_OBJECTS_DATATYPE_ABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * AmigaOS-inspired DataType plugin ABI (stable C contract).
 *
 * Every external `.datatype` library (`.so` on Linux, native module on GiraffaOS)
 * exports a single C symbol named `giraffa_datatype_query` returning a pointer
 * to a static `GiraffaDatatypeVTable` with `abi_version == GIRAFFA_DATATYPE_ABI_VERSION`.
 *
 * Memory ownership: plugins never return heap pointers that the host must free.
 * Pixel output is allocated through the host-supplied `alloc_fn` callback so
 * plugins stay safe across separate heaps, compilers, and OS kernels.
 */
#define GIRAFFA_DATATYPE_ABI_VERSION 1u
#define GIRAFFA_DATATYPE_QUERY_SYMBOL "giraffa_datatype_query"

typedef uint8_t *(*GiraffaDatatypeAllocFn)(size_t byte_count, void *ctx);

typedef struct GiraffaDatatypeVTable {
  uint32_t abi_version;
  const char *id;             /* e.g. "giraffa.datatype.ppm" */
  const char *name;           /* human-readable, e.g. "PPM/PGM Image" */
  const char *mime_type;      /* e.g. "image/x-portable-pixmap" */
  const char *superclass;     /* e.g. "image/*", "text/*", "giraffa/fs.file" */
  const char *extension_hint; /* optional comma-separated hints, e.g. ".ppm,.pgm" */

  /** Required. Cheap magic-byte check; return non-zero if `bytes` matches. */
  int (*sniff)(const uint8_t *bytes, size_t len);

  /** Optional. Decode to unpremultiplied RGBA8888 using `alloc_fn(w*h*4, ctx)`.
   *  Return non-zero on success. */
  int (*decode_rgba)(const uint8_t *bytes, size_t len, uint32_t *out_w,
                     uint32_t *out_h, GiraffaDatatypeAllocFn alloc_fn,
                     void *alloc_ctx);

  /** Optional. Write a short UTF-8 human summary into `out_buf` (NUL-terminated).
   *  Return number of bytes written excluding NUL (0 if unavailable). */
  size_t (*summarize)(const uint8_t *bytes, size_t len, char *out_buf,
                      size_t out_cap);
} GiraffaDatatypeVTable;

typedef const GiraffaDatatypeVTable *(*GiraffaDatatypeQueryFn)(void);

#if defined(_WIN32)
#define GIRAFFA_DATATYPE_EXPORT __declspec(dllexport)
#elif defined(__GNUC__) || defined(__clang__)
#define GIRAFFA_DATATYPE_EXPORT __attribute__((visibility("default")))
#else
#define GIRAFFA_DATATYPE_EXPORT
#endif

#ifdef __cplusplus
}
#endif

#endif /* GIRAFFA_OBJECTS_DATATYPE_ABI_H */
