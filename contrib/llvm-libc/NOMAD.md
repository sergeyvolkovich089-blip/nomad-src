# llvm-libc 22.1.8 (vendored)

Source: https://github.com/llvm/llvm-project, tag `llvmorg-22.1.8`
(commit ca7933e47d3a3451d81e72ac174dcb5aa28b59d1), directory `libc/`.
License: Apache-2.0 WITH LLVM-exception (`LICENSE.TXT`).

Kept: `src`, `include`, `hdr`, `config`, `shared`, `startup`,
`utils/hdrgen`. Dropped: tests, docs, benchmarks, fuzzing, the other
utils. The `CMakeLists.txt` files stay as the reference for which
support objects an entry point needs; the nomad build does not use
CMake (see `user-servers/libc/contents.py`).

The compiler must match: clang 22.1.8 (`zig cc` 0.17.1 ships it).

Local changes (keep this list exact):

1. `src/__support/threads/mutex.h`: under `LIBC_TARGET_OS_IS_NOMAD`,
   include `src/__support/threads/nomad/mutex.h` (found in
   `user-servers/libc/nomad/` through the include path).
2. `src/stdio/generic/fputc.cpp`, `putc.cpp`, `putchar.cpp`: on
   success return the character written (`uc`), as ISO C requires;
   the vendor returned `0`.
3. `src/__support/File/file.h`: the stream queries the `stdio_ext.h`
   functions need (`pending_output`, `reading`, `purge`, `read_ahead`,
   `read_pointer`, `advance_read_pointer`, `set_error`; the C names
   `__fpending` etc. are in `user-servers/libc/nomad/.../file.cpp`).
   `read_pointer`/`advance_read_pointer` take no lock: the caller
   serializes, as `__freadptr` documents.
4. `src/__support/File/file.cpp`, `read_unlocked_fbf` and
   `read_unlocked_nbf`: a read that gives less than was asked for is
   not the end of the stream (a pipe, a console); a read of nothing is.

Everything else nomad needs lives outside this tree, in
`user-servers/libc/nomad/`. Two of those files shadow vendor files of
the same path, because the overlay comes first on the include path
(not edits to this tree, but they replace it on update too):

* `src/__support/OSUtil/io.h` — the vendor picks a platform by
  predefined macros and nomad's target has none;
* `include/llvm-libc-macros/signal-macros.h` and
  `generic-error-number-macros.h` — the ISO signals and five further
  errno codes.
