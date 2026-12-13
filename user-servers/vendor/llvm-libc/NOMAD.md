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

Everything else nomad needs lives outside this tree, in
`user-servers/libc/nomad/`. Two of those files shadow vendor files of
the same path, because the overlay comes first on the include path
(not edits to this tree, but they replace it on update too):

* `src/__support/OSUtil/io.h` — the vendor picks a platform by
  predefined macros and nomad's target has none;
* `include/llvm-libc-macros/signal-macros.h` and
  `generic-error-number-macros.h` — the ISO signals and five further
  errno codes.
