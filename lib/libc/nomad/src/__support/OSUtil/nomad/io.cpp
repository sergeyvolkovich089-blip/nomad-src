//===-- nomad OSUtil io: the libc's own diagnostics -------------*- C++ -*-===//
//
// Unbuffered writes straight to the kernel log (assertions, the stack
// protector): they must work when stdio itself is broken.
//
//===----------------------------------------------------------------------===//

#include "io.h"
#include "sys.h"

namespace LIBC_NAMESPACE_DECL {

ssize_t read_from_stdin(char *, size_t) { return 0; }

void write_to_stderr(cpp::string_view msg) {
  nomad_os::log_write(msg.data(), msg.size());
}

void write_to_stdout(cpp::string_view msg) {
  nomad_os::log_write(msg.data(), msg.size());
}

} // namespace LIBC_NAMESPACE_DECL
