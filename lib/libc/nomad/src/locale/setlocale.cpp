//===-- setlocale for nomad: "C" and "C.UTF-8" ---------------*- C++ -*-===//

#include "src/locale/setlocale.h"
#include "hdr/locale_macros.h"
#include "src/__support/CPP/string_view.h"
#include "src/__support/common.h"
#include "src/__support/macros/config.h"

namespace LIBC_NAMESPACE_DECL {

// ISO C 7.11.1.1: a null locale asks for the current one (upstream's
// version reads through the null pointer). The two locales differ by
// name only: the multibyte functions are UTF-8 in both. "", the native
// environment, is UTF-8, and programs learn it from the name.
LLVM_LIBC_FUNCTION(char *, setlocale, (int category, const char *locale_name)) {
  if (category < 0 || category > LC_ALL)
    return nullptr;
  static char c_name[] = "C";
  static char utf8_name[] = "C.UTF-8";
  static char *current = c_name;
  if (locale_name != nullptr) {
    cpp::string_view name(locale_name);
    if (name.empty() || name == "C.UTF-8")
      current = utf8_name;
    else if (name == "C" || name == "POSIX")
      current = c_name;
    else
      return nullptr;
  }
  return current;
}

} // namespace LIBC_NAMESPACE_DECL
