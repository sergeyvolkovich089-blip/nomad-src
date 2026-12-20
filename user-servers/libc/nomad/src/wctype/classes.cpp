//===-- <wctype.h> (ISO C 7.32) for nomad -----------------------*- C++ -*-===//
//
// The "C" locale's classes: ASCII, as in <ctype.h>; a character outside
// it belongs to no class and maps to itself.
//
//===----------------------------------------------------------------------===//

#include "hdr/types/wint_t.h"
#include "include/llvm-libc-types/wctrans_t.h"
#include "include/llvm-libc-types/wctype_t.h"
#include "src/__support/common.h"
#include "src/__support/macros/config.h"
#include "src/string/memory_utils/inline_strcmp.h"

namespace LIBC_NAMESPACE_DECL {

namespace {

constexpr bool within(wint_t c, char low, char high) {
  return c >= static_cast<wint_t>(low) && c <= static_cast<wint_t>(high);
}
constexpr bool lower(wint_t c) { return within(c, 'a', 'z'); }
constexpr bool upper(wint_t c) { return within(c, 'A', 'Z'); }
constexpr bool alpha(wint_t c) { return lower(c) || upper(c); }
constexpr bool digit(wint_t c) { return within(c, '0', '9'); }
constexpr bool alnum(wint_t c) { return alpha(c) || digit(c); }
constexpr bool blank(wint_t c) { return c == ' ' || c == '\t'; }
constexpr bool cntrl(wint_t c) { return c < 0x20 || c == 0x7F; }
constexpr bool graph(wint_t c) { return c > 0x20 && c < 0x7F; }
constexpr bool print(wint_t c) { return c >= 0x20 && c < 0x7F; }
constexpr bool punct(wint_t c) { return graph(c) && !alnum(c); }
constexpr bool space(wint_t c) { return c == ' ' || within(c, '\t', '\r'); }
constexpr bool xdigit(wint_t c) {
  return digit(c) || within(c, 'a', 'f') || within(c, 'A', 'F');
}

struct Class {
  const char *name;
  bool (*has)(wint_t);
};
constexpr Class CLASSES[] = {
    {"alnum", alnum}, {"alpha", alpha}, {"blank", blank}, {"cntrl", cntrl},
    {"digit", digit}, {"graph", graph}, {"lower", lower}, {"print", print},
    {"punct", punct}, {"space", space}, {"upper", upper}, {"xdigit", xdigit},
};
constexpr wctype_t COUNT = sizeof(CLASSES) / sizeof(CLASSES[0]);

enum : wctrans_t { TO_LOWER = 1, TO_UPPER = 2 };

bool same(const char *a, const char *b) {
  return inline_strcmp(a, b, [](char x, char y) { return x - y; }) == 0;
}

} // namespace

#define CLASS_FUNCTION(NAME)                                                   \
  int isw##NAME(wint_t c);                                                     \
  LLVM_LIBC_FUNCTION(int, isw##NAME, (wint_t c)) { return NAME(c); }

CLASS_FUNCTION(alnum)
CLASS_FUNCTION(blank)
CLASS_FUNCTION(cntrl)
CLASS_FUNCTION(digit)
CLASS_FUNCTION(graph)
CLASS_FUNCTION(lower)
CLASS_FUNCTION(print)
CLASS_FUNCTION(punct)
CLASS_FUNCTION(space)
CLASS_FUNCTION(upper)
CLASS_FUNCTION(xdigit)

wint_t towlower(wint_t c);
LLVM_LIBC_FUNCTION(wint_t, towlower, (wint_t c)) {
  return upper(c) ? c + ('a' - 'A') : c;
}

wint_t towupper(wint_t c);
LLVM_LIBC_FUNCTION(wint_t, towupper, (wint_t c)) {
  return lower(c) ? c - ('a' - 'A') : c;
}

// A descriptor is the class's place in the table, from 1; 0 is no class.
wctype_t wctype(const char *property);
LLVM_LIBC_FUNCTION(wctype_t, wctype, (const char *property)) {
  for (wctype_t i = 0; i < COUNT; ++i)
    if (same(CLASSES[i].name, property))
      return i + 1;
  return 0;
}

int iswctype(wint_t c, wctype_t desc);
LLVM_LIBC_FUNCTION(int, iswctype, (wint_t c, wctype_t desc)) {
  return desc != 0 && desc <= COUNT && CLASSES[desc - 1].has(c);
}

wctrans_t wctrans(const char *property);
LLVM_LIBC_FUNCTION(wctrans_t, wctrans, (const char *property)) {
  return same(property, "tolower")   ? TO_LOWER
         : same(property, "toupper") ? TO_UPPER
                                     : 0;
}

wint_t towctrans(wint_t c, wctrans_t desc);
LLVM_LIBC_FUNCTION(wint_t, towctrans, (wint_t c, wctrans_t desc)) {
  if (desc == TO_LOWER && upper(c))
    return c + ('a' - 'A');
  if (desc == TO_UPPER && lower(c))
    return c - ('a' - 'A');
  return c;
}

} // namespace LIBC_NAMESPACE_DECL
