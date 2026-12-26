#include <giraffa/objects/datatype_abi.h>

#include <ctype.h>
#include <stdio.h>
#include <string.h>

static int skip_ws_and_comments(const uint8_t *b, size_t len, size_t *pos) {
  while (*pos < len) {
    uint8_t c = b[*pos];
    if (c == '#') {
      while (*pos < len && b[*pos] != '\n') ++(*pos);
    } else if (isspace(c)) {
      ++(*pos);
    } else {
      return 1;
    }
  }
  return 0;
}

static int read_uint(const uint8_t *b, size_t len, size_t *pos, uint32_t *out) {
  if (!skip_ws_and_comments(b, len, pos)) return 0;
  uint32_t v = 0;
  int digits = 0;
  while (*pos < len && isdigit(b[*pos])) {
    if (v > 1000000u) return 0;
    v = v * 10u + (uint32_t)(b[*pos] - '0');
    ++(*pos);
    digits = 1;
  }
  *out = v;
  return digits;
}

static int parse_header(const uint8_t *b, size_t len, int *is_binary,
                        uint32_t *w, uint32_t *h, uint32_t *maxv, size_t *data_pos) {
  if (!b || len < 7 || b[0] != 'P' || (b[1] != '6' && b[1] != '3') || !isspace(b[2])) {
    return 0;
  }
  *is_binary = (b[1] == '6');
  size_t pos = 2;
  if (!read_uint(b, len, &pos, w) || !read_uint(b, len, &pos, h) ||
      !read_uint(b, len, &pos, maxv)) {
    return 0;
  }
  if (*w == 0 || *h == 0 || *w > 16384u || *h > 16384u || *maxv == 0 || *maxv > 255u) {
    return 0;
  }
  if (pos >= len || !isspace(b[pos])) return 0;
  ++pos;
  *data_pos = pos;
  return 1;
}

static int ppm_sniff(const uint8_t *bytes, size_t len) {
  int bin = 0;
  uint32_t w = 0, h = 0, mv = 0;
  size_t dp = 0;
  return parse_header(bytes, len, &bin, &w, &h, &mv, &dp);
}

static int ppm_decode_rgba(const uint8_t *bytes, size_t len, uint32_t *out_w,
                           uint32_t *out_h, GiraffaDatatypeAllocFn alloc_fn,
                           void *alloc_ctx) {
  int bin = 0;
  uint32_t w = 0, h = 0, mv = 0;
  size_t pos = 0;
  if (!parse_header(bytes, len, &bin, &w, &h, &mv, &pos) || !alloc_fn) {
    return 0;
  }
  const size_t npix = (size_t)w * (size_t)h;
  if (bin && len - pos < npix * 3u) {
    return 0;
  }
  uint8_t *dst = alloc_fn(npix * 4u, alloc_ctx);
  if (!dst) return 0;

  if (bin) {
    for (size_t i = 0; i < npix; ++i) {
      uint32_t r = bytes[pos + i * 3u + 0u];
      uint32_t g = bytes[pos + i * 3u + 1u];
      uint32_t bl = bytes[pos + i * 3u + 2u];
      if (r > mv) r = mv;
      if (g > mv) g = mv;
      if (bl > mv) bl = mv;
      dst[i * 4u + 0u] = (uint8_t)((r * 255u) / mv);
      dst[i * 4u + 1u] = (uint8_t)((g * 255u) / mv);
      dst[i * 4u + 2u] = (uint8_t)((bl * 255u) / mv);
      dst[i * 4u + 3u] = 255u;
    }
  } else {
    for (size_t i = 0; i < npix; ++i) {
      uint32_t r = 0, g = 0, bl = 0;
      if (!read_uint(bytes, len, &pos, &r) || !read_uint(bytes, len, &pos, &g) ||
          !read_uint(bytes, len, &pos, &bl)) {
        return 0;
      }
      if (r > mv) r = mv;
      if (g > mv) g = mv;
      if (bl > mv) bl = mv;
      dst[i * 4u + 0u] = (uint8_t)((r * 255u) / mv);
      dst[i * 4u + 1u] = (uint8_t)((g * 255u) / mv);
      dst[i * 4u + 2u] = (uint8_t)((bl * 255u) / mv);
      dst[i * 4u + 3u] = 255u;
    }
  }
  *out_w = w;
  *out_h = h;
  return 1;
}

static size_t ppm_summarize(const uint8_t *bytes, size_t len, char *out_buf,
                            size_t out_cap) {
  int bin = 0;
  uint32_t w = 0, h = 0, mv = 0;
  size_t pos = 0;
  if (!out_buf || out_cap == 0 || !parse_header(bytes, len, &bin, &w, &h, &mv, &pos)) {
    return 0;
  }
  int n = snprintf(out_buf, out_cap, "PPM (%s) %ux%u", bin ? "P6 binary" : "P3 ASCII", w, h);
  if (n < 0) return 0;
  return (size_t)n >= out_cap ? (out_cap - 1u) : (size_t)n;
}

static const GiraffaDatatypeVTable kPpmVTable = {
    GIRAFFA_DATATYPE_ABI_VERSION,
    "giraffa.datatype.ppm",
    "Portable Pixmap (PPM)",
    "image/x-portable-pixmap",
    "image/*",
    ".ppm",
    ppm_sniff,
    ppm_decode_rgba,
    ppm_summarize,
};

GIRAFFA_DATATYPE_EXPORT const GiraffaDatatypeVTable *giraffa_datatype_query(void) {
  return &kPpmVTable;
}
