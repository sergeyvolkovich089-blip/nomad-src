//! The fnmatch plane — the shell wildcard grammar, pure client-side
//! (no RPC, no state, one function): `*`, `?`, `[...]` classes with
//! ranges and negation, backslash escapes, and the flag row musl
//! spells — `FNM_PATHNAME` (`*`/`?` refuse `/`), `FNM_PERIOD` (a
//! leading `.` must match a `.`), `FNM_NOESCAPE` (a `\` is a plain
//! byte), `FNM_LEADING_DIR` (a dirname prefix matches), and
//! `FNM_CASEFOLD`.
//!
//! The return is the Rust word (`true` = match); the C shim
//! translates to musl's own `0`/`FNM_NOMATCH` row.

/// `FNM_PATHNAME` (musl: 0x1) — slash never matches a wildcard.
pub const FNM_PATHNAME: i32 = 0x1;
/// `FNM_NOESCAPE` (musl: 0x2) — backslash is a literal byte.
pub const FNM_NOESCAPE: i32 = 0x2;
/// `FNM_PERIOD` (musl: 0x4) — a leading period matches only a
/// literal period.
pub const FNM_PERIOD: i32 = 0x4;
/// `FNM_FILE_NAME` (musl: `FNM_PATHNAME`'s alias).
pub const FNM_FILE_NAME: i32 = FNM_PATHNAME;
/// `FNM_LEADING_DIR` (musl/GNU: 0x8) — the pattern matches a
/// directory PREFIX of the name.
pub const FNM_LEADING_DIR: i32 = 0x8;
/// `FNM_CASEFOLD` (musl/GNU: 0x10) — case-insensitive compare.
pub const FNM_CASEFOLD: i32 = 0x10;
/// `FNM_NOMATCH` (musl: 1) — the C world's no-match word.
pub const FNM_NOMATCH: i32 = 1;

/// The compare word — `FNM_CASEFOLD`'s own.
fn eq(a: u8, b: u8, fold: bool) -> bool {
    if a == b {
        return true;
    }
    fold && a.to_ascii_lowercase() == b.to_ascii_lowercase()
}

/// Whether `c` at `s[si]` is a component-leading period (the
/// `FNM_PERIOD` word's own trigger: name start, or a component start
/// under `FNM_PATHNAME`).
fn leading_dot(s: &[u8], si: usize, path: bool) -> bool {
    s[si] == b'.' && (si == 0 || (path && s[si - 1] == b'/'))
}

/// Whether the whole `name` matches `pattern` under `flags`.
pub fn fnmatch(pattern: &str, name: &str, flags: i32) -> bool {
    let path = flags & FNM_PATHNAME != 0;
    let fold = flags & FNM_CASEFOLD != 0;
    let period = flags & FNM_PERIOD != 0;
    let esc = flags & FNM_NOESCAPE == 0;
    let pat = pattern.as_bytes();
    let str = name.as_bytes();
    if match_span(pat, str, path, fold, period, esc) {
        return true;
    }
    // FNM_LEADING_DIR: the pattern matches a complete leading
    // directory component (or the whole name).
    if flags & FNM_LEADING_DIR != 0 && !str.is_empty() {
        if !path {
            for i in 0..str.len() {
                if match_span(pat, &str[..i], path, fold, period, esc) {
                    return true;
                }
            }
        } else {
            for i in 1..=str.len() {
                if str[i - 1] == b'/' && match_span(pat, &str[..i - 1], path, fold, period, esc) {
                    return true;
                }
            }
        }
    }
    false
}

/// The matcher's core: one span of pattern against one span of name —
/// the iterative star-backtrack shape (no recursion: the budget is
/// the pattern's own length).
///
/// `esc` — backslash escaping is live (`FNM_NOESCAPE` off): the
/// pattern's `\x` is the literal `x`. The 2026-12-06 fix: the escape
/// word was documented and tested but never implemented — `\*`
/// matched nothing at all (the backslash ate its own literal
/// compare). A trailing lone backslash is a literal backslash
/// (POSIX's own tolerance).
fn match_span(pat: &[u8], s: &[u8], path: bool, fold: bool, period: bool, esc: bool) -> bool {
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star_p, mut star_s) = (usize::MAX, 0usize);
    while si < s.len() {
        if pi < pat.len() {
            // The escape word: `\x` is the literal `x` — the next
            // pattern byte compares literally, whatever it is.
            if esc && pat[pi] == b'\\' && pi + 1 < pat.len() {
                if eq(pat[pi + 1], s[si], fold) {
                    pi += 2;
                    si += 1;
                    continue;
                }
            } else {
                match pat[pi] {
                b'?' => {
                    if !(path && s[si] == b'/') && !(period && leading_dot(s, si, path)) {
                        pi += 1;
                        si += 1;
                        continue;
                    }
                }
                b'*' => {
                    // Collapse the star row, remember the anchor.
                    while pi < pat.len() && pat[pi] == b'*' {
                        pi += 1;
                    }
                    if pi == pat.len() {
                        // The trailing star owns the whole rest: no
                        // slash may remain (PATHNAME), and the star may
                        // not START on a leading dot it never watched
                        // a literal '.' eat (PERIOD — a dot deeper in
                        // the span is unreachable: PATHNAME bars the
                        // slash crossing, and without PATHNAME a dot
                        // leads only at the name's own start).
                        if path && s[si..].contains(&b'/') {
                            return false;
                        }
                        if period && leading_dot(s, si, path) {
                            return false;
                        }
                        return true;
                    }
                    star_p = pi;
                    star_s = si;
                    continue;
                }
                b'[' => {
                    if !(path && s[si] == b'/') && !(period && leading_dot(s, si, path)) {
                        if let Some(next) = bracket(pat, pi, s[si], fold) {
                            pi = next;
                            si += 1;
                            continue;
                        }
                    }
                }
                c => {
                    if eq(c, s[si], fold) {
                        pi += 1;
                        si += 1;
                        continue;
                    }
                }
                }
            }
        }
        // Mismatch: backtrack to the last star, extend its span.
        if star_p != usize::MAX {
            // The star's span may not cross '/' under PATHNAME, nor
            // START on a leading dot under PERIOD.
            if path && s[star_s] == b'/' {
                return false;
            }
            if period && leading_dot(s, star_s, path) {
                return false;
            }
            star_s += 1;
            si = star_s;
            pi = star_p;
        } else {
            return false;
        }
    }
    // The name is spent: the pattern must be spent too (or all stars).
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

/// One bracket class: `pat[at] == '['`, hand back `Some(next_index)`
/// when `c` is in the class, `None` otherwise (an unclosed class
/// never matches — POSIX's own word for a malformed pattern).
fn bracket(pat: &[u8], at: usize, c: u8, fold: bool) -> Option<usize> {
    let mut i = at + 1;
    if i >= pat.len() {
        return None;
    }
    let neg = pat[i] == b'!' || pat[i] == b'^';
    if neg {
        i += 1;
    }
    let mut hit = false;
    let mut first = true;
    while i < pat.len() {
        if pat[i] == b']' && !first {
            i += 1;
            // The class closed: a hit (negated: a miss) hands the
            // caller the next pattern index (the match consumed one
            // name byte); otherwise `None`. The 2026-12-06 fix: the
            // old `(!hit).then_some(i)` inverted the whole class
            // plane (`[abc]` never matched "b"), and the negation
            // word was computed but never applied (`[!a-z]` matched
            // lowercase it must refuse).
            return (hit != neg).then_some(i);
        }
        first = false;
        // The range word: lo-hi (a '-' at the class's edge is a
        // literal; '\' inside a class is a literal byte, POSIX's own
        // bracket rule).
        let lo = pat[i];
        if i + 2 < pat.len() && pat[i + 1] == b'-' && pat[i + 2] != b']' {
            let hi = pat[i + 2];
            if (lo <= c && c <= hi) || (fold && eq_range(lo, hi, c)) {
                hit = true;
            }
            i += 3;
            continue;
        }
        if eq(lo, c, fold) {
            hit = true;
        }
        i += 1;
    }
    None // unclosed class: never matches
}

/// The folded range: `c` (any case) inside `lo..hi` (any case).
fn eq_range(lo: u8, hi: u8, c: u8) -> bool {
    let cl = c.to_ascii_lowercase();
    let cu = c.to_ascii_uppercase();
    let (ll, lu) = (lo.to_ascii_lowercase(), lo.to_ascii_uppercase());
    let (hl, hu) = (hi.to_ascii_lowercase(), hi.to_ascii_uppercase());
    (ll <= cl && cl <= hl) || (lu <= cu && cu <= hu)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The classic table: literals, wildcards, classes, escapes.
    #[test]
    fn the_classic_table() {
        let m = |p: &str, s: &str| fnmatch(p, s, 0);
        assert!(m("a", "a"));
        assert!(!m("a", "b"));
        assert!(m("a*", "abc"));
        assert!(m("*c", "abc"));
        assert!(m("a?c", "abc"));
        assert!(!m("a?c", "ac"));
        assert!(m("a*b*c", "a-x-b-y-c"));
        assert!(m("*", ""));
        assert!(m("", ""));
        assert!(!m("", "x"));
        // Classes: sets, ranges, negation.
        assert!(m("[abc]", "b"));
        assert!(!m("[abc]", "d"));
        assert!(m("[a-z]", "m"));
        assert!(!m("[a-z]", "M"));
        assert!(m("[!a-z]", "1"));
        assert!(m("[0-9]", "5"));
        assert!(m("[!]a]", "x"));
        // Escapes.
        assert!(m(r"\*", "*"));
        assert!(!m(r"\*", "x"));
        assert!(m(r"\[a\]", "[a]"));
        // NOESCAPE: backslash is literal.
        assert!(fnmatch(r"\*", r"\*", FNM_NOESCAPE));
        assert!(!fnmatch(r"\*", "*", FNM_NOESCAPE));
    }

    /// The pathname word: wildcards refuse the slash, the period word,
    /// the leading-dir word, the casefold word.
    #[test]
    fn the_flag_words() {
        let m = |p: &str, s: &str, f: i32| fnmatch(p, s, f);
        assert!(m("a*b", "a/b", 0));
        assert!(!m("a*b", "a/b", FNM_PATHNAME));
        assert!(m("a/b", "a/b", FNM_PATHNAME));
        assert!(!m("?", "/", FNM_PATHNAME));
        assert!(fnmatch("*/*", "a/b", FNM_PATHNAME));
        // PERIOD.
        assert!(!fnmatch("*c", ".c", FNM_PERIOD));
        assert!(fnmatch(".*c", ".c", FNM_PERIOD));
        assert!(!fnmatch("?", ".c", FNM_PERIOD));
        assert!(fnmatch(".?", ".c", FNM_PERIOD));
        // PATHNAME binds PERIOD at every component start.
        assert!(!fnmatch("a/*", "a/.x", FNM_PATHNAME | FNM_PERIOD));
        assert!(fnmatch("a/.x", "a/.x", FNM_PATHNAME | FNM_PERIOD));
        // LEADING_DIR.
        assert!(fnmatch("a/b", "a/b/c", FNM_LEADING_DIR));
        assert!(fnmatch("a/*", "a/x/y", FNM_LEADING_DIR));
        assert!(!fnmatch("a/b", "x/b/c", FNM_LEADING_DIR));
        assert!(fnmatch("foo", "foo/bar", FNM_LEADING_DIR));
        // CASEFOLD.
        assert!(fnmatch("ABC", "abc", FNM_CASEFOLD));
        assert!(fnmatch("[A-Z]", "m", FNM_CASEFOLD));
        assert!(!fnmatch("[A-Z]", "m", 0));
        // The folded range's own word: '3' is not in [a-z] any case.
        assert!(!fnmatch("[a-z]", "3", FNM_CASEFOLD));
    }
}
