//! Text and tables as the records' payloads.
use crate::{PAYLOAD, cut};

/// The payloads of one line of text: control characters read as spaces,
/// a long line travels in several records.
pub fn lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.split('\n') {
        let clean: String = line.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
        let mut rest = clean.as_str();
        loop {
            let (now, later) = rest.split_at(cut(rest, PAYLOAD));
            out.push(now.to_owned());
            rest = later;
            if rest.is_empty() {
                break;
            }
        }
    }
    out
}

/// A table row's payload: every cell closed by a NUL, cut to fit after
/// `prefix` bytes.
pub fn row(cells: &[&str], prefix: &[u8]) -> Vec<u8> {
    let room = PAYLOAD - prefix.len();
    let whole: usize = cells.iter().map(|c| c.len() + 1).sum();
    let limit = if whole <= room { usize::MAX } else { room / cells.len() - 1 };
    let mut out = prefix.to_vec();
    for cell in cells {
        out.extend(cell[..cut(cell, limit)].bytes().map(|b| if b < 0x20 || b == 0x7f { b' ' } else { b }));
        out.push(0);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_lines_are_cut_on_characters() {
        let text = format!("a\u{7}b\n{}", "ї".repeat(PAYLOAD));
        let got = lines(&text);
        assert_eq!(got[0], "a b");
        assert_eq!(got[1..].concat(), "ї".repeat(PAYLOAD));
        assert!(got.iter().all(|l| l.len() <= PAYLOAD));
        assert_eq!(lines(""), [""]);
    }

    #[test]
    fn a_wide_row_fits_one_record() {
        let wide = "щ".repeat(PAYLOAD);
        let packed = row(&["a\nb", &wide, "c"], &[0, 1, 0]);
        assert!(packed.len() <= PAYLOAD);
        assert_eq!(packed[..7], *b"\0\x01\0a b\0");
        assert_eq!(packed.iter().skip(3).filter(|b| **b == 0).count(), 3);
        assert!(core::str::from_utf8(&packed).is_ok());
    }
}
