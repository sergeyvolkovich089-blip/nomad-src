//! The VT parser and the screen model — the terminal half a program
//! keeps for itself (ROADMAP §7: the screen side never parses the
//! program's bytes). Bytes go in through [`Vt::feed`]; out come cells
//! ([`Vt::row`]), the cursor, the changed rows ([`Vt::take_dirty`]),
//! the title and bell words, and the answers a terminal owes the
//! program (cursor reports, device attributes) through
//! [`Vt::take_responses`] — the console reads them back as input.
//!
//! The parser is the classic DEC/ANSI state machine (Paul Williams'
//! diagram, the subset xterm-era programs use): C0 controls, ESC
//! sequences, CSI with private markers and intermediates, OSC strings
//! (titles), UTF-8 in the ground state. Every state is bounded: the
//! parameters cap at 16, an OSC string at 256 bytes, anything else is
//! ignored to its final byte. No input makes it allocate past the
//! screen it was sized for, loop, or panic (the fuzz test's word).
//!
//! The model: a primary and an alternate screen of [`Cell`]s, the
//! cursor with xterm's pending-wrap flag, a scroll region, tab stops
//! every 8 columns, the G0/G1 charsets (ASCII or DEC special graphics),
//! the modes programs flip (autowrap, origin, insert, application
//! cursor keys, cursor visibility). Erases use the current background
//! (xterm's BCE). Double-width scalars use a trailing cell if
//! the provider advertised FEATURE_WIDE.

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

/// One cell: the codepoint (0 is blank) and the attribute word, the
/// wire's own layout (`termabi::Cell`).
pub use termabi::Cell;

/// The attribute bits (`termabi::TERM_ATTR_*`; the low 16 bits are the
/// foreground and background indexes).
pub const ATTR_BOLD: u32 = termabi::TERM_ATTR_BOLD as u32;
pub const ATTR_DIM: u32 = termabi::TERM_ATTR_DIM as u32;
pub const ATTR_UNDERLINE: u32 = termabi::TERM_ATTR_UNDERLINE as u32;
pub const ATTR_REVERSE: u32 = termabi::TERM_ATTR_REVERSE as u32;
pub const ATTR_BLINK: u32 = termabi::TERM_ATTR_BLINK as u32;
pub const ATTR_INVISIBLE: u32 = termabi::TERM_ATTR_INVISIBLE as u32;
pub const ATTR_ITALIC: u32 = termabi::TERM_ATTR_ITALIC as u32;
pub const ATTR_FG_DEFAULT: u32 = termabi::TERM_ATTR_FG_DEFAULT as u32;
pub const ATTR_BG_DEFAULT: u32 = termabi::TERM_ATTR_BG_DEFAULT as u32;
const ATTR_FG_RGB: u32 = termabi::TERM_ATTR_FG_RGB as u32;
const ATTR_BG_RGB: u32 = termabi::TERM_ATTR_BG_RGB as u32;
const ATTR_WIDE_TAIL: u32 = termabi::TERM_ATTR_WIDE_TAIL as u32;
/// The plain attribute: both colors the provider's defaults.
pub const ATTR_PLAIN: u32 = ATTR_FG_DEFAULT | ATTR_BG_DEFAULT;

const BLANK: Cell = Cell { codepoint: 0, attr: ATTR_PLAIN };

/// The most rows the dirty bitmap names (`TERM_ROWS_MAX`).
pub const ROWS_MAX: usize = termabi::TERM_ROWS_MAX;
/// The most columns a screen takes (a sanity bound, not a wire word).
pub const COLS_MAX: usize = 1024;

const PARAMS_MAX: usize = 16;
const OSC_MAX: usize = 256;
const RESPONSES_MAX: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Ground,
    Escape,
    /// ESC followed by intermediates (0x20..0x2F): the first one kept.
    EscInter(u8),
    CsiEntry,
    CsiParam,
    CsiInter,
    CsiIgnore,
    Osc,
    /// ESC seen inside an OSC string (ST is ESC \).
    OscEsc,
    /// A string we do not use (DCS, SOS, PM, APC), skipped to ST.
    SkipString,
    SkipStringEsc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Charset {
    Ascii,
    DecGraphics,
}

/// What ESC 7 keeps.
#[derive(Clone, Copy, Debug)]
struct Saved {
    x: usize,
    y: usize,
    attr: u32,
    g: [Charset; 2],
    gl: usize,
    origin: bool,
    wrap_pending: bool,
}

/// One screen's cells.
struct Screen {
    cells: Vec<Cell>,
}

/// The terminal: the parser state and the screen model.
pub struct Vt {
    cols: usize,
    rows: usize,
    primary: Screen,
    alternate: Screen,
    on_alt: bool,
    x: usize,
    y: usize,
    wrap_pending: bool,
    /// The last printed scalar, for REP (0: none yet).
    last: u32,
    attr: u32,
    top: usize,
    bottom: usize, // inclusive
    tabs: Vec<bool>,
    g: [Charset; 2],
    gl: usize,
    saved: Saved,
    saved_alt: Saved,
    // Modes.
    autowrap: bool,
    origin: bool,
    insert: bool,
    newline: bool,
    app_cursor: bool,
    app_keypad: bool,
    cursor_visible: bool,
    cursor_shape: u32,
    // Parser.
    state: State,
    params: [u16; PARAMS_MAX],
    nparams: usize,
    param_started: bool,
    private: u8,
    inter: u8,
    osc: Vec<u8>,
    utf8_need: u8,
    utf8_acc: u32,
    utf8_min: u32,
    // Outputs.
    dirty: [u64; ROWS_MAX / 64],
    responses: Vec<u8>,
    title: Option<Vec<u8>>,
    bell: u32,
    scrolled: u32,
    history: VecDeque<Cell>,
    history_cells: usize,
    features: u64,
    rgb: Vec<u32>,
}

impl Vt {
    /// A cleared terminal of `cols` x `rows` (each clamped to 1..=the
    /// bounds).
    pub fn new(cols: usize, rows: usize) -> Self {
        let cols = cols.clamp(1, COLS_MAX);
        let rows = rows.clamp(1, ROWS_MAX);
        let saved = Saved {
            x: 0,
            y: 0,
            attr: ATTR_PLAIN,
            g: [Charset::Ascii; 2],
            gl: 0,
            origin: false,
            wrap_pending: false,
        };
        let mut vt = Vt {
            cols,
            rows,
            primary: Screen { cells: vec![BLANK; cols * rows] },
            alternate: Screen { cells: vec![BLANK; cols * rows] },
            on_alt: false,
            x: 0,
            y: 0,
            wrap_pending: false,
            last: 0,
            attr: ATTR_PLAIN,
            top: 0,
            bottom: rows - 1,
            tabs: Vec::new(),
            g: [Charset::Ascii; 2],
            gl: 0,
            saved,
            saved_alt: saved,
            autowrap: true,
            origin: false,
            insert: false,
            newline: false,
            app_cursor: false,
            app_keypad: false,
            cursor_visible: true,
            cursor_shape: 0,
            state: State::Ground,
            params: [0; PARAMS_MAX],
            nparams: 0,
            param_started: false,
            private: 0,
            inter: 0,
            osc: Vec::new(),
            utf8_need: 0,
            utf8_acc: 0,
            utf8_min: 0,
            dirty: [0; ROWS_MAX / 64],
            responses: Vec::new(),
            title: None,
            bell: 0,
            scrolled: 0,
            history: VecDeque::new(),
            history_cells: 0,
            features: termabi::TERM_FEATURE_COLOR256,
            rgb: Vec::new(),
        };
        vt.reset_tabs();
        vt.mark_all();
        vt
    }

    #[cfg(any(target_os = "none", test))]
    pub(crate) fn set_features(&mut self, features: u64) {
        self.features = features;
        self.history_cells = history_rows(self.cols, features) * self.cols;
    }

    #[cfg(any(target_os = "none", test))]
    pub(crate) fn rgb(&self) -> &[u32] {
        &self.rgb
    }

    #[cfg(any(target_os = "none", test))]
    pub(crate) fn take_history(&mut self) -> VecDeque<Cell> {
        core::mem::take(&mut self.history)
    }

    // -- the reading side ------------------------------------------------

    pub fn cols(&self) -> usize {
        self.cols
    }
    pub fn rows(&self) -> usize {
        self.rows
    }

    /// The row `y` of the visible screen.
    pub fn row(&self, y: usize) -> &[Cell] {
        let s = if self.on_alt { &self.alternate } else { &self.primary };
        &s.cells[y * self.cols..(y + 1) * self.cols]
    }

    /// The cursor: column, row, visible.
    pub fn cursor(&self) -> (usize, usize, bool) {
        (self.x.min(self.cols - 1), self.y, self.cursor_visible)
    }

    /// DECSCUSR's shape word (0 = the provider's default).
    pub fn cursor_shape(&self) -> u32 {
        self.cursor_shape
    }

    /// Whether the cursor keys send the application forms (ESC O A).
    pub fn app_cursor(&self) -> bool {
        self.app_cursor
    }

    /// Whether the keypad is in application mode (DECKPAM).
    pub fn app_keypad(&self) -> bool {
        self.app_keypad
    }

    /// The changed rows since the last take (bit y), cleared.
    pub fn take_dirty(&mut self) -> [u64; ROWS_MAX / 64] {
        core::mem::take(&mut self.dirty)
    }

    /// The bytes the terminal answers the program with (DSR, DA),
    /// cleared.
    pub fn take_responses(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.responses)
    }

    /// A title the program set since the last take.
    pub fn take_title(&mut self) -> Option<Vec<u8>> {
        self.title.take()
    }

    /// The bell counter (bumped per BEL).
    pub fn bell(&self) -> u32 {
        self.bell
    }

    pub fn scrolled(&self) -> u32 {
        self.scrolled
    }

    // -- geometry ---------------------------------------------------------

    /// The screen changed size: the content keeps its top-left corner,
    /// the cursor is clamped, the scroll region resets.
    pub fn resize(&mut self, cols: usize, rows: usize) {
        let cols = cols.clamp(1, COLS_MAX);
        let rows = rows.clamp(1, ROWS_MAX);
        if cols == self.cols && rows == self.rows {
            return;
        }
        self.scrolled = 0;
        self.history.clear();
        self.history_cells = history_rows(cols, self.features) * cols;
        for screen in [&mut self.primary, &mut self.alternate] {
            let mut cells = vec![BLANK; cols * rows];
            for y in 0..rows.min(self.rows) {
                let n = cols.min(self.cols);
                cells[y * cols..y * cols + n].copy_from_slice(&screen.cells[y * self.cols..y * self.cols + n]);
                if n < self.cols && screen.cells[y * self.cols + n].attr & ATTR_WIDE_TAIL != 0 {
                    cells[y * cols + n - 1] = BLANK;
                }
            }
            screen.cells = cells;
        }
        self.cols = cols;
        self.rows = rows;
        self.x = self.x.min(cols - 1);
        self.y = self.y.min(rows - 1);
        self.wrap_pending = false;
        self.top = 0;
        self.bottom = rows - 1;
        self.reset_tabs();
        for s in [&mut self.saved, &mut self.saved_alt] {
            s.x = s.x.min(cols - 1);
            s.y = s.y.min(rows - 1);
        }
        self.mark_all();
    }

    // -- the parser -------------------------------------------------------

    /// Feeds the program's bytes.
    pub fn feed(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.byte(b);
        }
    }

    fn byte(&mut self, b: u8) {
        // Strings first: inside them only their terminators matter.
        match self.state {
            State::Osc => {
                match b {
                    0x07 => self.osc_end(),
                    0x1B => self.state = State::OscEsc,
                    0x18 | 0x1A => self.state = State::Ground,
                    _ => {
                        if self.osc.len() < OSC_MAX {
                            self.osc.push(b);
                        }
                    }
                }
                return;
            }
            State::OscEsc => {
                if b == b'\\' {
                    self.osc_end();
                } else {
                    self.state = State::Ground;
                    self.osc.clear();
                    self.byte(b);
                }
                return;
            }
            State::SkipString => {
                match b {
                    0x07 | 0x18 | 0x1A => self.state = State::Ground,
                    0x1B => self.state = State::SkipStringEsc,
                    _ => {}
                }
                return;
            }
            State::SkipStringEsc => {
                self.state = if b == b'\\' { State::Ground } else { State::SkipString };
                return;
            }
            _ => {}
        }
        // A byte of a UTF-8 sequence in progress.
        if self.utf8_need > 0 {
            if b & 0xC0 == 0x80 {
                self.utf8_acc = (self.utf8_acc << 6) | u32::from(b & 0x3F);
                self.utf8_need -= 1;
                if self.utf8_need == 0 {
                    let cp = self.utf8_acc;
                    let ok = cp >= self.utf8_min && cp <= 0x10FFFF && !(0xD800..=0xDFFF).contains(&cp);
                    self.print(if ok { cp } else { 0xFFFD });
                }
                return;
            }
            // A broken sequence: the replacement, then this byte anew.
            self.utf8_need = 0;
            self.print(0xFFFD);
        }
        match b {
            0x1B => {
                self.state = State::Escape;
                self.inter = 0;
                return;
            }
            0x18 | 0x1A => {
                self.state = State::Ground;
                return;
            }
            0x00..=0x1F => {
                self.execute(b);
                return;
            }
            0x7F => return,
            _ => {}
        }
        match self.state {
            State::Ground => self.ground(b),
            State::Escape => self.escape(b),
            State::EscInter(first) => {
                if (0x20..=0x2F).contains(&b) {
                    return;
                }
                self.esc_dispatch(first, b);
                self.state = State::Ground;
            }
            State::CsiEntry | State::CsiParam => self.csi_byte(b),
            State::CsiInter => {
                if (0x20..=0x2F).contains(&b) {
                    return;
                }
                if (0x40..=0x7E).contains(&b) {
                    self.csi_dispatch(b);
                }
                self.state = if (0x30..=0x3F).contains(&b) { State::CsiIgnore } else { State::Ground };
            }
            State::CsiIgnore => {
                if (0x40..=0x7E).contains(&b) {
                    self.state = State::Ground;
                }
            }
            _ => self.state = State::Ground,
        }
    }

    fn ground(&mut self, b: u8) {
        match b {
            0x20..=0x7E => self.print(u32::from(b)),
            0xC2..=0xDF => self.utf8_start(1, b & 0x1F, 0x80),
            0xE0..=0xEF => self.utf8_start(2, b & 0x0F, 0x800),
            0xF0..=0xF4 => self.utf8_start(3, b & 0x07, 0x10000),
            _ => self.print(0xFFFD),
        }
    }

    fn utf8_start(&mut self, need: u8, bits: u8, min: u32) {
        self.utf8_need = need;
        self.utf8_acc = u32::from(bits);
        self.utf8_min = min;
    }

    fn escape(&mut self, b: u8) {
        match b {
            b'[' => {
                self.state = State::CsiEntry;
                self.nparams = 0;
                self.params = [0; PARAMS_MAX];
                self.param_started = false;
                self.private = 0;
                self.inter = 0;
            }
            b']' => {
                self.state = State::Osc;
                self.osc.clear();
            }
            b'P' | b'X' | b'^' | b'_' => self.state = State::SkipString,
            0x20..=0x2F => self.state = State::EscInter(b),
            _ => {
                self.esc_dispatch(0, b);
                self.state = State::Ground;
            }
        }
    }

    fn esc_dispatch(&mut self, inter: u8, b: u8) {
        match (inter, b) {
            (b'(', c) => self.g[0] = charset(c),
            (b')', c) => self.g[1] = charset(c),
            (b'#', b'8') => {
                // DECALN: the screen full of E.
                let e = Cell { codepoint: u32::from(b'E'), attr: ATTR_PLAIN };
                self.screen_mut().cells.fill(e);
                self.mark_all();
            }
            (0, b'7') => self.save_cursor(),
            (0, b'8') => self.restore_cursor(),
            (0, b'D') => self.index(),
            (0, b'E') => {
                self.x = 0;
                self.index();
            }
            (0, b'M') => self.reverse_index(),
            (0, b'H') => {
                if self.x < self.cols {
                    self.tabs[self.x] = true;
                }
            }
            (0, b'c') => self.full_reset(),
            (0, b'=') => self.app_keypad = true,
            (0, b'>') => self.app_keypad = false,
            _ => {}
        }
    }

    fn csi_byte(&mut self, b: u8) {
        match b {
            b'0'..=b'9' => {
                self.state = State::CsiParam;
                if self.nparams == 0 {
                    self.nparams = 1;
                }
                let i = self.nparams - 1;
                self.params[i] = self.params[i].saturating_mul(10).saturating_add(u16::from(b - b'0'));
                self.param_started = true;
            }
            b';' | b':' => {
                self.state = State::CsiParam;
                if self.nparams == 0 {
                    self.nparams = 1;
                }
                if self.nparams < PARAMS_MAX {
                    self.nparams += 1;
                } else {
                    self.state = State::CsiIgnore;
                }
            }
            b'<'..=b'?' => {
                if self.state == State::CsiEntry && self.private == 0 {
                    self.private = b;
                } else {
                    self.state = State::CsiIgnore;
                }
            }
            0x20..=0x2F => {
                self.inter = b;
                self.state = State::CsiInter;
            }
            0x40..=0x7E => {
                self.csi_dispatch(b);
                self.state = State::Ground;
            }
            _ => self.state = State::CsiIgnore,
        }
    }

    /// Parameter `i`, 0 when absent.
    fn p(&self, i: usize) -> u16 {
        if i < self.nparams { self.params[i] } else { 0 }
    }

    /// Parameter `i` with the usual "0 or absent means 1".
    fn p1(&self, i: usize) -> usize {
        usize::from(self.p(i).max(1))
    }

    fn csi_dispatch(&mut self, f: u8) {
        if self.private == b'?' {
            match f {
                b'h' => self.dec_modes(true),
                b'l' => self.dec_modes(false),
                _ => {}
            }
            return;
        }
        if self.private != 0 {
            // CSI > c (secondary DA) and the like: answer nothing.
            return;
        }
        if self.inter == b' ' {
            if f == b'q' {
                self.cursor_shape = u32::from(self.p(0));
            }
            return;
        }
        if self.inter != 0 {
            return;
        }
        let n = self.p1(0);
        match f {
            b'@' => self.insert_chars(n),
            b'A' => self.cursor_up(n),
            b'B' | b'e' => self.cursor_down(n),
            b'C' | b'a' => self.goto_x(self.x.min(self.cols - 1) + n),
            b'D' => self.goto_x(self.x.min(self.cols - 1).saturating_sub(n)),
            b'E' => {
                self.cursor_down(n);
                self.x = 0;
            }
            b'F' => {
                self.cursor_up(n);
                self.x = 0;
            }
            b'G' | b'`' => self.goto_x(n - 1),
            b'H' | b'f' => self.goto(self.p1(1) - 1, n - 1),
            b'I' => {
                for _ in 0..n {
                    self.tab();
                }
            }
            b'Z' => {
                for _ in 0..n {
                    self.back_tab();
                }
            }
            b'J' => self.erase_display(self.p(0)),
            b'K' => self.erase_line(self.p(0)),
            b'L' => self.insert_lines(n),
            b'M' => self.delete_lines(n),
            b'P' => self.delete_chars(n),
            b'S' => self.scroll_up(n),
            b'T' => self.scroll_down(n),
            b'X' => {
                let y = self.y;
                let x = self.x.min(self.cols - 1);
                let end = (x + n).min(self.cols);
                self.blank(y, x, end);
            }
            b'b' if self.last != 0 => {
                // REP: at most a screenful.
                for _ in 0..n.min(self.cols * self.rows) {
                    self.print(self.last);
                }
            }
            b'c' => {
                if self.p(0) == 0 {
                    self.respond(b"\x1b[?1;2c");
                }
            }
            b'd' => {
                let x = self.x;
                self.goto(x, n - 1);
            }
            b'g' => match self.p(0) {
                0 => {
                    if self.x < self.cols {
                        self.tabs[self.x] = false;
                    }
                }
                3 => self.tabs.fill(false),
                _ => {}
            },
            b'h' | b'l' => {
                let on = f == b'h';
                for i in 0..self.nparams.max(1) {
                    match self.p(i) {
                        4 => self.insert = on,
                        20 => self.newline = on,
                        _ => {}
                    }
                }
            }
            b'm' => self.sgr(),
            b'n' => match self.p(0) {
                5 => self.respond(b"\x1b[0n"),
                6 => {
                    let (x, y) = (self.x.min(self.cols - 1) + 1, self.y + 1);
                    let y = if self.origin { y - self.top } else { y };
                    let mut buf = [0u8; 24];
                    let len = format_cpr(&mut buf, y, x);
                    self.respond(&buf[..len]);
                }
                _ => {}
            },
            b'r' => {
                let top = self.p1(0) - 1;
                let bottom = if self.p(1) == 0 { self.rows } else { usize::from(self.p(1)) }.min(self.rows) - 1;
                if top < bottom {
                    self.top = top;
                    self.bottom = bottom;
                    self.goto(0, 0);
                }
            }
            b's' => self.save_cursor(),
            b'u' => self.restore_cursor(),
            _ => {}
        }
    }

    fn dec_modes(&mut self, on: bool) {
        for i in 0..self.nparams.max(1) {
            match self.p(i) {
                1 => self.app_cursor = on,
                6 => {
                    self.origin = on;
                    self.goto(0, 0);
                }
                7 => self.autowrap = on,
                25 => self.cursor_visible = on,
                47 | 1047 => self.switch_screen(on, false),
                1048 => {
                    if on {
                        self.save_cursor()
                    } else {
                        self.restore_cursor()
                    }
                }
                1049 => self.switch_screen(on, true),
                _ => {}
            }
        }
    }

    fn switch_screen(&mut self, alt: bool, with_cursor: bool) {
        if alt == self.on_alt {
            return;
        }
        if alt {
            if with_cursor {
                self.save_cursor();
            }
            self.on_alt = true;
            self.alternate.cells.fill(BLANK);
        } else {
            self.on_alt = false;
            if with_cursor {
                self.restore_cursor();
            }
        }
        self.mark_all();
    }

    fn sgr(&mut self) {
        let n = self.nparams.max(1);
        let mut i = 0;
        while i < n {
            let p = self.p(i);
            match p {
                0 => self.attr = ATTR_PLAIN,
                1 => self.attr |= ATTR_BOLD,
                2 => self.attr |= ATTR_DIM,
                3 => self.attr |= ATTR_ITALIC,
                4 => self.attr |= ATTR_UNDERLINE,
                5 | 6 => self.attr |= ATTR_BLINK,
                7 => self.attr |= ATTR_REVERSE,
                8 => self.attr |= ATTR_INVISIBLE,
                21 | 22 => self.attr &= !(ATTR_BOLD | ATTR_DIM),
                23 => self.attr &= !ATTR_ITALIC,
                24 => self.attr &= !ATTR_UNDERLINE,
                25 => self.attr &= !ATTR_BLINK,
                27 => self.attr &= !ATTR_REVERSE,
                28 => self.attr &= !ATTR_INVISIBLE,
                30..=37 => self.set_fg((p - 30) as u8),
                39 => self.attr = (self.attr & !(0xFF | ATTR_FG_RGB)) | ATTR_FG_DEFAULT,
                40..=47 => self.set_bg((p - 40) as u8),
                49 => self.attr = (self.attr & !(0xFF00 | ATTR_BG_RGB)) | ATTR_BG_DEFAULT,
                90..=97 => self.set_fg((p - 90 + 8) as u8),
                100..=107 => self.set_bg((p - 100 + 8) as u8),
                38 | 48 => {
                    match self.p(i + 1) {
                        5 => {
                            let index = self.p(i + 2).min(255) as u8;
                            self.set_extended_color(p, index, None);
                            i += 2;
                        }
                        2 => {
                            let r = self.p(i + 2).min(255);
                            let g = self.p(i + 3).min(255);
                            let b = self.p(i + 4).min(255);
                            let rgb = u32::from(r) << 16 | u32::from(g) << 8 | u32::from(b);
                            self.set_extended_color(p, rgb_to_256(r, g, b), Some(rgb));
                            i += 4;
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }

    fn set_extended_color(&mut self, channel: u16, fallback: u8, rgb: Option<u32>) {
        let mut index = fallback;
        let mut flags = 0;
        if let Some(rgb) = rgb.filter(|_| self.features & termabi::TERM_FEATURE_TRUECOLOR != 0) {
            if let Some(i) = self.rgb.iter().position(|&color| color == rgb) {
                index = i as u8;
                flags = if channel == 38 { ATTR_FG_RGB } else { ATTR_BG_RGB };
            } else if self.rgb.len() < termabi::TERM_RGB_COLORS {
                index = self.rgb.len() as u8;
                self.rgb.push(rgb);
                flags = if channel == 38 { ATTR_FG_RGB } else { ATTR_BG_RGB };
            }
        }
        if flags == 0 && self.features & (termabi::TERM_FEATURE_COLOR256 | termabi::TERM_FEATURE_TRUECOLOR) == 0 {
            index = index_to_16(index);
        }
        if channel == 38 {
            self.set_fg(index);
        } else {
            self.set_bg(index);
        }
        self.attr |= flags;
    }

    fn set_fg(&mut self, c: u8) {
        self.attr = (self.attr & !(0xFF | ATTR_FG_DEFAULT | ATTR_FG_RGB)) | u32::from(c);
    }

    fn set_bg(&mut self, c: u8) {
        self.attr = (self.attr & !(0xFF00 | ATTR_BG_DEFAULT | ATTR_BG_RGB)) | (u32::from(c) << 8);
    }

    fn osc_end(&mut self) {
        self.state = State::Ground;
        let s = core::mem::take(&mut self.osc);
        // "0;title", "1;icon", "2;title".
        if let Some(semi) = s.iter().position(|&c| c == b';') {
            if matches!(&s[..semi], b"0" | b"2") {
                self.title = Some(s[semi + 1..].to_vec());
            }
        }
    }

    fn respond(&mut self, bytes: &[u8]) {
        if self.responses.len() + bytes.len() <= RESPONSES_MAX {
            self.responses.extend_from_slice(bytes);
        }
    }

    // -- C0 -------------------------------------------------------------

    fn execute(&mut self, b: u8) {
        match b {
            0x07 => self.bell = self.bell.wrapping_add(1),
            0x08 => {
                if self.x > 0 {
                    self.x = self.x.min(self.cols - 1) - if self.wrap_pending { 0 } else { 1 };
                }
                self.wrap_pending = false;
            }
            0x09 => self.tab(),
            0x0A..=0x0C => {
                if self.newline {
                    self.x = 0;
                }
                self.index();
            }
            0x0D => {
                self.x = 0;
                self.wrap_pending = false;
            }
            0x0E => self.gl = 1,
            0x0F => self.gl = 0,
            _ => {}
        }
    }

    // -- printing ---------------------------------------------------------

    fn print(&mut self, cp: u32) {
        self.last = cp;
        let mut cp = if self.g[self.gl] == Charset::DecGraphics { dec_graphic(cp) } else { cp };
        let mut width = if self.features & termabi::TERM_FEATURE_WIDE != 0 && crate::vt_width::wide(cp) {
            2
        } else {
            1
        };
        if self.autowrap && (self.wrap_pending || (width == 2 && self.x + 1 == self.cols && self.cols > 1)) {
            self.x = 0;
            self.index();
        }
        self.wrap_pending = false;
        let x = self.x.min(self.cols - 1);
        let y = self.y;
        if x + width > self.cols {
            cp = 0xfffd;
            width = 1;
        }
        if self.insert {
            self.shift_right(y, x, width);
        }
        let cols = self.cols;
        let attr = self.attr;
        let erased = self.erased();
        let row = &mut self.screen_mut().cells[y * cols..(y + 1) * cols];
        clear_wide_boundary(row, x, erased);
        clear_wide_boundary(row, x + width, erased);
        row[x] = Cell { codepoint: cp, attr };
        if width == 2 {
            row[x + 1] = Cell { codepoint: 0, attr: attr | ATTR_WIDE_TAIL };
        }
        self.mark(y);
        self.x = (x + width).min(self.cols - 1);
        self.wrap_pending = x + width >= self.cols;
    }

    // -- cursor -------------------------------------------------------------

    fn goto_x(&mut self, x: usize) {
        self.x = x.min(self.cols - 1);
        self.wrap_pending = false;
    }

    /// CUP: origin-relative when DECOM is set.
    fn goto(&mut self, x: usize, y: usize) {
        let (lo, hi) = if self.origin { (self.top, self.bottom) } else { (0, self.rows - 1) };
        self.x = x.min(self.cols - 1);
        self.y = (lo + y).min(hi);
        self.wrap_pending = false;
    }

    fn cursor_up(&mut self, n: usize) {
        let floor = if self.y >= self.top { self.top } else { 0 };
        self.y = self.y.saturating_sub(n).max(floor);
        self.wrap_pending = false;
    }

    fn cursor_down(&mut self, n: usize) {
        let ceil = if self.y <= self.bottom { self.bottom } else { self.rows - 1 };
        self.y = (self.y + n).min(ceil);
        self.wrap_pending = false;
    }

    fn tab(&mut self) {
        let mut x = self.x.min(self.cols - 1) + 1;
        while x < self.cols - 1 && !self.tabs[x] {
            x += 1;
        }
        self.x = x.min(self.cols - 1);
        self.wrap_pending = false;
    }

    fn back_tab(&mut self) {
        let mut x = self.x.min(self.cols - 1);
        while x > 0 {
            x -= 1;
            if self.tabs[x] {
                break;
            }
        }
        self.x = x;
        self.wrap_pending = false;
    }

    fn reset_tabs(&mut self) {
        self.tabs = (0..self.cols).map(|x| x % 8 == 0 && x != 0).collect();
    }

    fn save_cursor(&mut self) {
        let s = Saved {
            x: self.x,
            y: self.y,
            attr: self.attr,
            g: self.g,
            gl: self.gl,
            origin: self.origin,
            wrap_pending: self.wrap_pending,
        };
        if self.on_alt {
            self.saved_alt = s;
        } else {
            self.saved = s;
        }
    }

    fn restore_cursor(&mut self) {
        let s = if self.on_alt { self.saved_alt } else { self.saved };
        self.x = s.x.min(self.cols - 1);
        self.y = s.y.min(self.rows - 1);
        self.attr = s.attr;
        self.g = s.g;
        self.gl = s.gl;
        self.origin = s.origin;
        self.wrap_pending = s.wrap_pending;
    }

    fn full_reset(&mut self) {
        let (cols, rows) = (self.cols, self.rows);
        let bell = self.bell;
        let scrolled = self.scrolled;
        let history = core::mem::take(&mut self.history);
        let rgb = core::mem::take(&mut self.rgb);
        let features = self.features;
        let responses = core::mem::take(&mut self.responses);
        *self = Vt::new(cols, rows);
        self.bell = bell;
        self.scrolled = scrolled;
        self.features = features;
        self.history_cells = history_rows(self.cols, features) * self.cols;
        self.history = history;
        self.rgb = rgb;
        self.responses = responses;
    }

    // -- scrolling ------------------------------------------------------------

    /// LF: down one row, scrolling the region at its bottom.
    fn index(&mut self) {
        self.wrap_pending = false;
        if self.y == self.bottom {
            self.scroll_up(1);
        } else if self.y + 1 < self.rows {
            self.y += 1;
        }
    }

    fn reverse_index(&mut self) {
        self.wrap_pending = false;
        if self.y == self.top {
            self.scroll_down(1);
        } else if self.y > 0 {
            self.y -= 1;
        }
    }

    fn scroll_up(&mut self, n: usize) {
        let (top, bottom) = (self.top, self.bottom);
        if top == 0 && !self.on_alt {
            let removed = n.min(bottom + 1);
            if self.history_cells != 0 {
                let cells = removed * self.cols;
                let first = cells.saturating_sub(self.history_cells);
                let count = cells - first;
                let old = self.history.len().saturating_sub(self.history_cells - count);
                self.history.drain(..old);
                self.history.extend(&self.primary.cells[first..cells]);
            }
            self.scrolled = self.scrolled.wrapping_add(removed as u32);
        }
        self.move_rows_up(top, bottom, n);
    }

    fn scroll_down(&mut self, n: usize) {
        let (top, bottom) = (self.top, self.bottom);
        self.move_rows_down(top, bottom, n);
    }

    /// Rows [top, bottom] move up by n; n blank rows enter at the
    /// bottom.
    fn move_rows_up(&mut self, top: usize, bottom: usize, n: usize) {
        let span = bottom + 1 - top;
        let n = n.min(span);
        let cols = self.cols;
        let blank = self.erased();
        let cells = &mut self.screen_mut().cells;
        cells.copy_within((top + n) * cols..(bottom + 1) * cols, top * cols);
        cells[(bottom + 1 - n) * cols..(bottom + 1) * cols].fill(blank);
        self.mark_range(top, bottom);
    }

    fn move_rows_down(&mut self, top: usize, bottom: usize, n: usize) {
        let span = bottom + 1 - top;
        let n = n.min(span);
        let cols = self.cols;
        let blank = self.erased();
        let cells = &mut self.screen_mut().cells;
        cells.copy_within(top * cols..(bottom + 1 - n) * cols, (top + n) * cols);
        cells[top * cols..(top + n) * cols].fill(blank);
        self.mark_range(top, bottom);
    }

    fn insert_lines(&mut self, n: usize) {
        if self.y < self.top || self.y > self.bottom {
            return;
        }
        let (y, bottom) = (self.y, self.bottom);
        self.move_rows_down(y, bottom, n);
        self.x = 0;
        self.wrap_pending = false;
    }

    fn delete_lines(&mut self, n: usize) {
        if self.y < self.top || self.y > self.bottom {
            return;
        }
        let (y, bottom) = (self.y, self.bottom);
        self.move_rows_up(y, bottom, n);
        self.x = 0;
        self.wrap_pending = false;
    }

    // -- editing ----------------------------------------------------------

    /// The erased cell: blank with the current background (BCE).
    fn erased(&self) -> Cell {
        Cell { codepoint: 0, attr: (self.attr & (0xFF00 | ATTR_BG_DEFAULT | ATTR_BG_RGB)) | ATTR_FG_DEFAULT }
    }

    fn blank(&mut self, y: usize, from: usize, to: usize) {
        if from >= to {
            return;
        }
        let cols = self.cols;
        let e = self.erased();
        let row = &mut self.screen_mut().cells[y * cols..(y + 1) * cols];
        clear_wide_boundary(row, from, e);
        clear_wide_boundary(row, to, e);
        row[from..to].fill(e);
        self.mark(y);
    }

    fn erase_line(&mut self, mode: u16) {
        let (x, y) = (self.x.min(self.cols - 1), self.y);
        match mode {
            0 => self.blank(y, x, self.cols),
            1 => self.blank(y, 0, x + 1),
            2 => self.blank(y, 0, self.cols),
            _ => {}
        }
        self.wrap_pending = false;
    }

    fn erase_display(&mut self, mode: u16) {
        let (x, y) = (self.x.min(self.cols - 1), self.y);
        match mode {
            0 => {
                self.blank(y, x, self.cols);
                for r in y + 1..self.rows {
                    self.blank(r, 0, self.cols);
                }
            }
            1 => {
                for r in 0..y {
                    self.blank(r, 0, self.cols);
                }
                self.blank(y, 0, x + 1);
            }
            2 | 3 => {
                for r in 0..self.rows {
                    self.blank(r, 0, self.cols);
                }
            }
            _ => {}
        }
        self.wrap_pending = false;
    }

    fn shift_right(&mut self, y: usize, x: usize, n: usize) {
        let cols = self.cols;
        let n = n.min(cols - x);
        let e = self.erased();
        let row = &mut self.screen_mut().cells[y * cols..(y + 1) * cols];
        clear_wide_boundary(row, x, e);
        clear_wide_boundary(row, cols - n, e);
        row.copy_within(x..cols - n, x + n);
        row[x..x + n].fill(e);
        self.mark(y);
    }

    fn insert_chars(&mut self, n: usize) {
        let (x, y) = (self.x.min(self.cols - 1), self.y);
        self.shift_right(y, x, n);
        self.wrap_pending = false;
    }

    fn delete_chars(&mut self, n: usize) {
        let (x, y) = (self.x.min(self.cols - 1), self.y);
        let cols = self.cols;
        let n = n.min(cols - x);
        let e = self.erased();
        let row = &mut self.screen_mut().cells[y * cols..(y + 1) * cols];
        clear_wide_boundary(row, x, e);
        clear_wide_boundary(row, x + n, e);
        row.copy_within(x + n..cols, x);
        row[cols - n..].fill(e);
        self.mark(y);
        self.wrap_pending = false;
    }

    // -- bookkeeping --------------------------------------------------------

    fn screen_mut(&mut self) -> &mut Screen {
        if self.on_alt { &mut self.alternate } else { &mut self.primary }
    }

    fn mark(&mut self, y: usize) {
        if y < ROWS_MAX {
            self.dirty[y / 64] |= 1 << (y % 64);
        }
    }

    fn mark_range(&mut self, lo: usize, hi: usize) {
        for y in lo..=hi {
            self.mark(y);
        }
    }

    fn mark_all(&mut self) {
        let rows = self.rows;
        self.mark_range(0, rows - 1);
    }
}

fn clear_wide_boundary(row: &mut [Cell], x: usize, erased: Cell) {
    if x > 0 && x < row.len() && row[x].attr & ATTR_WIDE_TAIL != 0 {
        row[x - 1..=x].fill(erased);
    }
}

fn charset(c: u8) -> Charset {
    if c == b'0' { Charset::DecGraphics } else { Charset::Ascii }
}

/// DEC special graphics (VT100 line drawing): 0x5F..0x7E to Unicode.
fn dec_graphic(cp: u32) -> u32 {
    const TABLE: [u32; 32] = [
        0x00A0, 0x25C6, 0x2592, 0x2409, 0x240C, 0x240D, 0x240A, 0x00B0, // _ ` a b c d e f
        0x00B1, 0x2424, 0x240B, 0x2518, 0x2510, 0x250C, 0x2514, 0x253C, // g h i j k l m n
        0x23BA, 0x23BB, 0x2500, 0x23BC, 0x23BD, 0x251C, 0x2524, 0x2534, // o p q r s t u v
        0x252C, 0x2502, 0x2264, 0x2265, 0x03C0, 0x2260, 0x00A3, 0x00B7, // w x y z { | } ~
    ];
    if (0x5F..=0x7E).contains(&cp) { TABLE[(cp - 0x5F) as usize] } else { cp }
}

pub(crate) fn history_rows(cols: usize, features: u64) -> usize {
    if features & termabi::TERM_FEATURE_SCROLLBACK == 0 {
        return 0;
    }
    let rows = ((4096 << termabi::TERM_HISTORY_ORDER) / Cell::LEN) / cols;
    rows.next_power_of_two() >> usize::from(!rows.is_power_of_two())
}

fn index_to_16(index: u8) -> u8 {
    const BASIC: [[i32; 3]; 16] = [
        [0, 0, 0], [170, 0, 0], [0, 170, 0], [170, 85, 0], [0, 0, 170],
        [170, 0, 170], [0, 170, 170], [170, 170, 170], [85, 85, 85],
        [255, 85, 85], [85, 255, 85], [255, 255, 85], [85, 85, 255],
        [255, 85, 255], [85, 255, 255], [255, 255, 255],
    ];
    let rgb = match index {
        0..=15 => return index,
        16..=231 => {
            const LEVEL: [i32; 6] = [0, 95, 135, 175, 215, 255];
            let i = usize::from(index - 16);
            [LEVEL[i / 36], LEVEL[i / 6 % 6], LEVEL[i % 6]]
        }
        _ => [8 + 10 * i32::from(index - 232); 3],
    };
    BASIC.iter().enumerate().min_by_key(|(_, color)| {
        color.iter().zip(rgb).map(|(level, target)| (level - target).pow(2)).sum::<i32>()
    }).map_or(0, |(i, _)| i as u8)
}

/// An RGB color to the nearest of the xterm 6x6x6 cube or gray ramp.
fn rgb_to_256(r: u16, g: u16, b: u16) -> u8 {
    let (r, g, b) = (r.min(255), g.min(255), b.min(255));
    let level = |v: u16| -> u16 { if v < 48 { 0 } else if v < 115 { 1 } else { (v - 35) / 40 } };
    let (lr, lg, lb) = (level(r), level(g), level(b));
    if lr == lg && lg == lb && r.abs_diff(g) < 16 && g.abs_diff(b) < 16 {
        let avg = (r + g + b) / 3;
        if avg < 8 {
            return 16;
        }
        if avg > 238 {
            return 231;
        }
        return (232 + (avg - 8) / 10).min(255) as u8;
    }
    (16 + 36 * lr + 6 * lg + lb) as u8
}

/// "ESC [ y ; x R" into buf; the length.
fn format_cpr(buf: &mut [u8; 24], y: usize, x: usize) -> usize {
    let mut n = 0;
    let mut put = |b: u8, n: &mut usize| {
        buf[*n] = b;
        *n += 1;
    };
    put(0x1B, &mut n);
    put(b'[', &mut n);
    for (i, v) in [y, x].into_iter().enumerate() {
        if i == 1 {
            put(b';', &mut n);
        }
        let mut digits = [0u8; 8];
        let mut k = 0;
        let mut v = v;
        loop {
            digits[k] = b'0' + (v % 10) as u8;
            k += 1;
            v /= 10;
            if v == 0 || k == digits.len() {
                break;
            }
        }
        while k > 0 {
            k -= 1;
            put(digits[k], &mut n);
        }
    }
    put(b'R', &mut n);
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    fn text(vt: &Vt, y: usize) -> String {
        vt.row(y)
            .iter()
            .map(|c| if c.codepoint == 0 { ' ' } else { char::from_u32(c.codepoint).unwrap_or('?') })
            .collect::<String>()
            .trim_end()
            .into()
    }

    #[test]
    fn prints_wraps_and_scrolls() {
        let mut vt = Vt::new(5, 3);
        vt.feed(b"abcdefg");
        assert_eq!(text(&vt, 0), "abcde");
        assert_eq!(text(&vt, 1), "fg");
        vt.feed(b"\r\nx\r\ny");
        assert_eq!(text(&vt, 0), "fg");
        assert_eq!(text(&vt, 1), "x");
        assert_eq!(text(&vt, 2), "y");
    }

    #[test]
    fn rep_repeats_the_last_character() {
        let mut vt = Vt::new(8, 2);
        vt.feed(b"\x1b[3b"); // nothing printed yet
        assert_eq!(text(&vt, 0), "");
        vt.feed(b"abcdefgh\r \x1b[4b");
        assert_eq!(text(&vt, 0), "     fgh");
    }

    #[test]
    fn the_pending_wrap_waits_for_the_next_character() {
        let mut vt = Vt::new(3, 2);
        vt.feed(b"abc");
        assert_eq!(vt.cursor(), (2, 0, true));
        vt.feed(b"\r");
        vt.feed(b"Z");
        assert_eq!(text(&vt, 0), "Zbc");
        assert_eq!(text(&vt, 1), "");
    }

    #[test]
    fn cursor_moves_and_erases() {
        let mut vt = Vt::new(10, 4);
        vt.feed(b"hello\x1b[2;3Hxy\x1b[1;1H\x1b[K");
        assert_eq!(text(&vt, 0), "");
        assert_eq!(text(&vt, 1), "  xy");
        vt.feed(b"\x1b[2J");
        assert_eq!(text(&vt, 1), "");
        vt.feed(b"\x1b[3;4Habc\x1b[2D\x1b[P");
        assert_eq!(text(&vt, 2), "   ac");
        vt.feed(b"\x1b[@Q");
        assert_eq!(text(&vt, 2), "   aQc");
    }

    #[test]
    fn sgr_sets_the_attribute_word() {
        let mut vt = Vt::new(10, 2);
        vt.feed(b"\x1b[1;31;44mA\x1b[0mB\x1b[38;5;200;48;2;255;255;255mC\x1b[7;39mD");
        let row = vt.row(0);
        assert_eq!(row[0].attr, ATTR_BOLD | 1 | (4 << 8));
        assert_eq!(row[1].attr, ATTR_PLAIN);
        assert_eq!(row[2].attr & 0xFF, 200);
        assert_eq!((row[2].attr >> 8) & 0xFF, 231);
        assert_eq!(row[3].attr & (ATTR_REVERSE | ATTR_FG_DEFAULT), ATTR_REVERSE | ATTR_FG_DEFAULT);
    }

    #[test]
    fn the_scroll_region_holds() {
        let mut vt = Vt::new(4, 4);
        vt.feed(b"1\r\n2\r\n3\r\n4");
        vt.feed(b"\x1b[2;3r\x1b[3;1H\nX");
        assert_eq!(text(&vt, 0), "1");
        assert_eq!(text(&vt, 1), "3");
        assert_eq!(text(&vt, 2), "X");
        assert_eq!(text(&vt, 3), "4");
        vt.feed(b"\x1b[2;1H\x1bM");
        assert_eq!(text(&vt, 1), "");
        assert_eq!(text(&vt, 2), "3");
    }

    #[test]
    fn insert_and_delete_lines() {
        let mut vt = Vt::new(3, 3);
        vt.feed(b"a\r\nb\r\nc\x1b[2;1H\x1b[L");
        assert_eq!([text(&vt, 0), text(&vt, 1), text(&vt, 2)], ["a", "", "b"]);
        vt.feed(b"\x1b[M\x1b[M");
        assert_eq!([text(&vt, 0), text(&vt, 1), text(&vt, 2)], ["a", "", ""]);
    }

    #[test]
    fn the_alternate_screen_restores_the_primary() {
        let mut vt = Vt::new(6, 2);
        vt.feed(b"shell");
        vt.feed(b"\x1b[?1049h\x1b[Hgame");
        assert_eq!(text(&vt, 0), "game");
        vt.feed(b"\x1b[?1049l");
        assert_eq!(text(&vt, 0), "shell");
        assert_eq!(vt.cursor().0, 5);
    }

    #[test]
    fn reports_answer_through_the_responses() {
        let mut vt = Vt::new(80, 24);
        vt.feed(b"\x1b[12;40H\x1b[6n\x1b[c");
        assert_eq!(vt.take_responses(), b"\x1b[12;40R\x1b[?1;2c");
        assert!(vt.take_responses().is_empty());
    }

    #[test]
    fn utf8_and_dec_graphics() {
        let mut vt = Vt::new(10, 1);
        vt.feed("ж€\u{1F600}".as_bytes());
        vt.feed(b"\xff\xc3(");
        vt.feed(b"\x1b(0lqk\x1b(B");
        let cps: Vec<u32> = vt.row(0).iter().map(|c| c.codepoint).collect();
        assert_eq!(&cps[..8], &[0x436, 0x20AC, 0x1F600, 0xFFFD, 0xFFFD, u32::from(b'('), 0x250C, 0x2500]);
        assert_eq!(cps[8], 0x2510);
    }

    #[test]
    fn osc_sets_the_title_and_strings_are_skipped() {
        let mut vt = Vt::new(10, 1);
        vt.feed(b"\x1b]2;NetHack\x07a\x1b]0;two\x1b\\b\x1bPq#junk\x1b\\c");
        assert_eq!(vt.take_title().as_deref(), Some(&b"two"[..]));
        assert_eq!(text(&vt, 0), "abc");
    }

    #[test]
    fn modes_flip() {
        let mut vt = Vt::new(10, 2);
        vt.feed(b"\x1b[?1h\x1b[?25l\x1b=");
        assert!(vt.app_cursor() && vt.app_keypad() && !vt.cursor().2);
        vt.feed(b"\x1b[?1l\x1b[?25h\x1b>\x1b[4 q");
        assert!(!vt.app_cursor() && !vt.app_keypad() && vt.cursor().2);
        assert_eq!(vt.cursor_shape(), 4);
    }

    #[test]
    fn dirty_rows_are_reported_once() {
        let mut vt = Vt::new(10, 3);
        let _ = vt.take_dirty();
        vt.feed(b"\x1b[3;1Hx");
        assert_eq!(vt.take_dirty()[0], 0b100);
        assert_eq!(vt.take_dirty()[0], 0);
    }

    #[test]
    fn resize_keeps_the_corner() {
        let mut vt = Vt::new(4, 2);
        vt.feed(b"abcd\r\nefgh");
        vt.resize(2, 3);
        assert_eq!([text(&vt, 0), text(&vt, 1), text(&vt, 2)], ["ab", "ef", ""]);
        assert_eq!(vt.cursor(), (1, 1, true));
    }

    #[test]
    fn negotiated_wide_cells_survive_editing() {
        let mut vt = Vt::new(5, 2);
        vt.set_features(termabi::TERM_FEATURE_WIDE);
        vt.feed("ab界".as_bytes());
        assert_eq!(vt.row(0)[2].codepoint, '界' as u32);
        assert_ne!(vt.row(0)[3].attr & ATTR_WIDE_TAIL, 0);
        assert_eq!(vt.cursor(), (4, 0, true));
        vt.feed(b"\x1b[1;4Hx");
        assert_eq!(vt.row(0)[2].codepoint, 0);
        assert_eq!(vt.row(0)[3].codepoint, 'x' as u32);
        vt.feed(b"\x1b[1;4H");
        vt.feed("界z".as_bytes());
        assert_eq!(vt.row(1)[0].codepoint, 'z' as u32);
        vt.resize(4, 2);
        assert_eq!(vt.row(0)[3].codepoint, 0);
    }

    #[test]
    fn negotiated_rgb_and_scrollback_keep_the_original_cells() {
        let mut vt = Vt::new(4, 2);
        vt.set_features(termabi::TERM_FEATURE_TRUECOLOR | termabi::TERM_FEATURE_SCROLLBACK);
        vt.feed(b"\x1b[38;2;1;2;3mX\x1b[39m\r\nY\r\nZ");
        assert_eq!(vt.rgb(), &[0x010203]);
        assert_eq!(vt.scrolled(), 1);
        let history = vt.take_history();
        assert_eq!(history[0].codepoint, 'X' as u32);
        assert_ne!(history[0].attr & ATTR_FG_RGB, 0);
        assert_eq!(vt.row(0)[0].attr & ATTR_FG_RGB, 0);
    }

    /// Any byte stream: no panic, the cursor inside, the responses
    /// bounded.
    #[test]
    fn fuzz_never_escapes_the_screen() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let alphabet = b"\x1b[;?0123456789HJKLMPX@ABCDEFGrmnhlsu7cMD()0B]\x07\\\r\n\x08\t\xc3\xa9\xe2\x82";
        for round in 0..200 {
            let mut vt = Vt::new(1 + (next() % 90) as usize, 1 + (next() % 40) as usize);
            vt.set_features((round % 16) as u64 | termabi::TERM_FEATURE_SCROLLBACK);
            for _ in 0..2000 {
                let r = next();
                let b = if r % 3 == 0 { (r >> 8) as u8 } else { alphabet[(r >> 8) as usize % alphabet.len()] };
                vt.feed(&[b]);
                if r % 997 == 0 {
                    vt.resize((r >> 20) as usize % 200, (r >> 30) as usize % 300);
                }
                let (x, y, _) = vt.cursor();
                assert!(x < vt.cols() && y < vt.rows(), "round {round}");
            }
            assert!(vt.take_responses().len() <= RESPONSES_MAX);
        }
    }
}
