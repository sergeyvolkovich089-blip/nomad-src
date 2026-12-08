//! Растровый шрифт 8×16 и вывод текста в линейный 32-битный фреймбуфер.
//!
//! Таблица глифов генерируется `gen.py` из PSF-шрифта (см. заголовок
//! `glyphs.rs`: источник и его лицензия). Покрытие — печатный ASCII и
//! кириллица U+0400..U+045F; прочее рисуется как `?`.
//!
//! Потребители: экран паники ядра (пишет в WC-псевдоним буфера в HHDM) и
//! консоль `srv-dm`. Никаких аллокаций и зависимостей — годится для пути
//! паники.
#![no_std]

mod glyphs;

/// Ширина глифа в пикселях.
pub const WIDTH: usize = 8;
/// Высота глифа в пикселях.
pub const HEIGHT: usize = 16;

/// Формат пикселя: XRGB8888 (в памяти B, G, R, X) — значение
/// `FB_FMT_XRGB8888` загрузчика.
pub const FMT_XRGB8888: u8 = 1;
/// XBGR8888 (в памяти R, G, B, X) — `FB_FMT_XBGR8888`.
pub const FMT_XBGR8888: u8 = 2;

/// Глиф символа: 16 строк, бит 7 — левый пиксель. `None` — символа нет
/// в таблице.
pub fn glyph(c: char) -> Option<&'static [u8; HEIGHT]> {
    let cp = c as u32;
    let mut base = 0usize;
    for (lo, hi) in glyphs::RANGES {
        if (lo..hi).contains(&cp) {
            return glyphs::GLYPHS.get(base + (cp - lo) as usize);
        }
        base += (hi - lo) as usize;
    }
    None
}

/// Глиф для вывода: отсутствующий символ — `?`.
pub fn glyph_or_replacement(c: char) -> &'static [u8; HEIGHT] {
    glyph(c).or_else(|| glyph('?')).unwrap_or(&[0; HEIGHT])
}

/// Цвет 0xRRGGBB в слове пикселя формата `format`.
pub const fn pixel(format: u8, rgb: u32) -> u32 {
    let rgb = rgb & 0x00FF_FFFF;
    if format == FMT_XBGR8888 {
        ((rgb & 0xFF) << 16) | (rgb & 0xFF00) | ((rgb >> 16) & 0xFF)
    } else {
        rgb
    }
}

/// Линейный 32-битный буфер, в который можно рисовать.
pub struct Surface {
    base: *mut u32,
    /// Шаг строки в пикселях.
    pitch: usize,
    width: usize,
    height: usize,
    format: u8,
}

impl Surface {
    /// # Safety
    /// `base` указывает на `pitch * height` записываемых 32-битных слов,
    /// живых всё время жизни `Surface`; `pitch >= width`.
    pub const unsafe fn new(base: *mut u32, pitch: usize, width: usize, height: usize, format: u8) -> Surface {
        Surface { base, pitch, width, height, format }
    }

    pub const fn width(&self) -> usize {
        self.width
    }

    pub const fn height(&self) -> usize {
        self.height
    }

    /// Колонок и строк текста.
    pub const fn text_size(&self) -> (usize, usize) {
        (self.width / WIDTH, self.height / HEIGHT)
    }

    /// Слово пикселя для 0xRRGGBB в формате этого буфера.
    pub const fn color(&self, rgb: u32) -> u32 {
        pixel(self.format, rgb)
    }

    /// Залить прямоугольник (обрезается по краям буфера).
    pub fn fill(&mut self, x: usize, y: usize, w: usize, h: usize, rgb: u32) {
        let px = self.color(rgb);
        let x1 = x.saturating_add(w).min(self.width);
        let y1 = y.saturating_add(h).min(self.height);
        for row in y.min(y1)..y1 {
            for col in x.min(x1)..x1 {
                // SAFETY: row < height, col < width <= pitch — контракт new.
                unsafe { self.base.add(row * self.pitch + col).write_volatile(px) };
            }
        }
    }

    /// Нарисовать символ в ячейке текста `(col, row)`; вне буфера — ничего.
    pub fn put_char(&mut self, col: usize, row: usize, c: char, fg: u32, bg: u32) {
        let (cols, rows) = self.text_size();
        if col >= cols || row >= rows {
            return;
        }
        let (fg, bg) = (self.color(fg), self.color(bg));
        let g = glyph_or_replacement(c);
        let x0 = col * WIDTH;
        for (dy, bits) in g.iter().enumerate() {
            let line = (row * HEIGHT + dy) * self.pitch + x0;
            for dx in 0..WIDTH {
                let px = if bits & (0x80 >> dx) != 0 { fg } else { bg };
                // SAFETY: ячейка целиком внутри width × height (проверено выше).
                unsafe { self.base.add(line + dx).write_volatile(px) };
            }
        }
    }
}

/// Текстовый курсор поверх [`Surface`]: перенос по ширине, `\n`,
/// остановка на последней строке (паника не прокручивает — новое не
/// должно затирать начало сообщения).
pub struct Writer<'a> {
    surface: &'a mut Surface,
    col: usize,
    row: usize,
    fg: u32,
    bg: u32,
}

impl<'a> Writer<'a> {
    pub fn new(surface: &'a mut Surface, row: usize, fg: u32, bg: u32) -> Writer<'a> {
        Writer { surface, col: 0, row, fg, bg }
    }

    /// Текущая строка курсора.
    pub const fn row(&self) -> usize {
        self.row
    }

    fn newline(&mut self) {
        self.col = 0;
        self.row += 1;
    }

    pub fn put(&mut self, c: char) {
        let (cols, rows) = self.surface.text_size();
        if self.row >= rows {
            return;
        }
        match c {
            '\n' => self.newline(),
            '\r' => self.col = 0,
            '\t' => {
                let next = (self.col / 8 + 1) * 8;
                while self.col < next.min(cols) {
                    self.put(' ');
                }
            }
            _ => {
                if self.col >= cols {
                    self.newline();
                    if self.row >= rows {
                        return;
                    }
                }
                self.surface.put_char(self.col, self.row, c, self.fg, self.bg);
                self.col += 1;
            }
        }
    }
}

impl core::fmt::Write for Writer<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for c in s.chars() {
            self.put(c);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use core::fmt::Write;
    use std::vec;

    #[test]
    fn coverage() {
        for c in (0x20u8..0x7F).map(char::from) {
            assert!(glyph(c).is_some(), "{c:?}");
        }
        for c in "АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯабвгдеёжзийклмнопрстуфхцчшщъыьэюя".chars() {
            assert!(glyph(c).is_some_and(|g| g.iter().any(|&b| b != 0)), "{c:?}");
        }
        assert!(glyph('€').is_none());
        assert_eq!(glyph_or_replacement('€'), glyph('?').unwrap());
        assert!(glyph(' ').unwrap().iter().all(|&b| b == 0));
    }

    #[test]
    fn pixel_formats() {
        assert_eq!(pixel(FMT_XRGB8888, 0x112233), 0x112233);
        assert_eq!(pixel(FMT_XBGR8888, 0x112233), 0x332211);
    }

    #[test]
    fn draws_and_clips() {
        let (w, h, pitch) = (20usize, 40usize, 24usize);
        let mut buf = vec![0u32; pitch * h];
        let mut s = unsafe { Surface::new(buf.as_mut_ptr(), pitch, w, h, FMT_XRGB8888) };
        assert_eq!(s.text_size(), (2, 2));
        s.fill(0, 0, 100, 100, 0x0000AA);
        let mut wr = Writer::new(&mut s, 0, 0xFFFFFF, 0x0000AA);
        // 2 колонки × 2 строки: «abcde» — a b / c d, e отброшен.
        write!(wr, "abcde").unwrap();
        assert_eq!(wr.row(), 2);
        // Пиксели за шириной (колонки 20..24 шага) не тронуты.
        for row in 0..h {
            for col in w..pitch {
                assert_eq!(buf[row * pitch + col], 0);
            }
        }
        // В ячейке 'a' есть пиксели переднего плана.
        assert!(buf[..16 * pitch].iter().any(|&p| p == 0xFFFFFF));
    }
}
