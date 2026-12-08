//! The schema language: tokens, grammar and the checked model.
//!
//! ```text
//! file    := item*
//! item    := 'protocol' IDENT 'version' NUM ';'
//!          | 'prefix' IDENT ';'
//!          | 'out' ('rust' | 'c') STRING ';'
//!          | 'const' IDENT ':' ('u64' | 'usize') '=' value ';'
//!          | 'status' IDENT '=' NUM ';'
//!          | 'struct' IDENT 'size' NUM '{' field* '}'
//!          | 'op' IDENT '=' NUM '{' ('request' '{' slot* '}')? ('reply' '{' slot* '}')? '}'
//! value   := NUM | 'tag' '(' STRING ')'
//! field   := '@' NUM IDENT ':' ftype ('count' IDENT ('min' NUM)?)? ';'
//! ftype   := PRIM | IDENT | '[' (PRIM | IDENT) ';' NUM ']'
//! slot    := WORD IDENT ':' ('u64' | 'cap' | 'frame' ('<' IDENT '>')?) ';'
//! ```
//!
//! `PRIM` is `u8 u16 u32 u64 i32 i64`. A request `WORD` is `a`, `b` or
//! `cap0`..`cap3`; a reply `WORD` is `r0`, `r1` or `cap0`..`cap3`.
//! `///` comments document the item or field that follows.

use std::collections::BTreeSet;
use std::fmt;

#[derive(Debug)]
pub struct Error {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Num(u64),
    Str(String),
    Punct(char),
    Doc(String),
}

fn lex(text: &str) -> Result<Vec<(Tok, usize)>> {
    let mut out = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let n = index + 1;
        let chars: Vec<char> = line.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            if c.is_whitespace() {
                i += 1;
            } else if line[byte_at(&chars, i)..].starts_with("///") {
                let doc: String = chars[i + 3..].iter().collect();
                out.push((Tok::Doc(doc.strip_prefix(' ').unwrap_or(&doc).to_string()), n));
                break;
            } else if line[byte_at(&chars, i)..].starts_with("//") {
                break;
            } else if c.is_ascii_alphabetic() || c == '_' {
                let start = i;
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                out.push((Tok::Ident(chars[start..i].iter().collect()), n));
            } else if c.is_ascii_digit() {
                let start = i;
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                let raw: String = chars[start..i].iter().filter(|&&c| c != '_').collect();
                let value = match raw.strip_prefix("0x") {
                    Some(hex) => u64::from_str_radix(hex, 16),
                    None => raw.parse(),
                }
                .map_err(|_| Error { line: n, message: format!("bad number `{raw}`") })?;
                out.push((Tok::Num(value), n));
            } else if c == '"' {
                let start = i + 1;
                i = start;
                while i < chars.len() && chars[i] != '"' {
                    i += 1;
                }
                if i == chars.len() {
                    return Err(Error { line: n, message: "unterminated string".into() });
                }
                out.push((Tok::Str(chars[start..i].iter().collect()), n));
                i += 1;
            } else if "{}[]();:=@<>,".contains(c) {
                out.push((Tok::Punct(c), n));
                i += 1;
            } else {
                return Err(Error { line: n, message: format!("unexpected `{c}`") });
            }
        }
    }
    Ok(out)
}

fn byte_at(chars: &[char], i: usize) -> usize {
    chars[..i].iter().map(|c| c.len_utf8()).sum()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prim {
    U8,
    U16,
    U32,
    U64,
    I32,
    I64,
}

impl Prim {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "u8" => Prim::U8,
            "u16" => Prim::U16,
            "u32" => Prim::U32,
            "u64" => Prim::U64,
            "i32" => Prim::I32,
            "i64" => Prim::I64,
            _ => return None,
        })
    }

    pub fn size(self) -> usize {
        match self {
            Prim::U8 => 1,
            Prim::U16 => 2,
            Prim::U32 | Prim::I32 => 4,
            Prim::U64 | Prim::I64 => 8,
        }
    }

    pub fn rust(self) -> &'static str {
        match self {
            Prim::U8 => "u8",
            Prim::U16 => "u16",
            Prim::U32 => "u32",
            Prim::U64 => "u64",
            Prim::I32 => "i32",
            Prim::I64 => "i64",
        }
    }

    pub fn c(self) -> &'static str {
        match self {
            Prim::U8 => "uint8_t",
            Prim::U16 => "uint16_t",
            Prim::U32 => "uint32_t",
            Prim::U64 => "uint64_t",
            Prim::I32 => "int32_t",
            Prim::I64 => "int64_t",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Elem {
    Prim(Prim),
    Struct(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldType {
    pub elem: Elem,
    /// `Some(n)` for `[elem; n]`.
    pub len: Option<usize>,
}

#[derive(Clone, Debug)]
pub struct Field {
    pub doc: Vec<String>,
    pub offset: usize,
    pub name: String,
    pub ty: FieldType,
    /// For a struct array: the field holding the used length, and the
    /// least it may be.
    pub count: Option<(String, u64)>,
}

#[derive(Clone, Debug)]
pub struct Struct {
    pub doc: Vec<String>,
    pub name: String,
    pub size: usize,
    pub fields: Vec<Field>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotKind {
    Word,
    Cap,
}

#[derive(Clone, Debug)]
pub struct Slot {
    pub doc: Vec<String>,
    /// Payload position: request data 2..=3, reply data 2..=3, caps 0..=3.
    pub index: usize,
    pub kind: SlotKind,
    pub name: String,
    /// `frame<T>`: the record the frame carries.
    pub frame: Option<String>,
    pub is_frame: bool,
}

#[derive(Clone, Debug)]
pub struct Op {
    pub doc: Vec<String>,
    pub name: String,
    pub code: u64,
    pub request: Vec<Slot>,
    pub reply: Vec<Slot>,
}

#[derive(Clone, Debug)]
pub enum ConstValue {
    Num(u64),
    Tag(String),
}

impl ConstValue {
    pub fn value(&self) -> u64 {
        match self {
            ConstValue::Num(v) => *v,
            ConstValue::Tag(text) => {
                let mut bytes = [0u8; 8];
                bytes[..text.len()].copy_from_slice(text.as_bytes());
                u64::from_le_bytes(bytes)
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct Const {
    pub doc: Vec<String>,
    pub name: String,
    pub usize: bool,
    pub value: ConstValue,
}

#[derive(Clone, Debug)]
pub struct Status {
    pub doc: Vec<String>,
    pub name: String,
    pub value: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Schema {
    pub doc: Vec<String>,
    pub name: String,
    pub version: u64,
    pub prefix: String,
    pub rust_out: Option<String>,
    pub c_out: Option<String>,
    pub consts: Vec<Const>,
    pub statuses: Vec<Status>,
    pub structs: Vec<Struct>,
    pub ops: Vec<Op>,
}

impl Schema {
    pub fn find_struct(&self, name: &str) -> Option<&Struct> {
        self.structs.iter().find(|s| s.name == name)
    }

    pub fn field_size(&self, ty: &FieldType) -> usize {
        let one = match &ty.elem {
            Elem::Prim(p) => p.size(),
            Elem::Struct(name) => self.find_struct(name).map_or(0, |s| s.size),
        };
        one * ty.len.unwrap_or(1)
    }
}

struct Parser {
    toks: Vec<(Tok, usize)>,
    at: usize,
}

impl Parser {
    fn line(&self) -> usize {
        self.toks.get(self.at).or(self.toks.last()).map_or(0, |t| t.1)
    }

    fn fail<T>(&self, message: impl Into<String>) -> Result<T> {
        Err(Error { line: self.line(), message: message.into() })
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.at).map(|t| &t.0)
    }

    fn next(&mut self) -> Result<Tok> {
        let tok = self.toks.get(self.at).map(|t| t.0.clone());
        self.at += 1;
        tok.map_or_else(|| self.fail("unexpected end of file"), Ok)
    }

    fn docs(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        while let Some(Tok::Doc(text)) = self.peek() {
            out.push(text.clone());
            self.at += 1;
        }
        out
    }

    fn ident(&mut self) -> Result<String> {
        match self.next()? {
            Tok::Ident(name) => Ok(name),
            other => self.fail(format!("expected a name, found {other:?}")),
        }
    }

    fn num(&mut self) -> Result<u64> {
        match self.next()? {
            Tok::Num(v) => Ok(v),
            other => self.fail(format!("expected a number, found {other:?}")),
        }
    }

    fn string(&mut self) -> Result<String> {
        match self.next()? {
            Tok::Str(s) => Ok(s),
            other => self.fail(format!("expected a string, found {other:?}")),
        }
    }

    fn punct(&mut self, c: char) -> Result<()> {
        match self.next()? {
            Tok::Punct(p) if p == c => Ok(()),
            other => self.fail(format!("expected `{c}`, found {other:?}")),
        }
    }

    fn keyword(&mut self, word: &str) -> Result<()> {
        match self.next()? {
            Tok::Ident(w) if w == word => Ok(()),
            other => self.fail(format!("expected `{word}`, found {other:?}")),
        }
    }

    fn is_punct(&self, c: char) -> bool {
        self.peek() == Some(&Tok::Punct(c))
    }

    fn is_word(&self, word: &str) -> bool {
        matches!(self.peek(), Some(Tok::Ident(w)) if w == word)
    }

    fn field_type(&mut self) -> Result<FieldType> {
        let elem = |name: String| Prim::parse(&name).map_or(Elem::Struct(name.clone()), Elem::Prim);
        if self.is_punct('[') {
            self.punct('[')?;
            let inner = elem(self.ident()?);
            self.punct(';')?;
            let len = self.num()? as usize;
            self.punct(']')?;
            Ok(FieldType { elem: inner, len: Some(len) })
        } else {
            Ok(FieldType { elem: elem(self.ident()?), len: None })
        }
    }

    fn slots(&mut self, reply: bool) -> Result<Vec<Slot>> {
        self.punct('{')?;
        let mut out = Vec::new();
        loop {
            let doc = self.docs();
            if self.is_punct('}') {
                self.punct('}')?;
                return Ok(out);
            }
            let word = self.ident()?;
            let (index, kind) = match (word.as_str(), reply) {
                ("a", false) => (2, SlotKind::Word),
                ("b", false) => (3, SlotKind::Word),
                ("r0", true) => (2, SlotKind::Word),
                ("r1", true) => (3, SlotKind::Word),
                (cap, _) if cap.len() == 4 && cap.starts_with("cap") && (b'0'..=b'3').contains(&cap.as_bytes()[3]) => {
                    ((cap.as_bytes()[3] - b'0') as usize, SlotKind::Cap)
                }
                _ => return self.fail(format!("`{word}` is not a {} slot", if reply { "reply" } else { "request" })),
            };
            let name = self.ident()?;
            self.punct(':')?;
            let ty = self.ident()?;
            let (frame, is_frame) = match (ty.as_str(), kind) {
                ("u64", SlotKind::Word) => (None, false),
                ("cap", SlotKind::Cap) => (None, false),
                ("frame", SlotKind::Cap) => {
                    if self.is_punct('<') {
                        self.punct('<')?;
                        let record = self.ident()?;
                        self.punct('>')?;
                        (Some(record), true)
                    } else {
                        (None, true)
                    }
                }
                _ => return self.fail(format!("slot `{word}` cannot hold `{ty}`")),
            };
            self.punct(';')?;
            if out.iter().any(|s: &Slot| s.kind == kind && s.index == index) {
                return self.fail(format!("slot `{word}` used twice"));
            }
            out.push(Slot { doc, index, kind, name, frame, is_frame });
        }
    }

    fn schema(&mut self) -> Result<Schema> {
        let mut schema = Schema::default();
        let mut first = true;
        while self.at < self.toks.len() {
            let doc = self.docs();
            if self.at >= self.toks.len() {
                break;
            }
            let word = self.ident()?;
            if first && word != "protocol" {
                return self.fail("a schema starts with `protocol`");
            }
            match word.as_str() {
                "protocol" => {
                    if !first {
                        return self.fail("one `protocol` per schema");
                    }
                    schema.doc = doc;
                    schema.name = self.ident()?;
                    self.keyword("version")?;
                    schema.version = self.num()?;
                    self.punct(';')?;
                }
                "prefix" => {
                    schema.prefix = self.ident()?;
                    self.punct(';')?;
                }
                "out" => {
                    let lang = self.ident()?;
                    let path = self.string()?;
                    self.punct(';')?;
                    match lang.as_str() {
                        "rust" => schema.rust_out = Some(path),
                        "c" => schema.c_out = Some(path),
                        _ => return self.fail(format!("unknown output language `{lang}`")),
                    }
                }
                "const" => {
                    let name = self.ident()?;
                    self.punct(':')?;
                    let ty = self.ident()?;
                    if ty != "u64" && ty != "usize" {
                        return self.fail("constants are u64 or usize");
                    }
                    self.punct('=')?;
                    let value = if self.is_word("tag") {
                        self.keyword("tag")?;
                        self.punct('(')?;
                        let text = self.string()?;
                        self.punct(')')?;
                        if text.is_empty() || text.len() > 8 || !text.is_ascii() {
                            return self.fail("a tag is 1 to 8 ASCII bytes");
                        }
                        ConstValue::Tag(text)
                    } else {
                        ConstValue::Num(self.num()?)
                    };
                    self.punct(';')?;
                    schema.consts.push(Const { doc, name, usize: ty == "usize", value });
                }
                "status" => {
                    let name = self.ident()?;
                    self.punct('=')?;
                    let value = self.num()?;
                    self.punct(';')?;
                    schema.statuses.push(Status { doc, name, value });
                }
                "struct" => {
                    let name = self.ident()?;
                    self.keyword("size")?;
                    let size = self.num()? as usize;
                    self.punct('{')?;
                    let mut fields = Vec::new();
                    loop {
                        let doc = self.docs();
                        if self.is_punct('}') {
                            self.punct('}')?;
                            break;
                        }
                        self.punct('@')?;
                        let offset = self.num()? as usize;
                        let fname = self.ident()?;
                        self.punct(':')?;
                        let ty = self.field_type()?;
                        let count = if self.is_word("count") {
                            self.keyword("count")?;
                            let by = self.ident()?;
                            let min = if self.is_word("min") {
                                self.keyword("min")?;
                                self.num()?
                            } else {
                                0
                            };
                            Some((by, min))
                        } else {
                            None
                        };
                        self.punct(';')?;
                        fields.push(Field { doc, offset, name: fname, ty, count });
                    }
                    schema.structs.push(Struct { doc, name, size, fields });
                }
                "op" => {
                    let name = self.ident()?;
                    self.punct('=')?;
                    let code = self.num()?;
                    self.punct('{')?;
                    let mut request = Vec::new();
                    let mut reply = Vec::new();
                    loop {
                        let _ = self.docs();
                        if self.is_punct('}') {
                            self.punct('}')?;
                            break;
                        }
                        match self.ident()?.as_str() {
                            "request" => request = self.slots(false)?,
                            "reply" => reply = self.slots(true)?,
                            other => return self.fail(format!("expected `request` or `reply`, found `{other}`")),
                        }
                    }
                    schema.ops.push(Op { doc, name, code, request, reply });
                }
                other => return self.fail(format!("unknown item `{other}`")),
            }
            first = false;
        }
        Ok(schema)
    }
}

pub fn parse(text: &str) -> Result<Schema> {
    let mut parser = Parser { toks: lex(text)?, at: 0 };
    let schema = parser.schema()?;
    check(&schema)?;
    Ok(schema)
}

fn is_screaming(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && name.starts_with(|c: char| c.is_ascii_uppercase())
}

fn is_snake(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && name.starts_with(|c: char| c.is_ascii_lowercase())
}

fn is_camel(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_uppercase()) && name.chars().all(|c| c.is_ascii_alphanumeric())
}

/// The semantic rules: names, uniqueness, layouts that fit.
fn check(schema: &Schema) -> Result<()> {
    let fail = |message: String| Err(Error { line: 0, message });
    if schema.name.is_empty() || !is_snake(&schema.name) {
        return fail("the protocol name is snake_case".into());
    }
    if !is_screaming(&schema.prefix) {
        return fail("`prefix` is required and SCREAMING_CASE".into());
    }
    let mut names = BTreeSet::new();
    let mut unique = |kind: &str, name: &str| {
        if names.insert(format!("{kind}:{name}")) { Ok(()) } else { fail(format!("{kind} `{name}` declared twice")) }
    };
    for c in &schema.consts {
        if !is_screaming(&c.name) {
            return fail(format!("const `{}` is not SCREAMING_CASE", c.name));
        }
        unique("const", &c.name)?;
    }
    let mut codes = BTreeSet::new();
    for s in &schema.statuses {
        if !is_screaming(&s.name) {
            return fail(format!("status `{}` is not SCREAMING_CASE", s.name));
        }
        unique("status", &s.name)?;
        if !codes.insert(s.value) {
            return fail(format!("status value {} used twice", s.value));
        }
    }
    let mut opcodes = BTreeSet::new();
    for op in &schema.ops {
        if !is_screaming(&op.name) {
            return fail(format!("op `{}` is not SCREAMING_CASE", op.name));
        }
        unique("op", &op.name)?;
        if !opcodes.insert(op.code) {
            return fail(format!("opcode {} used twice", op.code));
        }
        for slot in op.request.iter().chain(&op.reply) {
            if !is_snake(&slot.name) || matches!(slot.name.as_str(), "tag" | "status") {
                return fail(format!("op `{}`: slot name `{}` must be snake_case and not tag/status", op.name, slot.name));
            }
            if let Some(record) = &slot.frame {
                if schema.find_struct(record).is_none() {
                    return fail(format!("op `{}`: no struct `{record}`", op.name));
                }
            }
        }
        for slots in [&op.request, &op.reply] {
            let mut seen = BTreeSet::new();
            for slot in slots.iter() {
                if !seen.insert(&slot.name) {
                    return fail(format!("op `{}`: slot name `{}` used twice", op.name, slot.name));
                }
            }
        }
    }
    for (index, s) in schema.structs.iter().enumerate() {
        if !is_camel(&s.name) {
            return fail(format!("struct `{}` is not CamelCase", s.name));
        }
        unique("struct", &s.name)?;
        let mut taken = vec![false; s.size];
        for (fi, f) in s.fields.iter().enumerate() {
            if !is_snake(&f.name) {
                return fail(format!("{}.{} is not snake_case", s.name, f.name));
            }
            if let Elem::Struct(inner) = &f.ty.elem {
                match schema.structs.iter().position(|x| &x.name == inner) {
                    Some(at) if at < index => {}
                    _ => return fail(format!("{}.{}: struct `{inner}` must be declared before use", s.name, f.name)),
                }
            }
            let size = schema.field_size(&f.ty);
            let end = f.offset + size;
            if size == 0 || end > s.size {
                return fail(format!("{}.{} ends at {end}, past size {}", s.name, f.name, s.size));
            }
            if taken[f.offset..end].iter().any(|&t| t) {
                return fail(format!("{}.{} overlaps another field", s.name, f.name));
            }
            taken[f.offset..end].iter_mut().for_each(|t| *t = true);
            if let Some((by, min)) = &f.count {
                let Some(len) = f.ty.len else {
                    return fail(format!("{}.{}: only an array has a count", s.name, f.name));
                };
                let counter = s.fields[..fi].iter().find(|g| &g.name == by);
                match counter {
                    Some(g) if matches!(g.ty, FieldType { elem: Elem::Prim(Prim::U8 | Prim::U16 | Prim::U32 | Prim::U64), len: None }) => {}
                    _ => return fail(format!("{}.{}: count `{by}` must be an earlier unsigned field", s.name, f.name)),
                }
                if *min as usize > len {
                    return fail(format!("{}.{}: min {min} exceeds {len}", s.name, f.name));
                }
                if s.fields.iter().any(|g| g.offset > f.offset) {
                    return fail(format!("{}.{}: a counted array is the last field", s.name, f.name));
                }
            }
        }
    }
    Ok(())
}

/// `TIME_NOW` → `TimeNow`.
pub fn camel(screaming: &str) -> String {
    screaming
        .split('_')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let lower = p.to_ascii_lowercase();
            let mut chars = lower.chars();
            chars.next().map(|c| c.to_ascii_uppercase().to_string() + chars.as_str()).unwrap_or_default()
        })
        .collect()
}

/// `PartitionFrame` → `partition_frame`.
pub fn snake(camel: &str) -> String {
    let mut out = String::new();
    for (i, c) in camel.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}
