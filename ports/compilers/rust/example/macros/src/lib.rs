//! Procedural macros without a crate of helpers: on Nomad this is a program
//! rustc starts and talks to.
use proc_macro::{TokenStream, TokenTree};

/// `fn fields() -> &'static [&'static str]`: the names of a struct's fields.
#[proc_macro_derive(Fields)]
pub fn fields(item: TokenStream) -> TokenStream {
    let mut words = item.into_iter().skip_while(|t| t.to_string() != "struct").skip(1);
    let name = words.next().expect("a struct has a name").to_string();
    let Some(TokenTree::Group(body)) = words.next() else {
        panic!("{name}: only a struct with named fields and without generics");
    };
    // `name: Type,` one after another; a comma inside `<...>` ends nothing.
    let (mut names, mut last, mut depth, mut in_type) = (Vec::new(), String::new(), 0, false);
    for token in body.stream() {
        match token.to_string().as_str() {
            "<" => depth += 1,
            ">" => depth -= 1,
            "," if depth == 0 => in_type = false,
            _ if in_type => {}
            ":" => {
                names.push(std::mem::take(&mut last));
                in_type = true;
            }
            word => last = word.to_owned(),
        }
    }
    format!("impl {name} {{ pub fn fields() -> &'static [&'static str] {{ &{names:?} }} }}").parse().unwrap()
}
