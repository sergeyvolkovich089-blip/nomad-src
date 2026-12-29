//! GiraffaDesktop `.giraffa-app` / `file.mf` manifest parser and serializer (`no_std + alloc`).
//!
//! Matches `GiraffaDesktop/shared/apps/include/giraffa/apps/app_registry.hxx`:
//! - `[app]` with `id`, `name`, `icon`, `category`, `accepts`, `state_persistence`,
//!   `single_instance`, `role = "widget"`
//! - `[widget]` with `slots = ["rail", "desktop", ...]` and `size = "small|medium|large"`
//! - `[settings]` presence flag indicating the app registers a settings page.

use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DesktopMeta {
    pub id: String,
    pub name: String,
    pub icon: String,
    pub category: String,
    pub accepts: Vec<String>,
    pub state_persistence: bool,
    pub single_instance: bool,
    pub is_widget: bool,
    pub slots: Vec<String>,
    pub widget_size: String,
    pub has_settings: bool,
}

impl DesktopMeta {
    /// Parses a GiraffaDesktop `file.mf` / `.giraffa-app` INI text document.
    pub fn parse(text: &str) -> Option<Self> {
        let mut out = Self {
            category: String::from("Utilities"),
            ..Self::default()
        };
        let mut section = "";

        for raw in text.lines() {
            let line = strip_comment(raw).trim();
            if line.is_empty() {
                continue;
            }
            if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                section = inner.trim();
                if section == "settings" || section.starts_with("settings.") {
                    out.has_settings = true;
                }
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            match section {
                "app" => match key {
                    "id" => out.id = parse_string(val),
                    "name" => out.name = parse_string(val),
                    "icon" => out.icon = parse_string(val),
                    "category" => out.category = parse_string(val),
                    "accepts" => out.accepts = parse_string_list(val),
                    "state_persistence" => out.state_persistence = parse_bool(val),
                    "single_instance" => out.single_instance = parse_bool(val),
                    "role" => out.is_widget = parse_string(val) == "widget",
                    _ => {}
                },
                "widget" => match key {
                    "slots" => out.slots = parse_string_list(val),
                    "size" => out.widget_size = parse_string(val),
                    _ => {}
                },
                _ => {}
            }
        }

        if out.id.is_empty() {
            return None;
        }
        if out.name.is_empty() {
            out.name = out.id.clone();
        }
        if out.is_widget && out.category == "Utilities" {
            out.category = String::from("Widgets");
        }
        Some(out)
    }

    /// The desktop's own file about an app in `/apps`: the same, and what to
    /// start, which a package has no say in.
    pub fn to_entry(&self, exec: &str) -> String {
        let mut out = String::from("[app]\n");
        push_kv_list(&mut out, "exec", &[String::from(exec)]);
        out.push_str(self.to_ini().trim_start_matches("[app]\n"));
        out
    }

    /// Serializes `DesktopMeta` back to canonical GiraffaDesktop `file.mf` INI text.
    pub fn to_ini(&self) -> String {
        let mut s = String::from("[app]\n");
        push_kv_str(&mut s, "id", &self.id);
        push_kv_str(&mut s, "name", if self.name.is_empty() { &self.id } else { &self.name });
        if !self.icon.is_empty() {
            push_kv_str(&mut s, "icon", &self.icon);
        }
        if !self.category.is_empty() {
            push_kv_str(&mut s, "category", &self.category);
        }
        if !self.accepts.is_empty() {
            push_kv_list(&mut s, "accepts", &self.accepts);
        }
        if self.state_persistence {
            s.push_str("state_persistence = true\n");
        }
        if self.single_instance {
            s.push_str("single_instance = true\n");
        }
        if self.is_widget {
            s.push_str("role = \"widget\"\n");
            if !self.slots.is_empty() || !self.widget_size.is_empty() {
                s.push_str("\n[widget]\n");
                if !self.slots.is_empty() {
                    push_kv_list(&mut s, "slots", &self.slots);
                }
                if !self.widget_size.is_empty() {
                    push_kv_str(&mut s, "size", &self.widget_size);
                }
            }
        }
        if self.has_settings {
            s.push_str("\n[settings]\n");
        }
        s
    }
}

/// The format has no way to write a quote inside a string.
fn push_quoted(out: &mut String, val: &str) {
    out.push('"');
    out.push_str(&val.replace('"', "'"));
    out.push('"');
}

fn push_kv_str(out: &mut String, key: &str, val: &str) {
    out.push_str(key);
    out.push_str(" = ");
    push_quoted(out, val);
    out.push('\n');
}

fn push_kv_list(out: &mut String, key: &str, items: &[String]) {
    out.push_str(key);
    out.push_str(" = [");
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        push_quoted(out, item);
    }
    out.push_str("]\n");
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (i, b) in line.bytes().enumerate() {
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if (b == b'#' || b == b';') && !in_quotes {
            return &line[..i];
        }
    }
    line
}

fn parse_string(val: &str) -> String {
    let t = val.trim();
    if let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        String::from(inner)
    } else {
        String::from(t)
    }
}

fn parse_bool(val: &str) -> bool {
    matches!(val.trim(), "true" | "1" | "yes")
}

fn parse_string_list(val: &str) -> Vec<String> {
    let t = val.trim();
    let Some(inner) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        if t.is_empty() {
            return Vec::new();
        }
        return alloc::vec![parse_string(t)];
    };
    inner
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(parse_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_app_and_widget_manifests() {
        let app_ini = r#"
# Filer desktop manifest
[app]
id = "giraffa-filer"
name = "Filer"
icon = "folder"
category = "System"
accepts = ["giraffa/fs.dir", "application/x-giraffa-project"]
state_persistence = true
single_instance = false

[settings]
title = "Filer"
"#;
        let app = DesktopMeta::parse(app_ini).unwrap();
        assert_eq!(app.id, "giraffa-filer");
        assert_eq!(app.name, "Filer");
        assert_eq!(app.category, "System");
        assert_eq!(app.accepts, alloc::vec!["giraffa/fs.dir", "application/x-giraffa-project"]);
        assert!(app.state_persistence);
        assert!(!app.is_widget);
        assert!(app.has_settings);

        let rt = DesktopMeta::parse(&app.to_ini()).unwrap();
        assert_eq!(rt.id, app.id);
        assert_eq!(rt.accepts, app.accepts);
        assert!(rt.has_settings);

        let entry = app.to_entry("/apps/a/bin/\"a");
        assert!(entry.starts_with("[app]\nexec = [\"/apps/a/bin/'a\"]\nid = \"giraffa-filer\"\n"), "{entry}");
        assert_eq!(DesktopMeta::parse(&entry), Some(rt));

        let widget_ini = r#"
[app]
id = "giraffa-clock"
name = "Clock"
role = "widget"

[widget]
slots = ["rail", "desktop"]
size = "small"
"#;
        let w = DesktopMeta::parse(widget_ini).unwrap();
        assert!(w.is_widget);
        assert_eq!(w.category, "Widgets");
        assert_eq!(w.slots, alloc::vec!["rail", "desktop"]);
        assert_eq!(w.widget_size, "small");
        assert!(!w.has_settings);
    }
}
