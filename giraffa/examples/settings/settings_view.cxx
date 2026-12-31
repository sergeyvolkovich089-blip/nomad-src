#include "settings_view.hxx"

#include <algorithm>
#include <charconv>
#include <sstream>

namespace giraffa::settings {
namespace {

using config::SettingField;
using config::SettingFieldKind;

using ui::escape_html;

/// "same_app" -> "Same app".
std::string pretty_choice(std::string_view v) {
  std::string out(v);
  std::replace(out.begin(), out.end(), '_', ' ');
  if (!out.empty() && out[0] >= 'a' && out[0] <= 'z') out[0] = static_cast<char>(out[0] - 32);
  return out;
}

std::optional<std::size_t> parse_index(std::string_view s) {
  std::size_t v = 0;
  const auto *end = s.data() + s.size();
  const auto r = std::from_chars(s.data(), end, v);
  if (r.ec != std::errc{} || r.ptr != end || s.empty()) return std::nullopt;
  return v;
}

std::int64_t to_int(std::string_view s, std::int64_t fallback) {
  std::int64_t v = 0;
  const auto r = std::from_chars(s.data(), s.data() + s.size(), v);
  return r.ec == std::errc{} ? v : fallback;
}

std::size_t class_rank(const config::SettingsPage &p) {
  const auto cls = config::settings_class_of(p.category);
  const auto &all = config::settings_classes();
  return static_cast<std::size_t>(std::find(all.begin(), all.end(), cls) - all.begin());
}

PageStore *current(SettingsModel &m, const ViewState &st) {
  return st.page < m.pages.size() ? &m.pages[st.page] : nullptr;
}

Command change(SettingsModel &m, ViewState &st, const SettingField &f, std::string_view v) {
  PageStore *ps = current(m, st);
  if (ps == nullptr || !config::set_field_value(ps->doc, f, v)) {
    st.note = "Invalid value for " + f.label;
    return {CommandKind::Redraw, st.page};
  }
  st.note = f.restart_required ? f.label + " saved; applies after the session restarts"
                               : std::string();
  return {CommandKind::Save, st.page};
}

constexpr std::string_view kCss = R"(
.set-row.tall { flex-direction: column; align-items: stretch; gap: 10px; }
.set-cards { display: flex; flex-direction: row; flex-wrap: wrap; gap: 12px; }
.set-card { display: flex; flex-direction: column; gap: 5px; padding: 4px; border: 2px solid transparent; border-radius: var(--giraffa-radius-card, 6px); }
.set-card:hover { background: var(--giraffa-surface-hover); }
.set-card.active { border-color: var(--giraffa-accent); }
.set-card-name { font-size: var(--giraffa-text-small, 11px); color: var(--giraffa-fg); text-align: center; }
.set-pic { display: flex; flex-direction: column; width: 112px; height: 68px; padding: 11px 12px 0 26px; border-radius: 5px; border: 1px solid var(--giraffa-border); }
.set-pic-win { display: flex; flex-direction: column; gap: 5px; height: 56px; padding: 7px 8px 0 8px; border-radius: 5px 5px 0 0; }
.set-pic-line { height: 3px; border-radius: 2px; opacity: 0.75; }
.set-pic-btn { width: 22px; height: 8px; border-radius: 3px; }
.set-list { display: flex; flex-direction: column; gap: 6px; flex-grow: 1; }
.set-item { display: flex; flex-direction: row; align-items: center; gap: 10px; padding: 5px 6px 5px 10px; background: var(--giraffa-surface-low); border-radius: var(--giraffa-radius-control, 5px); }
.set-item-name { flex-grow: 1; font-size: var(--giraffa-text-body, 12.5px); color: var(--giraffa-fg); }
.set-item-n { font-size: var(--giraffa-text-small, 11px); color: var(--giraffa-muted); width: 12px; }
.set-dot { width: 22px; height: 22px; border-radius: 11px; border: 2px solid transparent; }
.set-dot-ring { padding: 2px; border-radius: 15px; border: 2px solid transparent; }
.set-dot-ring:hover { border-color: var(--giraffa-border-strong); }
.set-dot-ring.active { border-color: var(--giraffa-fg); }
.set-dot.none { border: 2px dashed var(--giraffa-muted); }
.g-app.set-root { flex-direction: row; height: 100%; }
.set-side { display: flex; flex-direction: column; flex-shrink: 0; width: 196px; padding: 14px 10px; gap: 2px; background: var(--giraffa-side); border-right: 1px solid var(--giraffa-side-line); }
.set-class { font-size: var(--giraffa-text-tiny, 10px); font-weight: 700; letter-spacing: 1px; color: var(--giraffa-muted); padding: 12px 10px 4px 10px; }
.set-nav { font-size: var(--giraffa-text-body, 12.5px); color: var(--giraffa-fg); padding: 6px 10px; border-radius: var(--giraffa-radius-control, 5px); }
.set-nav:hover { background: var(--giraffa-surface-hover); }
.set-nav.active { background: var(--giraffa-surface-active); color: var(--giraffa-fg); font-weight: 700; }
.set-main { display: flex; flex-direction: column; flex-grow: 1; padding: 22px 28px; gap: 16px; }
.set-title { font-size: var(--giraffa-text-title, 20px); font-weight: 700; color: var(--giraffa-fg); }
.set-desc { font-size: var(--giraffa-text-body, 12px); color: var(--giraffa-muted); margin-top: 4px; }
.set-group { display: flex; flex-direction: column; background: var(--giraffa-surface-elevated); border: 1px solid var(--giraffa-border); border-radius: var(--giraffa-radius-card, 6px); }
.set-row { display: flex; flex-direction: row; align-items: center; gap: 16px; padding: var(--giraffa-row-y, 11px) 14px; border-bottom: 1px solid var(--giraffa-border); }
.set-row.last { border-bottom: none; }
.set-text { display: flex; flex-direction: column; flex-grow: 1; gap: 3px; }
.set-label { font-size: var(--giraffa-text-body, 13px); color: var(--giraffa-fg); }
.set-hint { font-size: var(--giraffa-text-small, 11px); color: var(--giraffa-muted); }
.set-badge { font-size: var(--giraffa-text-tiny, 10px); color: var(--giraffa-muted); border: 1px solid var(--giraffa-border); border-radius: var(--giraffa-radius-badge, 3px); padding: 0 5px; margin-left: 6px; }
.set-ctl { display: flex; flex-direction: row; align-items: center; gap: 6px; }
.set-switch { width: 34px; height: 18px; border-radius: 9px; background: var(--giraffa-border-strong); display: flex; flex-direction: row; align-items: center; padding: 2px; }
.set-switch.on { background: var(--giraffa-win-primary); justify-content: flex-end; }
.set-knob { width: 14px; height: 14px; border-radius: 7px; background: var(--giraffa-fg); }
.set-switch.on .set-knob { background: var(--giraffa-on-win-primary); }
.set-seg { display: flex; flex-direction: row; flex-wrap: wrap; gap: 2px; padding: 2px; background: var(--giraffa-surface-low); border: 1px solid var(--giraffa-border); border-radius: var(--giraffa-radius-control, 5px); }
.set-seg-item { font-size: var(--giraffa-text-body, 12px); color: var(--giraffa-muted); padding: 3px 10px; border-radius: var(--giraffa-radius-badge, 3px); }
.set-seg-item:hover { color: var(--giraffa-fg); }
.set-seg-item.active { background: var(--giraffa-surface-elevated); color: var(--giraffa-fg); font-weight: 700; }
.set-dd-wrap { display: flex; flex-direction: column; min-width: 190px; }
.set-dd { display: flex; flex-direction: row; justify-content: space-between; align-items: center; gap: 10px; font-size: var(--giraffa-text-body, 12px); padding: 5px 9px; color: var(--giraffa-fg); background: var(--giraffa-surface); border: 1px solid var(--giraffa-border); border-radius: var(--giraffa-radius-control, 5px); }
.set-dd:hover { border-color: var(--giraffa-border-strong); }
.set-dd.open { border-color: var(--giraffa-win-primary); }
.set-dd-arrow { color: var(--giraffa-muted); font-size: var(--giraffa-text-tiny, 10px); }
.set-dd-list { display: flex; flex-direction: column; margin-top: 4px; padding: 3px; background: var(--giraffa-surface-elevated); border: 1px solid var(--giraffa-border); border-radius: var(--giraffa-radius-control, 5px); }
.set-dd-item { font-size: var(--giraffa-text-body, 12px); color: var(--giraffa-fg); padding: 5px 8px; border-radius: var(--giraffa-radius-badge, 3px); }
.set-dd-item:hover { background: var(--giraffa-surface-hover); }
.set-dd-item.active { background: var(--giraffa-win-tint); font-weight: 700; }
.set-num { font-family: var(--giraffa-font-mono, monospace); font-size: var(--giraffa-text-body, 12px); min-width: 26px; text-align: center; color: var(--giraffa-fg); }
.set-note { font-size: var(--giraffa-text-small, 11.5px); color: var(--giraffa-muted); }
.set-note.bad { color: var(--giraffa-danger-text); }
.set-value { font-size: var(--giraffa-text-body, 12px); color: var(--giraffa-muted); }
.set-fields { display: flex; flex-direction: column; gap: 6px; }
.set-user { display: flex; flex-direction: row; align-items: center; gap: 12px; padding: 10px 14px; border-bottom: 1px solid var(--giraffa-border); }
.set-user.last { border-bottom: 0; }
.set-user.opens:hover { background: var(--giraffa-surface-hover); }
.set-face { width: 34px; height: 34px; border-radius: 17px; font-size: 15px; line-height: 34px; text-align: center; font-weight: 700; background: var(--giraffa-win-primary); color: var(--giraffa-on-win-primary); }
.set-face.off { background: var(--giraffa-surface-active); color: var(--giraffa-muted); }
.set-ask { display: flex; flex-direction: column; gap: 10px; padding: 18px; }
.set-ask-title { font-size: 15px; font-weight: 700; color: var(--giraffa-fg); }
.set-keys { display: flex; flex-direction: row; align-items: center; gap: 6px; font-size: var(--giraffa-text-body, 12px); color: var(--giraffa-muted); }
.set-key { padding: 4px 9px; border-radius: 5px; border: 1px solid var(--giraffa-border-strong); background: var(--giraffa-surface-elevated); color: var(--giraffa-fg); font-weight: 700; }
.set-actions { display: flex; flex-direction: row; gap: 8px; }
.set-empty { font-size: var(--giraffa-text-body, 12px); color: var(--giraffa-muted); padding: 18px 14px; }
)";

/// Drawn, not written: not every font has such a sign.
std::string_view chevron(bool up) {
  return up ? R"(<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10" viewBox="0 0 24 24"><path d="M5 16l7-8 7 8" fill="none" stroke="currentColor" stroke-width="3"/></svg>)"
            : R"(<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10" viewBox="0 0 24 24"><path d="M5 8l7 8 7-8" fill="none" stroke="currentColor" stroke-width="3"/></svg>)";
}

void emit_control(std::ostringstream &h, const PageStore &ps, const ViewState &st,
                  std::size_t i) {
  const SettingField &f = ps.page.fields[i];
  const std::string v = value_of(ps, f);
  const std::string id = "f" + std::to_string(i);
  switch (f.kind) {
  case SettingFieldKind::Bool:
    h << "<div id=\"" << id << "-toggle\" class=\"set-switch" << (v == "true" ? " on" : "")
      << "\"><div class=\"set-knob\"></div></div>";
    break;
  case SettingFieldKind::Color: {
    const auto dot = [&](const std::string &tail, const std::string &color, bool active) {
      h << "<div id=\"" << id << tail << "\" class=\"set-dot-ring" << (active ? " active" : "")
        << "\"><div class=\"set-dot" << (color.empty() ? " none\"" : "\" style=\"background:" + color + "\"")
        << "></div></div>";
    };
    dot("-none", "", v.empty());
    bool listed = v.empty();
    for (std::size_t k = 0; k < f.choices.size(); ++k) {
      dot("-opt-" + std::to_string(k), f.choices[k], f.choices[k] == v);
      listed = listed || f.choices[k] == v;
    }
    if (!listed) dot("-own", v, true);
    break;
  }
  case SettingFieldKind::Choice:
    if (f.choice_pictures.size() == f.choices.size() && !f.choices.empty()) {
      h << "<div class=\"set-cards\">";
      for (std::size_t k = 0; k < f.choices.size(); ++k) {
        const auto &[desk, window, ink, accent] = f.choice_pictures[k];
        h << "<div id=\"" << id << "-opt-" << k << "\" class=\"set-card" << (f.choices[k] == v ? " active" : "")
          << "\"><div class=\"set-pic\" style=\"background:" << desk << "\"><div class=\"set-pic-win\" style=\"background:"
          << window << "\"><div class=\"set-pic-line\" style=\"width:44px;background:" << ink
          << "\"></div><div class=\"set-pic-line\" style=\"width:30px;background:" << ink
          << "\"></div><div class=\"set-pic-btn\" style=\"background:" << accent
          << "\"></div></div></div><div class=\"set-card-name\">"
          << escape_html(k < f.choice_labels.size() ? f.choice_labels[k] : f.choices[k]) << "</div></div>";
      }
      h << "</div>";
      break;
    }
    if (uses_dropdown(f)) {
      auto label_of = [&](std::size_t k) {
        return k < f.choice_labels.size() ? f.choice_labels[k] : pretty_choice(f.choices[k]);
      };
      std::string current = v;
      for (std::size_t k = 0; k < f.choices.size(); ++k) {
        if (f.choices[k] == v) current = label_of(k);
      }
      const bool open = st.open_choice == i;
      h << "<div class=\"set-dd-wrap\"><div id=\"" << id << "-dd\" class=\"set-dd"
        << (open ? " open" : "") << "\"><span>" << escape_html(current)
        << "</span><span class=\"set-dd-arrow\">" << chevron(open)
        << "</span></div>";
      if (open) {
        h << "<div class=\"set-dd-list\">";
        for (std::size_t k = 0; k < f.choices.size(); ++k) {
          h << "<div id=\"" << id << "-opt-" << k << "\" class=\"set-dd-item"
            << (f.choices[k] == v ? " active" : "") << "\">" << escape_html(label_of(k))
            << "</div>";
        }
        h << "</div>";
      }
      h << "</div>";
      break;
    }
    h << "<div class=\"set-seg\">";
    for (std::size_t k = 0; k < f.choices.size(); ++k) {
      const std::string label =
          k < f.choice_labels.size() ? f.choice_labels[k] : pretty_choice(f.choices[k]);
      h << "<div id=\"" << id << "-opt-" << k << "\" class=\"set-seg-item"
        << (f.choices[k] == v ? " active" : "") << "\">" << escape_html(label) << "</div>";
    }
    h << "</div>";
    break;
  case SettingFieldKind::List: {
    const auto items = config::list_items(v);
    const auto label_of = [&](const std::string &item) {
      const auto at = static_cast<std::size_t>(std::find(f.choices.begin(), f.choices.end(), item) - f.choices.begin());
      return at < f.choice_labels.size() ? f.choice_labels[at] : item;
    };
    h << "<div class=\"set-list\">";
    for (std::size_t k = 0; k < items.size(); ++k) {
      h << "<div class=\"set-item\"><span class=\"set-item-n\">" << k + 1 << "</span><span class=\"set-item-name\">"
        << escape_html(label_of(items[k])) << "</span>";
      if (k > 0) h << "<div id=\"" << id << "-up-" << k << "\" class=\"g-btn g-btn-sm g-btn-ghost\">Move up</div>";
      if (items.size() > 1) h << "<div id=\"" << id << "-del-" << k << "\" class=\"g-btn g-btn-sm g-btn-ghost\">Remove</div>";
      h << "</div>";
    }
    const bool open = st.open_choice == i;
    h << "<div class=\"set-dd-wrap\"><div id=\"" << id << "-dd\" class=\"set-dd" << (open ? " open" : "")
      << "\"><span>Add...</span><span class=\"set-dd-arrow\">" << chevron(open) << "</span></div>";
    if (open) {
      h << "<div class=\"set-dd-list\">";
      for (std::size_t k = 0; k < f.choices.size(); ++k) {
        if (std::find(items.begin(), items.end(), f.choices[k]) != items.end()) continue;
        h << "<div id=\"" << id << "-opt-" << k << "\" class=\"set-dd-item\">"
          << escape_html(label_of(f.choices[k])) << "</div>";
      }
      h << "</div>";
    }
    h << "</div></div>";
    break;
  }
  case SettingFieldKind::Int:
    h << "<div id=\"" << id << "-dec\" class=\"g-btn g-btn-sm\">-</div><span class=\"set-num\">"
      << escape_html(v) << "</span><div id=\"" << id << "-inc\" class=\"g-btn g-btn-sm\">+</div>";
    break;
  case SettingFieldKind::String:
    if (st.editing == i) {
      h << st.edit.html(id + "-edit", true) << "<div id=\"edit-save\" class=\"g-btn g-btn-sm g-btn-primary\">Save</div>"
        << "<div id=\"edit-cancel\" class=\"g-btn g-btn-sm g-btn-ghost\">Cancel</div>";
    } else {
      ui::TextField shown({.placeholder = "Not set"});
      shown.set_text(v);
      h << shown.html(id + "-edit", false);
      if (!f.picker.empty()) {
        h << "<div id=\"" << id << "-pick\" class=\"g-btn g-btn-sm\">Choose...</div>";
      }
    }
    break;
  }
}

} // namespace

bool uses_dropdown(const SettingField &f) {
  if (!f.choice_pictures.empty()) return false;
  if (f.choices.size() > 4) return true;
  std::size_t total = 0;
  for (std::size_t k = 0; k < f.choices.size(); ++k) {
    total += k < f.choice_labels.size() ? f.choice_labels[k].size() : f.choices[k].size();
  }
  return total > 32;
}

bool is_visible(const PageStore &store, const SettingField &f) {
  if (f.show_if_key.empty()) return true;
  for (const auto &other : store.page.fields) {
    if (other.section == f.section && other.key == f.show_if_key) {
      return value_of(store, other) == f.show_if_value;
    }
  }
  return true;
}

void load_page(PageStore &store, const config::ConfigDocument &disk) {
  if (store.page.owner_app_id.empty()) {
    store.doc = {};
    for (const auto &f : store.page.fields) {
      if (const auto v = disk.get_string(f.section, f.key)) {
        (void)config::set_field_value(store.doc, f, *v);
      }
    }
  } else {
    store.doc = disk;
  }
  store.loaded = store.doc;
}

config::ConfigDocument with_changes(const PageStore &store, config::ConfigDocument disk) {
  for (const auto &f : store.page.fields) {
    const auto now = store.doc.get_string(f.section, f.key);
    if (now && now != store.loaded.get_string(f.section, f.key)) {
      (void)config::set_field_value(disk, f, *now);
    }
  }
  return disk;
}

std::string value_of(const PageStore &store, const SettingField &f) {
  if (store.doc.has(f.section, f.key)) return config::field_value(store.doc, f);
  return config::field_value(store.base, f);
}

std::vector<std::size_t> sidebar_order(const SettingsModel &model) {
  std::vector<std::size_t> order(model.pages.size());
  for (std::size_t i = 0; i < order.size(); ++i) order[i] = i;
  std::stable_sort(order.begin(), order.end(), [&](std::size_t a, std::size_t b) {
    const auto &pa = model.pages[a].page;
    const auto &pb = model.pages[b].page;
    const auto ra = class_rank(pa), rb = class_rank(pb);
    if (ra != rb) return ra < rb;
    const bool sa = pa.owner_app_id.empty(), sb = pb.owner_app_id.empty();
    if (sa != sb) return sa; // the shell's own pages first
    if (sa) return false;    // keep the shell's declared order
    return pa.title < pb.title;
  });
  return order;
}

std::string_view settings_css() { return kCss; }

std::string build_settings_html(const SettingsModel &model, const ViewState &st) {
  std::ostringstream h;
  h << "<!DOCTYPE html><html><body><div id=\"settings-root\" class=\"g-app set-root\">";

  // Sidebar: task classes, each with its pages.
  h << "<div class=\"set-side\">";
  std::string_view open_class;
  for (const auto i : sidebar_order(model)) {
    const auto &p = model.pages[i].page;
    const auto cls = config::settings_class_of(p.category);
    if (cls != open_class) {
      std::string upper(cls);
      for (char &c : upper) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 32);
      }
      h << "<div class=\"set-class\">" << escape_html(upper) << "</div>";
      open_class = cls;
    }
    h << "<div id=\"nav-" << i << "\" class=\"set-nav" << (i == st.page ? " active" : "")
      << "\">" << escape_html(p.title) << "</div>";
  }
  h << "</div>";

  // Page.
  h << "<div class=\"set-main\">";
  if (st.page < model.pages.size()) {
    const auto &ps = model.pages[st.page];
    h << "<div><div class=\"set-title\">" << escape_html(ps.page.title) << "</div>";
    if (!ps.page.description.empty()) {
      h << "<div class=\"set-desc\">" << escape_html(ps.page.description) << "</div>";
    }
    h << "</div>";
    if (ps.live) {
      h << ps.live->html() << "</div></div></body></html>";
      return h.str();
    }
    h << "<div class=\"set-group\">";
    if (ps.page.fields.empty()) {
      h << "<div class=\"set-empty\">This page has no settings.</div>";
    }
    std::size_t last_visible = 0;
    for (std::size_t i = 0; i < ps.page.fields.size(); ++i) {
      if (is_visible(ps, ps.page.fields[i])) last_visible = i;
    }
    for (std::size_t i = 0; i < ps.page.fields.size(); ++i) {
      const auto &f = ps.page.fields[i];
      if (!is_visible(ps, f)) continue;
      h << "<div class=\"set-row" << (i == last_visible ? " last" : "") << (f.choice_pictures.empty() && f.kind != SettingFieldKind::List ? "" : " tall")
        << "\"><div class=\"set-text\"><div class=\"set-label\">" << escape_html(f.label);
      if (f.restart_required) h << "<span class=\"set-badge\">After restart</span>";
      h << "</div>";
      if (!f.description.empty()) {
        h << "<div class=\"set-hint\">" << escape_html(f.description) << "</div>";
      }
      h << "</div><div class=\"set-ctl\">";
      emit_control(h, ps, st, i);
      h << "</div></div>";
    }
    h << "</div>";
  } else {
    h << "<div class=\"set-empty\">No settings pages.</div>";
  }
  if (!st.note.empty()) {
    h << "<div class=\"set-note\">" << escape_html(st.note) << "</div>";
  }
  h << "</div></div></body></html>";
  return h.str();
}

Command handle_click_inner(SettingsModel &model, ViewState &st, std::string_view tid);

Command handle_click(SettingsModel &model, ViewState &st, std::string_view tid) {
  // An open drop-down closes on any click; its own options still apply.
  const auto was_open = st.open_choice;
  st.open_choice.reset();
  if (was_open) {
    const std::string own = "f" + std::to_string(*was_open) + "-";
    if (tid == own + "dd") return {CommandKind::Redraw, st.page}; // toggle closed
    const Command c = handle_click_inner(model, st, tid);
    return c.kind == CommandKind::None ? Command{CommandKind::Redraw, st.page} : c;
  }
  return handle_click_inner(model, st, tid);
}

Command handle_click_inner(SettingsModel &model, ViewState &st, std::string_view tid) {
  if (tid.starts_with("nav-")) {
    if (const auto i = parse_index(tid.substr(4)); i && *i < model.pages.size()) {
      st.page = *i;
      st.editing.reset();
      st.open_choice.reset();
      st.note.clear();
      return {CommandKind::Redraw, st.page};
    }
    return {};
  }
  if (tid == "edit-save") return handle_key(model, st, Key::Enter);
  if (tid == "edit-cancel") return handle_key(model, st, Key::Escape);

  PageStore *ps = current(model, st);
  if (ps != nullptr && ps->live) return ps->live->click(tid) ? Command{CommandKind::Redraw, st.page} : Command{};
  if (ps == nullptr || !tid.starts_with("f")) return {};
  const auto dash = tid.find('-');
  const auto idx = parse_index(tid.substr(1, dash == std::string_view::npos ? 0 : dash - 1));
  if (!idx || *idx >= ps->page.fields.size()) return {};
  const SettingField &f = ps->page.fields[*idx];
  if (!is_visible(*ps, f)) return {}; // hidden rows cannot be clicked
  const std::string_view verb = tid.substr(dash + 1);
  const std::string v = value_of(*ps, f);

  if (verb == "toggle" && f.kind == SettingFieldKind::Bool) {
    st.editing.reset();
    return change(model, st, f, v == "true" ? "false" : "true");
  }
  if (f.kind == SettingFieldKind::List && !verb.starts_with("dd")) {
    st.editing.reset();
    auto items = config::list_items(v);
    const auto k = parse_index(verb.substr(verb.find_last_of('-') + 1));
    if (!k) return {};
    if (verb.starts_with("opt-") && *k < f.choices.size()) {
      items.push_back(f.choices[*k]);
    } else if (verb.starts_with("del-") && *k < items.size() && items.size() > 1) {
      items.erase(items.begin() + static_cast<std::ptrdiff_t>(*k));
    } else if (verb.starts_with("up-") && *k > 0 && *k < items.size()) {
      std::swap(items[*k - 1], items[*k]);
    } else {
      return {};
    }
    std::string joined;
    for (const auto &item : items) joined += (joined.empty() ? "" : ",") + item;
    return change(model, st, f, joined);
  }
  if (verb == "dd" && (f.kind == SettingFieldKind::Choice || f.kind == SettingFieldKind::List)) {
    st.open_choice = *idx;
    st.editing.reset();
    return {CommandKind::Redraw, st.page};
  }
  if (verb == "none" && f.kind == SettingFieldKind::Color) {
    st.editing.reset();
    return v.empty() ? Command{} : change(model, st, f, "");
  }
  if (verb.starts_with("opt-") && (f.kind == SettingFieldKind::Choice || f.kind == SettingFieldKind::Color)) {
    st.editing.reset();
    const auto k = parse_index(verb.substr(4));
    if (!k || *k >= f.choices.size()) return {};
    if (f.choices[*k] == v) return {};
    return change(model, st, f, f.choices[*k]);
  }
  if ((verb == "inc" || verb == "dec") && f.kind == SettingFieldKind::Int) {
    st.editing.reset();
    const auto cur = to_int(v, f.min_val);
    const auto next = std::clamp(cur + (verb == "inc" ? f.step : -f.step), f.min_val, f.max_val);
    if (next == cur) return {};
    return change(model, st, f, std::to_string(next));
  }
  if (verb == "pick" && f.kind == SettingFieldKind::String && !f.picker.empty()) {
    st.editing.reset();
    return {CommandKind::Pick, st.page, *idx};
  }
  if (verb == "edit" && f.kind == SettingFieldKind::String) {
    if (st.editing == *idx) return {}; // keep what is being typed
    st.editing = *idx;
    st.edit.set_text(v);
    return {CommandKind::Redraw, st.page};
  }
  return {};
}

Command handle_key(SettingsModel &model, ViewState &st, Key key) {
  if (st.open_choice && key == Key::Escape) {
    st.open_choice.reset();
    return {CommandKind::Redraw, st.page};
  }
  if (st.editing) {
    PageStore *ps = current(model, st);
    switch (key) {
    case Key::Escape:
      st.editing.reset();
      return {CommandKind::Redraw, st.page};
    case Key::Enter: {
      const std::size_t i = *st.editing;
      st.editing.reset();
      if (ps == nullptr || i >= ps->page.fields.size()) return {CommandKind::Redraw, st.page};
      const SettingField f = ps->page.fields[i];
      if (st.edit.text() == value_of(*ps, f)) return {CommandKind::Redraw, st.page};
      return change(model, st, f, st.edit.text());
    }
    default:
      return st.edit.key(key) ? Command{CommandKind::Redraw, st.page} : Command{};
    }
  }
  if (PageStore *ps = current(model, st); ps != nullptr && ps->live && ps->live->key(key)) {
    return {CommandKind::Redraw, st.page};
  }
  if (key != Key::Up && key != Key::Down) return {};
  const auto order = sidebar_order(model);
  const auto it = std::find(order.begin(), order.end(), st.page);
  if (it == order.end()) {
    if (order.empty()) return {};
    st.page = order.front();
  } else if (key == Key::Up) {
    if (it == order.begin()) return {};
    st.page = *(it - 1);
  } else {
    if (it + 1 == order.end()) return {};
    st.page = *(it + 1);
  }
  st.note.clear();
  return {CommandKind::Redraw, st.page};
}

Command handle_text(SettingsModel &model, ViewState &st, std::string_view utf8) {
  PageStore *ps = current(model, st);
  const bool typed = ps != nullptr && ps->live ? ps->live->type(utf8) : st.editing && st.edit.type(utf8);
  return typed ? Command{CommandKind::Redraw, st.page} : Command{};
}

Command apply_picked(SettingsModel &model, ViewState &st, std::size_t page, std::size_t field,
                     std::string_view uri) {
  if (page >= model.pages.size() || field >= model.pages[page].page.fields.size() ||
      !uri.starts_with("file://")) {
    return {}; // cancelled (or not a local file)
  }
  const SettingField f = model.pages[page].page.fields[field];
  std::string path(uri.substr(7));
  if (!config::set_field_value(model.pages[page].doc, f, path)) {
    st.note = "Invalid value for " + f.label;
    return {CommandKind::Redraw, page};
  }
  st.note.clear();
  return {CommandKind::Save, page, field};
}

std::string notify_uri_for(const PageStore &store) {
  if (store.page.owner_app_id.empty()) return "shell://settings/reload";
  return "shell://settings/changed/" + store.page.owner_app_id;
}

std::vector<config::SettingsPage>
collect_app_pages(const std::vector<apps::AppManifest> &apps,
                  const std::vector<std::pair<std::string, std::string>> &sidecars) {
  std::vector<config::SettingsPage> out;
  auto owned = [](const apps::AppManifest &a) {
    return !config::settings_store_path("", a.id).empty(); // valid, not the shell's
  };
  for (const auto &a : apps) {
    if (a.settings && owned(a)) {
      out.push_back(*a.settings);
      out.back().owner_app_id = a.id;
    }
  }
  for (const auto &[stem, text] : sidecars) {
    const auto app = std::find_if(apps.begin(), apps.end(),
                                  [&](const apps::AppManifest &a) { return a.id == stem; });
    if (app == apps.end() || !owned(*app) ||
        std::any_of(out.begin(), out.end(),
                    [&](const config::SettingsPage &p) { return p.id == stem; })) {
      continue;
    }
    config::SettingsPage page;
    if (config::parse_settings_schema_text(text, stem, "", page) && page.id == stem) {
      page.owner_app_id = stem;
      out.push_back(std::move(page));
    }
  }
  return out;
}

} // namespace giraffa::settings
