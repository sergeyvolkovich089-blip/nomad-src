# Themes

A theme is a folder with a `theme.conf`: colours, sizes, and a few words about
style. The engine (`shared/config`, `theme_engine.hxx`) does the rest: what a
theme does not say is inherited or counted, so three colours are enough.

```ini
[theme]
title = "Night Train"
inherits = "material-dark"   # everything below only changes what differs
scheme = "dark"              # light | dark; from card_bg when absent
pair = "material-light"      # its partner in the other scheme

[palette]                    # names of your own
metal = "#2A2D32"

[colors]
card_bg = "@metal"
shell_bg = "darken(@metal, 34%)"
accent = "#4C9DFF"
```

## Where they lie

| Folder | Whose | What counts |
|---|---|---|
| `themes/` of the desktop | the system's | everything |
| `<state>/themes/<id>/` | the user's own | everything |
| `/apps/.themes/<id>/` | installed with npkg | `theme.conf` only: a package brings colours and sizes, never a style sheet |

Of two themes with one id, the one of the upper row counts.

## Colours

`"#RGB"`, `"#RRGGBB"`, `"#RRGGBBAA"`, `"@name"` (from `[palette]`, then from
`[colors]`), and these, one in another as deep as needed:

| | |
|---|---|
| `mix(A, B, 20%)` | A with a fifth of B |
| `lighten(A, 8%)`, `darken(A, 8%)` | towards white, towards black |
| `alpha(A, 50%)` | see-through, for `[glass]` |
| `hue(A, 40)` | the same strength, 40 degrees round the circle |
| `on(A)` | the ink for a ground of A |
| `readable(A, B)` | A, moved only as far as reading it on B asks |

What cannot be understood counts as not said.

## Sections

| Section | Keys |
|---|---|
| `[colors]` | `accent`, `card_bg` (a window), `shell_bg` (the panel), `canvas_bg` (the desk), `surface_low_bg` (sunk), `fg`, `muted_fg`, `border`, `btn_close_bg` / `btn_minimize_bg` / `btn_maximize_bg` and their `_fg`; also `surface`, `surface_sunk`, `surface_elevated`, `surface_hover`, `surface_active`, `line`, `line_strong` |
| `[states]` | `ok`, `warn`, `danger`, `info` and their `_text` |
| `[style]` | `header`: `flow` (the title bar runs into the window) or `bar`; `buttons_style`: `flat`, `dots`, `aqua`; `glossy_chrome` |
| `[metrics]` | `header_height`, `window_radius`, `card_radius`, `control_radius`, `badge_radius`, `inner_corner_radius`, `density`: `compact`, `normal`, `roomy` |
| `[shadow]` | of a window: `blur`, `drop` (px), `strength` (percent) |
| `[type]` | `size` (px, 10 to 18), `font`, `mono` |
| `[glass]` | `shell`, `sheet`, `pop`: tints over the blurred wallpaper; `wall1`..`wall4`: the gradient when there is none. With `shell` the theme is made of glass |
| `[app.default]`, `[app.<id>]` | `primary_bg`, `secondary_bg`, `slash_bg`, and the `_fg` of the first two |
| `[role.<name>]` | the same; an app without a section gets one of them by its id. Without any, six are made from the accent |

A theme that names any `[app.*]` replaces the inherited set as a whole, and so
with `[role.*]`.

## What the user changes

Settings, Appearance, writes `[appearance]` into `<state>/settings/shell.conf`:
`accent`, `scheme` (`theme`, `light`, `dark`, `auto` by the clock with
`dark_from` and `light_from`), `text_size`, `density`, `corners`, `header`,
`transparency`. They lie over any theme.

## In an app's style sheet

`base/kit.css` and the variables `--giraffa-*` are in every document. To look
right under any theme:

- leave the page to `--giraffa-page`; cards take `--giraffa-surface-elevated`.
  Under a flowing title bar the page is see-through, and the window's own
  ground goes on from the title down;
- a column at the side is `class="g-side"` (or `background: var(--giraffa-side)`);
- text takes `--giraffa-text-tiny|small|body|large|title|display`, distances
  `--giraffa-space-1..6`, `--giraffa-pad-x|y`, `--giraffa-row-y`.
