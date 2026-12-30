// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Recessed `.field` card containers (`k.c.bg_base` / `ext.surface_well`), `92 pt` labeled
//! inspector rows (`FieldRow`), and wrapping metadata tag chips (`tag_chips_row`).

use cipharx_core::strength::StrengthScore;
use cipharx_theme::{CipharxExt, Kit, metrics};
use rune::{El, TextCase, TextStyle, Tx, col, el, row, text};
use rune_kit_core::{Button, ButtonVariant, ControlSize};

/// Default vertical gap between rows inside a [`FieldCard`].
const FIELD_CARD_DEFAULT_GAP: f32 = 8.0;

/// Corner radius of a [`FieldCard`] (matches mockup `.field`).
const FIELD_CARD_RADIUS: f32 = 10.0;

/// Label typography inside [`FieldRow`] (`11.5 pt` Inter regular, `15 pt` line height).
const FIELD_ROW_LABEL_STYLE: TextStyle = TextStyle::new(11.5, 400.0).lh(15.0);

/// Builder for a recessed `.field` card container (`--bg` fill inside `--surf` detail/secondary
/// panes, `1 pt` `k.c.border_muted`, `10 pt` radius, `10x12 pt` padding).
pub struct FieldCard {
    key: String,
    title: Option<String>,
    gap: f32,
    children: Vec<El>,
    well: bool,
}

impl FieldCard {
    /// Start a new [`FieldCard`] with a stable Rune element `key`.
    #[must_use]
    #[inline]
    pub fn new(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            title: None,
            gap: FIELD_CARD_DEFAULT_GAP,
            children: Vec::new(),
            well: false,
        }
    }

    /// Add an optional quiet uppercase section header at the top of the card.
    #[must_use]
    #[inline]
    pub fn title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Override the vertical gap between children (defaults to `8.0 pt`).
    #[must_use]
    pub fn gap(mut self, points: f32) -> Self {
        self.gap = points;
        self
    }

    /// Append a single child element inside the card.
    #[must_use]
    pub fn child(mut self, child: El) -> Self {
        self.children.push(child);
        self
    }

    /// Append multiple child elements inside the card.
    #[must_use]
    pub fn children(mut self, children: impl IntoIterator<Item = El>) -> Self {
        self.children.extend(children);
        self
    }

    /// Switch fill from `k.c.bg_base` to `ext.surface_well` (for TOTP & generator preview wells).
    #[must_use]
    pub fn well(mut self) -> Self {
        self.well = true;
        self
    }

    /// Consume the builder and produce a Rune [`El`].
    #[must_use]
    pub fn build(self, k: &Kit, ext: &CipharxExt) -> El {
        let fill = if self.well {
            ext.surface_well
        } else {
            k.c.bg_base
        };
        let border = if k.is_increased_contrast() {
            k.c.border_base
        } else {
            k.c.border_muted
        };

        let title_el = self.title.map(|title| {
            text(title)
                .key(format!("{}/title", self.key))
                .font(ext.section_label)
                .color(k.c.text_faint)
                .text_case(TextCase::Uppercase)
                .nowrap()
        });

        let mut card = col()
            .key(self.key)
            .w_full()
            .fill(fill)
            .border(1.0, border)
            .radius(FIELD_CARD_RADIUS)
            .px(12.0)
            .py(10.0)
            .gap(self.gap);

        if let Some(header) = title_el {
            card = card.child(header);
        }

        card.children(self.children)
    }
}

/// Shorthand constructor for [`FieldCard::new`].
#[must_use]
#[inline]
pub fn field_card(key: impl Into<String>) -> FieldCard {
    FieldCard::new(key)
}

/// One labeled inspector row (`92 pt` label on desktop, stacked on narrow viewports) with value
/// `El` and optional trailing action `El`s.
pub struct FieldRow {
    key: String,
    label: String,
    value: El,
    label_width: f32,
    stacked: bool,
    trailing: Vec<El>,
}

impl FieldRow {
    /// Create a labeled inspector row with default `metrics::FIELD_LABEL_W` (`92.0 pt`) width.
    #[must_use]
    #[inline]
    pub fn new(key: impl Into<String>, label: impl Into<String>, value: El) -> Self {
        Self {
            key: key.into(),
            label: label.into(),
            value,
            label_width: metrics::FIELD_LABEL_W,
            stacked: false,
            trailing: Vec::new(),
        }
    }

    /// Override the fixed desktop label column width (defaults to `metrics::FIELD_LABEL_W`).
    #[must_use]
    pub fn label_width(mut self, width: f32) -> Self {
        self.label_width = width;
        self
    }

    /// Stack the label above the value/actions (for narrow phone viewports).
    #[must_use]
    pub fn stacked(mut self, stacked: bool) -> Self {
        self.stacked = stacked;
        self
    }

    /// Append a trailing compact action element (may be called multiple times).
    #[must_use]
    pub fn trailing(mut self, trailing: El) -> Self {
        self.trailing.push(trailing);
        self
    }

    /// Consume the builder and produce a Rune [`El`].
    #[must_use]
    pub fn build(self, k: &Kit) -> El {
        let label_key = format!("{}/label", self.key);
        let value_key = format!("{}/value", self.key);

        let label_el = text(self.label)
            .key(label_key)
            .font(k.text(FIELD_ROW_LABEL_STYLE))
            .color(k.c.text_faint)
            .truncate();

        let value_wrap = el()
            .key(value_key)
            .grow(1.0)
            .shrink()
            .min_w(0.0)
            .child(self.value);

        let trailing_el = if self.trailing.is_empty() {
            None
        } else {
            Some(
                row()
                    .key(format!("{}/trailing", self.key))
                    .items_center()
                    .gap(4.0)
                    .children(self.trailing),
            )
        };

        if self.stacked {
            let body_key = format!("{}/body", self.key);
            let mut body = row()
                .key(body_key)
                .w_full()
                .items_center()
                .gap(8.0)
                .child(value_wrap);
            if let Some(actions) = trailing_el {
                body = body.child(actions);
            }
            col()
                .key(self.key)
                .w_full()
                .gap(4.0)
                .child(label_el)
                .child(body)
        } else {
            let mut line = row()
                .key(self.key)
                .w_full()
                .items_center()
                .gap(12.0)
                .child(label_el.w(self.label_width).min_w(self.label_width))
                .child(value_wrap);
            if let Some(actions) = trailing_el {
                line = line.child(actions);
            }
            line
        }
    }
}

/// Shorthand constructor for [`FieldRow::new`].
#[must_use]
#[inline]
pub fn field_row(key: impl Into<String>, label: impl Into<String>, value: El) -> FieldRow {
    FieldRow::new(key, label, value)
}

/// Horizontal wrapping row of quiet tag/metadata chips (`11 pt`, `radius: 6`, `k.c.border_muted`).
#[must_use]
#[inline]
pub fn tag_chips_row(key: impl Into<String>, tags: &[String], k: &Kit) -> El {
    tag_chips_row_inner(key.into(), tags, k)
}

fn tag_chips_row_inner(key: String, tags: &[String], k: &Kit) -> El {
    let border = if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    };

    let mut chips = Vec::with_capacity(tags.len());
    for (idx, tag) in tags.iter().enumerate() {
        let chip_key = format!("{key}/tag-{idx}");
        let label_key = format!("{key}/tag-{idx}/label");
        chips.push(
            el().key(chip_key)
                .px(8.0)
                .py(3.0)
                .radius(6.0)
                .fill(k.c.layer_01)
                .border(1.0, border)
                .child(
                    text(tag.as_str())
                        .key(label_key)
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted)
                        .nowrap(),
                ),
        );
    }

    row().key(key).w_full().flex_wrap().gap(6.0).children(chips)
}

/// Apply scroll-safe disabled styling to a [`Button`] inside a `.scroll(...)` container.
///
/// Rune's default disabled button dimming wraps the button in `El::layer_opacity(< 1.0)`, which
/// creates an offscreen compositing layer when the button has overlapping children (background +
/// icon + label) and forces full scrollport repaints on every scroll frame. This helper sets
/// `disabled_opacity = 1.0` and applies muted leaf token colours directly instead.
#[must_use]
pub fn scroll_safe_disabled(
    btn: Button,
    disabled: bool,
    variant: ButtonVariant,
    k: &Kit,
) -> Button {
    if !disabled {
        return btn;
    }
    let fill = match variant {
        ButtonVariant::Contrast | ButtonVariant::Submit => k.c.layer_03,
        ButtonVariant::Neutral | ButtonVariant::Danger | ButtonVariant::Warning => k.c.layer_02,
        _ => rune::Color::TRANSPARENT,
    };
    let ring = match variant {
        ButtonVariant::Outline | ButtonVariant::Loading => Some((1.0, k.c.border_muted)),
        _ => None,
    };
    let ink = k.c.text_faint;
    let icon = k.c.icon_faint;
    btn.disabled(true).skin_with(move |mut s| {
        s.disabled_opacity = 1.0;
        s.fill = fill;
        s.sheen = None;
        s.shadows.clear();
        s.ring = ring;
        s.ink = ink;
        s.icon = icon;
        s
    })
}

/// Compact bordered micro-button matching the mockup `.ico` row actions (`show` / `hide` / `copy`).
#[must_use]
pub fn micro_action_btn<S: 'static>(
    key: impl Into<String>,
    label: &str,
    a11y_label: impl Into<String>,
    k: &Kit,
    on_press: impl Fn(&mut S, &mut Tx) + 'static,
) -> El {
    let key_str = key.into();
    let help = a11y_label.into();
    Button::new(label)
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .help(help)
        .press_on_return(true)
        .on_press(on_press)
        .build(k)
        .key(key_str)
        .radius(6.0)
}

/// Four-segment `26x3 pt` password strength bar paired with a WCAG 1.4.1 text rating label.
#[must_use]
pub fn strength_bar(score: StrengthScore, k: &Kit) -> El {
    let (lit_segments, fill_color, text_color) = match score {
        StrengthScore::VeryWeak | StrengthScore::Weak => (1usize, k.c.danger.fg, k.c.danger.fg),
        StrengthScore::Fair => (2usize, k.c.warning.fg, k.c.warning.fg),
        StrengthScore::Strong => (3usize, k.c.success.fg, k.c.success.fg),
        StrengthScore::VeryStrong => (4usize, k.c.success.fg, k.c.success.fg),
    };
    let unlit = if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    };

    let mut segs = Vec::with_capacity(4);
    for idx in 0..4 {
        let color = if idx < lit_segments {
            fill_color
        } else {
            unlit
        };
        segs.push(
            el().w(26.0)
                .h(3.0)
                .min_w(26.0)
                .radius(2.0)
                .fill(color)
                .a11y_hidden(),
        );
    }

    row()
        .items_center()
        .gap(8.0)
        .child(row().items_center().gap(3.0).children(segs))
        .child(
            text(score.label())
                .font(k.ty.small_medium)
                .color(text_color)
                .nowrap(),
        )
}
