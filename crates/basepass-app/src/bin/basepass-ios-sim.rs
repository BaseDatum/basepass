// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Standalone iOS Simulator Rune launch binary for BasePass (BP-42 / Seam W6-S4 / Wave 8 §5.8).
//!
//! Uses `anomalyco/rune@9f5126a`'s standalone `App::run` iOS model (`UIApplicationSceneManifest`
//! -> `RuneIosSceneDelegate`, zero `unsafe`, zero `#[unsafe(no_mangle)]`), keeping `rune`
//! strictly confined to `basepass-app` and `basepass-theme` without pulling desktop-only crates
//! (`basepass-ssh`, `basepass-ipc`, `interprocess`, `nix`, `arboard`, `ctap-hid-fido2`) onto
//! `aarch64-apple-ios-sim`.
//!
//! Depends strictly on `basepass-theme` (`W8-S1`), `rune`, and `rune_kit_core`.
//!
//! Honors `BASEPASS_LAUNCH_SCENE` (default `"responsive-phone-list"`; also accepts
//! `"responsive-phone-detail"`, `"responsive-phone-generator"`, `"responsive-phone-settings"`,
//! `"lock-dark"`, `"lock-light"`).

#![forbid(unsafe_code)]

use basepass_theme::{BasePassExt, Kit, KitCx, KitTheme, brand, fonts, icons, metrics};
use rune::{
    App, AppSpec, Color, Cx, El, Icon, LiveRegion, ScrollSpec, TextCase, TextStyle, Tx, col, el,
    icon, row, text,
};
use rune_kit_core::{Button, ButtonVariant, ControlSize, Divider};

/// Minimum mobile touch target dimension in logical points (WCAG 2.5.5 / Apple HIG).
const MOBILE_TOUCH_TARGET_PT: f32 = metrics::TOUCH_TARGET_MIN;

/// Default logical iPhone viewport dimensions in points.
const IPHONE_WINDOW_SIZE: (f32, f32) = (390.0, 844.0);

/// Environment variable selecting the initial BasePass Rune scene on iOS Simulator launch.
const ENV_LAUNCH_SCENE: &str = "BASEPASS_LAUNCH_SCENE";

/// Typography for `32x32` list-row monogram avatars (`13 pt` Space Grotesk 600).
const AVATAR_TEXT_SM: TextStyle = TextStyle::new(13.0, 600.0).family(fonts::DISPLAY).lh(16.0);

/// Typography for `44x44` detail-header monogram avatars (`17 pt` Space Grotesk 600).
const AVATAR_TEXT_LG: TextStyle = TextStyle::new(17.0, 600.0).family(fonts::DISPLAY).lh(20.0);

/// FNV-1a 64-bit offset basis for deterministic avatar palette buckets.
const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a 64-bit prime.
const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SimPane {
    Lock,
    List,
    Detail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SimTab {
    Vault,
    Generator,
    Sends,
    Settings,
}

impl SimTab {
    const ALL: [Self; 4] = [Self::Vault, Self::Generator, Self::Sends, Self::Settings];

    const fn slug(self) -> &'static str {
        match self {
            Self::Vault => "vault",
            Self::Generator => "generator",
            Self::Sends => "sends",
            Self::Settings => "settings",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Vault => "Vault",
            Self::Generator => "Generator",
            Self::Sends => "Sends",
            Self::Settings => "Settings",
        }
    }

    const fn icon(self) -> &'static Icon {
        match self {
            Self::Vault => &icons::raw::SHIELD,
            Self::Generator => &icons::raw::SPARKLES,
            Self::Sends => &icons::raw::SEND,
            Self::Settings => &icons::raw::SETTINGS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DemoKind {
    Login,
    Passkey,
    Card,
    Note,
}

const DEMO_CHIPS: &[(Option<DemoKind>, &str, &str)] = &[
    (None, "all", "All"),
    (Some(DemoKind::Login), "logins", "Logins"),
    (Some(DemoKind::Passkey), "passkeys", "Passkeys"),
    (Some(DemoKind::Card), "cards", "Cards"),
    (Some(DemoKind::Note), "notes", "Notes"),
];

#[derive(Debug, Clone, Copy)]
struct DemoCredential {
    id: &'static str,
    title: &'static str,
    subtitle: &'static str,
    domain: &'static str,
    badge: &'static str,
    kind: DemoKind,
}

const DEMO_ITEMS: &[DemoCredential] = &[
    DemoCredential {
        id: "github-work",
        title: "GitHub",
        subtitle: "octocat@basedatum.dev",
        domain: "github.com",
        badge: "TOTP + Passkey",
        kind: DemoKind::Login,
    },
    DemoCredential {
        id: "privatebase-console",
        title: "Private Base",
        subtitle: "security@basedatum.dev",
        domain: "privatebase.io",
        badge: "ML-DSA-65",
        kind: DemoKind::Passkey,
    },
    DemoCredential {
        id: "example-cloud",
        title: "Example Cloud",
        subtitle: "alice@example.com",
        domain: "login.example.com",
        badge: "X-Wing",
        kind: DemoKind::Login,
    },
    DemoCredential {
        id: "corp-card",
        title: "BaseDatum Corporate",
        subtitle: "Ending in 4242",
        domain: "billing.basedatum.dev",
        badge: "Card",
        kind: DemoKind::Card,
    },
    DemoCredential {
        id: "recovery-note",
        title: "Vault Recovery Plan",
        subtitle: "Offline split-key notes",
        domain: "Encrypted note",
        badge: "Note",
        kind: DemoKind::Note,
    },
];

const DEMO_PASSWORDS: &[(&str, &str)] = &[
    ("k7M!v9Q#x2P$n4R@w8L", "124 bits · Very Strong"),
    ("H3$p8V!m2N@c6T#q9W", "121 bits · Very Strong"),
    ("r5F@z9K#b2X!t7D$y4M", "126 bits · Very Strong"),
];

const DEMO_PASSPHRASES: &[(&str, &str)] = &[
    ("faience-obsidian-harbor-cipher-74", "86 bits · Strong"),
    ("quartz-lantern-summit-velvet-39", "85 bits · Strong"),
    ("cedar-compass-glacier-beacon-92", "87 bits · Strong"),
];

struct IosSimState {
    theme: KitTheme,
    pane: SimPane,
    tab: SimTab,
    kind_filter: Option<DemoKind>,
    selected_index: usize,
    secret_revealed: bool,
    generator_passphrase: bool,
    generator_sample_idx: usize,
}

impl Default for IosSimState {
    fn default() -> Self {
        Self::from_env()
    }
}

impl IosSimState {
    fn from_env() -> Self {
        let scene =
            std::env::var(ENV_LAUNCH_SCENE).unwrap_or_else(|_| "responsive-phone-list".to_owned());
        Self::from_scene(scene.trim())
    }

    fn from_scene(scene: &str) -> Self {
        let (pane, tab, force_dark) = match scene {
            "lock-dark" => (SimPane::Lock, SimTab::Vault, Some(true)),
            "lock-light" => (SimPane::Lock, SimTab::Vault, Some(false)),
            "responsive-phone-detail" => (SimPane::Detail, SimTab::Vault, None),
            "responsive-phone-generator" => (SimPane::List, SimTab::Generator, None),
            "responsive-phone-settings" => (SimPane::List, SimTab::Settings, None),
            _ => (SimPane::List, SimTab::Vault, None),
        };
        let theme = match force_dark {
            Some(dark) => KitTheme::new(move |env| {
                let mut forced = *env;
                forced.dark = dark;
                forced.touch_controls = true;
                basepass_theme::kit_for_env(&forced)
            }),
            None => KitTheme::new(|env| {
                let mut mobile = *env;
                mobile.touch_controls = true;
                basepass_theme::kit_for_env(&mobile)
            }),
        };
        Self {
            theme,
            pane,
            tab,
            kind_filter: None,
            selected_index: 0,
            secret_revealed: false,
            generator_passphrase: false,
            generator_sample_idx: 0,
        }
    }

    fn selected_item(&self) -> DemoCredential {
        DEMO_ITEMS
            .get(self.selected_index)
            .copied()
            .unwrap_or(DEMO_ITEMS[0])
    }
}

fn monogram_initials(title: &str) -> String {
    let mut words = title
        .trim()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty());
    let Some(first) = words.next() else {
        return "?".to_owned();
    };
    if let Some(second) = words.next() {
        let mut out = String::with_capacity(4);
        if let Some(c0) = first.chars().next().and_then(|c| c.to_uppercase().next()) {
            out.push(c0);
        }
        if let Some(c1) = second.chars().next().and_then(|c| c.to_uppercase().next()) {
            out.push(c1);
        }
        return if out.is_empty() { "?".to_owned() } else { out };
    }
    let mut chars = first.chars();
    let Some(c0) = chars.next() else {
        return "?".to_owned();
    };
    let mut out = String::with_capacity(4);
    if let Some(u0) = c0.to_uppercase().next() {
        out.push(u0);
    }
    let mut second_char: Option<char> = None;
    let mut saw_lower = c0.is_lowercase();
    let mut camel_upper: Option<char> = None;
    for ch in chars {
        if second_char.is_none() {
            second_char = Some(ch);
        }
        if saw_lower && ch.is_uppercase() {
            camel_upper = Some(ch);
            break;
        }
        if ch.is_lowercase() {
            saw_lower = true;
        }
    }
    if let Some(c1) = camel_upper
        .or(second_char)
        .and_then(|c| c.to_uppercase().next())
    {
        out.push(c1);
    }
    out
}

fn sim_avatar(key: impl Into<String>, title: &str, large: bool, k: &Kit, ext: &BasePassExt) -> El {
    let key = key.into();
    let mut hash = FNV1A_OFFSET_BASIS;
    for byte in title.trim().bytes() {
        hash ^= u64::from(byte.to_ascii_lowercase());
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    let ic = k.is_increased_contrast();
    let (bg, fg, border) = match (hash % 5) as usize {
        0 => (
            ext.primary_soft,
            k.c.text_accent,
            if ic {
                k.c.text_accent
            } else {
                k.alpha(k.c.text_accent, 0.25)
            },
        ),
        1 => (
            k.c.success.bg,
            k.c.success.fg,
            if ic {
                k.c.success.border
            } else {
                k.alpha(k.c.success.border, 0.30)
            },
        ),
        2 => (
            k.c.info.bg,
            k.c.info.fg,
            if ic {
                k.c.info.border
            } else {
                k.alpha(k.c.info.border, 0.30)
            },
        ),
        3 => (
            k.c.warning.bg,
            k.c.warning.fg,
            if ic {
                k.c.warning.border
            } else {
                k.alpha(k.c.warning.border, 0.30)
            },
        ),
        _ => (
            k.c.layer_02,
            k.c.text_strong,
            if ic {
                k.c.border_strong
            } else {
                k.c.border_muted
            },
        ),
    };

    let (dim, radius, style) = if large {
        (metrics::AVATAR_LG, 12.0, AVATAR_TEXT_LG)
    } else {
        (metrics::AVATAR_SM, 8.0, AVATAR_TEXT_SM)
    };
    let label_key = format!("{key}/initials");

    el().key(key)
        .w(dim)
        .h(dim)
        .min_w(dim)
        .min_h(dim)
        .radius(radius)
        .fill(bg)
        .border(1.0, border)
        .center()
        .a11y_hidden()
        .child(
            text(monogram_initials(title))
                .key(label_key)
                .font(k.text(style))
                .color(fg)
                .nowrap(),
        )
}

fn quiet_pill(
    key: impl Into<String>,
    label: &str,
    glyph: Option<&'static Icon>,
    accent: bool,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let key = key.into();
    let ic = k.is_increased_contrast();
    let (fill, fg, icon_color, border) = if accent {
        (
            ext.primary_soft,
            k.c.text_accent,
            k.c.icon_accent,
            if ic {
                k.c.text_accent
            } else {
                k.alpha(k.c.text_accent, 0.30)
            },
        )
    } else {
        (
            k.c.layer_02,
            k.c.text_muted,
            k.c.icon_muted,
            if ic {
                k.c.border_strong
            } else {
                k.c.border_muted
            },
        )
    };

    let mut pill = row()
        .key(key.clone())
        .items_center()
        .gap(4.0)
        .px(7.0)
        .py(2.0)
        .radius(6.0)
        .fill(fill)
        .border(1.0, border);

    if let Some(g) = glyph {
        pill = pill.child(
            icon(g, k.text_size(11.0))
                .key(format!("{key}/icon"))
                .color(icon_color)
                .a11y_hidden(),
        );
    }

    pill.child(
        text(label)
            .key(format!("{key}/label"))
            .font(k.ty.small_medium)
            .color(fg)
            .nowrap(),
    )
}

fn view_lock(k: &Kit, ext: &BasePassExt, safe: [f32; 4]) -> El {
    let unlock_btn = Button::new("Unlock")
        .variant(ButtonVariant::Contrast)
        .control_size(ControlSize::Large)
        .icon(&icons::raw::LOCK_OPEN)
        .press_on_return(true)
        .on_press(|s: &mut IosSimState, tx: &mut Tx| {
            s.pane = SimPane::List;
            tx.announce("Vault unlocked", LiveRegion::Polite);
        })
        .build(k)
        .key("ios-sim/lock/unlock-btn")
        .w_full()
        .max_w(metrics::LOCK_INPUT_W)
        .min_h(MOBILE_TOUCH_TARGET_PT);

    // Frameless centered lock hero matching the Wave 8 mockup + subtle PQ pill (Ruling #4).
    let hero = col()
        .key("ios-sim/lock/card")
        .w_full()
        .max_w(340.0)
        .px(24.0)
        .gap(12.0)
        .items_center()
        .child(
            brand::mark_l(k.dark, 56.0)
                .key("ios-sim/lock/brand-mark")
                .a11y_hidden(),
        )
        .child(
            text("BasePass")
                .key("ios-sim/lock/title")
                .font(ext.display_h1)
                .color(k.c.text_strong),
        )
        .child(
            text("Personal · Private Base E2EE")
                .key("ios-sim/lock/subtitle")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .wrap(),
        )
        .child(quiet_pill(
            "ios-sim/lock/pq-badge",
            "X-Wing + ML-DSA-65",
            Some(&icons::raw::SHIELD_CHECK),
            false,
            k,
            ext,
        ))
        .child(el().key("ios-sim/lock/cta-gap").h(8.0).a11y_hidden())
        .child(unlock_btn);

    col()
        .key("ios-sim/lock/root")
        .w_full()
        .h_full()
        .pt(safe[0] + 24.0)
        .pr(safe[1] + 16.0)
        .pb(safe[2] + 24.0)
        .pl(safe[3] + 16.0)
        .center()
        .fill(k.c.bg_base)
        .radial_gradient(
            [0.5, 0.38],
            280.0_f32,
            [(0.0, ext.primary_glow), (1.0, Color::TRANSPARENT)],
        )
        .child(hero)
}

fn view_kind_chips(state: &IosSimState, k: &Kit, ext: &BasePassExt) -> El {
    let ic = k.is_increased_contrast();
    let mut strip = row()
        .key("ios-sim/kind-chips")
        .role("tablist")
        .label("Filter vault items by kind")
        .w_full()
        .min_w(0.0)
        .scroll_x()
        .scroll_x_wheel(true)
        .px(16.0)
        .pb(4.0)
        .gap(6.0)
        .items_center();

    for &(kind, slug, label) in DEMO_CHIPS {
        let selected = state.kind_filter == kind;
        let fill = if selected {
            ext.primary_soft
        } else {
            k.c.layer_01
        };
        let border = if selected {
            if ic {
                k.c.text_accent
            } else {
                k.alpha(k.c.text_accent, 0.35)
            }
        } else if ic {
            k.c.border_base
        } else {
            k.c.border_muted
        };
        let ink = if selected {
            k.c.text_accent
        } else {
            k.c.text_muted
        };

        let chip = el()
            .key(format!("ios-sim/chip/{slug}"))
            .role("tab")
            .label(label)
            .a11y_selected(selected)
            .focusable(true)
            .press_on_return()
            .min_w(MOBILE_TOUCH_TARGET_PT)
            .min_h(MOBILE_TOUCH_TARGET_PT)
            .center()
            .on_press(move |s: &mut IosSimState, tx: &mut Tx| {
                s.kind_filter = kind;
                tx.announce(format!("Filtered to {label}"), LiveRegion::Polite);
            })
            .child(
                el().key("pill")
                    .px(12.0)
                    .py(6.0)
                    .radius(999.0)
                    .fill(fill)
                    .hover_fill(if selected {
                        ext.primary_soft
                    } else {
                        k.c.hover
                    })
                    .press_fill(k.c.pressed)
                    .border(1.0, border)
                    .center()
                    .child(
                        text(label)
                            .key("label")
                            .font(if selected {
                                k.ty.small_medium
                            } else {
                                k.ty.small
                            })
                            .color(ink)
                            .nowrap(),
                    ),
            );
        strip = strip.child(chip);
    }

    strip
}

fn view_list_pane(state: &IosSimState, k: &Kit, ext: &BasePassExt) -> El {
    let ic = k.is_increased_contrast();
    let border_col = if ic {
        k.c.border_base
    } else {
        k.c.border_muted
    };

    let visible_items: Vec<(usize, &DemoCredential)> = DEMO_ITEMS
        .iter()
        .enumerate()
        .filter(|(_, item)| state.kind_filter.is_none_or(|kind| item.kind == kind))
        .collect();

    let mut card = col()
        .key("ios-sim/list/card")
        .w_full()
        .radius(12.0)
        .fill(k.c.layer_01)
        .border(1.0, border_col)
        .clip_rounded(12.0);

    for (pos, &(idx, item)) in visible_items.iter().enumerate() {
        let is_selected = state.selected_index == idx;
        let is_last = pos + 1 == visible_items.len();

        let mut row_el = row()
            .key(format!("ios-sim/item/{}", item.id))
            .role("button")
            .label(format!("{}, {}", item.title, item.subtitle))
            .a11y_selected(is_selected)
            .focusable(true)
            .press_on_return()
            .w_full()
            .min_h(metrics::ROW_H)
            .px(14.0)
            .py(10.0)
            .gap(12.0)
            .items_center()
            .fill(if is_selected {
                ext.primary_soft
            } else {
                k.c.layer_01
            })
            .hover_fill(k.c.hover)
            .press_fill(k.c.pressed)
            .on_press(move |s: &mut IosSimState, tx: &mut Tx| {
                s.selected_index = idx;
                s.secret_revealed = false;
                s.pane = SimPane::Detail;
                tx.announce("Opened credential details", LiveRegion::Polite);
            })
            .child(sim_avatar(
                format!("ios-sim/item/{}/avatar", item.id),
                item.title,
                false,
                k,
                ext,
            ))
            .child(
                col()
                    .key(format!("ios-sim/item/{}/meta", item.id))
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(2.0)
                    .child(
                        text(item.title)
                            .key(format!("ios-sim/item/{}/title", item.id))
                            .font(ext.item_title)
                            .color(k.c.text_strong)
                            .truncate(),
                    )
                    .child(
                        text(item.subtitle)
                            .key(format!("ios-sim/item/{}/subtitle", item.id))
                            .font(ext.item_subtitle)
                            .color(k.c.text_muted)
                            .truncate(),
                    ),
            )
            .child(
                icons::render(&icons::raw::CHEVRON_RIGHT, 16.0, k.c.icon_faint)
                    .key(format!("ios-sim/item/{}/chevron", item.id)),
            );

        if !is_last {
            row_el = row_el.border_sides([0.0, 0.0, 1.0, 0.0], border_col);
        }

        card = card.child(row_el);
    }

    // Every intermediate flex column above `.scroll(...)` sets `.min_h(0.0)` per Rune invariant.
    col()
        .key("ios-sim/list/container")
        .grow(1.0)
        .min_h(0.0)
        .w_full()
        .child(
            col()
                .key("ios-sim/list/header")
                .w_full()
                .px(16.0)
                .pt(10.0)
                .pb(2.0)
                .child(
                    text("Personal")
                        .key("ios-sim/list/large-title")
                        .font(ext.phone_title)
                        .color(k.c.text_strong)
                        .truncate()
                        .w_full(),
                ),
        )
        .child(view_kind_chips(state, k, ext))
        .child(
            col()
                .key("ios-sim/list/scroll")
                .grow(1.0)
                .min_h(0.0)
                .w_full()
                .scroll(ScrollSpec::default())
                .child(
                    col()
                        .key("ios-sim/list/rows")
                        .w_full()
                        .px(16.0)
                        .pt(4.0)
                        .pb(16.0)
                        .child(card),
                ),
        )
}

fn view_generator_pane(state: &IosSimState, k: &Kit, ext: &BasePassExt) -> El {
    let samples = if state.generator_passphrase {
        DEMO_PASSPHRASES
    } else {
        DEMO_PASSWORDS
    };
    let (sample, entropy) = samples[state.generator_sample_idx % samples.len()];
    let border_col = if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    };

    let mode_btn = Button::new(if state.generator_passphrase {
        "Switch to Password"
    } else {
        "Switch to Passphrase"
    })
    .variant(ButtonVariant::Outline)
    .control_size(ControlSize::Regular)
    .press_on_return(true)
    .on_press(|s: &mut IosSimState, tx: &mut Tx| {
        s.generator_passphrase = !s.generator_passphrase;
        tx.announce("Switched generator mode", LiveRegion::Polite);
    })
    .build(k)
    .key("ios-sim/generator/mode-btn")
    .w_full()
    .min_h(MOBILE_TOUCH_TARGET_PT);

    let regen_btn = Button::new("Regenerate")
        .variant(ButtonVariant::Contrast)
        .control_size(ControlSize::Regular)
        .icon(&icons::raw::REFRESH_CW)
        .press_on_return(true)
        .on_press(|s: &mut IosSimState, tx: &mut Tx| {
            s.generator_sample_idx = s.generator_sample_idx.wrapping_add(1);
            tx.announce("Generated new candidate", LiveRegion::Polite);
        })
        .build(k)
        .key("ios-sim/generator/regen-btn")
        .w_full()
        .min_h(MOBILE_TOUCH_TARGET_PT);

    col()
        .key("ios-sim/generator/container")
        .grow(1.0)
        .min_h(0.0)
        .w_full()
        .scroll(ScrollSpec::default())
        .child(
            col()
                .key("ios-sim/generator/body")
                .w_full()
                .px(16.0)
                .pt(10.0)
                .pb(16.0)
                .gap(12.0)
                .child(
                    text("Generator")
                        .key("ios-sim/generator/title")
                        .font(ext.phone_title)
                        .color(k.c.text_strong),
                )
                .child(
                    col()
                        .key("ios-sim/generator/preview-well")
                        .w_full()
                        .padding(14.0)
                        .gap(8.0)
                        .radius(12.0)
                        .fill(ext.surface_well)
                        .border(1.0, border_col)
                        .items_center()
                        .child(
                            text(sample)
                                .key("ios-sim/generator/sample")
                                .font(ext.generator_mono)
                                .color(k.c.text_strong)
                                .wrap(),
                        )
                        .child(quiet_pill(
                            "ios-sim/generator/entropy",
                            entropy,
                            Some(&icons::raw::SHIELD_CHECK),
                            true,
                            k,
                            ext,
                        )),
                )
                .child(regen_btn)
                .child(mode_btn),
        )
}

fn view_sends_pane(k: &Kit, ext: &BasePassExt) -> El {
    let border_col = if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    };

    col()
        .key("ios-sim/sends/container")
        .grow(1.0)
        .min_h(0.0)
        .w_full()
        .scroll(ScrollSpec::default())
        .child(
            col()
                .key("ios-sim/sends/body")
                .w_full()
                .px(16.0)
                .pt(10.0)
                .pb(16.0)
                .gap(12.0)
                .child(
                    text("Sends")
                        .key("ios-sim/sends/title")
                        .font(ext.phone_title)
                        .color(k.c.text_strong),
                )
                .child(
                    col()
                        .key("ios-sim/sends/card")
                        .w_full()
                        .padding(14.0)
                        .gap(8.0)
                        .radius(12.0)
                        .fill(k.c.layer_01)
                        .border(1.0, border_col)
                        .child(
                            row()
                                .key("ios-sim/sends/card-header")
                                .w_full()
                                .items_center()
                                .justify_between()
                                .gap(8.0)
                                .child(
                                    text("Staging API Key")
                                        .key("ios-sim/sends/item-title")
                                        .font(ext.item_title)
                                        .color(k.c.text_strong)
                                        .truncate()
                                        .grow(1.0)
                                        .min_w(0.0),
                                )
                                .child(quiet_pill(
                                    "ios-sim/sends/item-pill",
                                    "X-Wing",
                                    Some(&icons::raw::SHIELD_CHECK),
                                    true,
                                    k,
                                    ext,
                                )),
                        )
                        .child(
                            text("One-time encrypted Private Base Send · expires in 24h")
                                .key("ios-sim/sends/item-meta")
                                .font(ext.item_subtitle)
                                .color(k.c.text_muted)
                                .wrap(),
                        ),
                ),
        )
}

fn view_settings_pane(k: &Kit, ext: &BasePassExt) -> El {
    let border_col = if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    };

    col()
        .key("ios-sim/settings/container")
        .grow(1.0)
        .min_h(0.0)
        .w_full()
        .scroll(ScrollSpec::default())
        .child(
            col()
                .key("ios-sim/settings/body")
                .w_full()
                .px(16.0)
                .pt(10.0)
                .pb(16.0)
                .gap(12.0)
                .child(
                    text("Settings")
                        .key("ios-sim/settings/title")
                        .font(ext.phone_title)
                        .color(k.c.text_strong),
                )
                .child(
                    col()
                        .key("ios-sim/settings/about-card")
                        .w_full()
                        .padding(14.0)
                        .gap(10.0)
                        .radius(12.0)
                        .fill(k.c.layer_01)
                        .border(1.0, border_col)
                        .child(
                            row()
                                .key("ios-sim/settings/about-header")
                                .w_full()
                                .gap(12.0)
                                .items_center()
                                .child(
                                    brand::mark_l(k.dark, 40.0)
                                        .key("ios-sim/settings/about-mark")
                                        .a11y_hidden(),
                                )
                                .child(
                                    col()
                                        .key("ios-sim/settings/about-copy")
                                        .grow(1.0)
                                        .min_w(0.0)
                                        .gap(2.0)
                                        .child(
                                            text("BasePass")
                                                .key("ios-sim/settings/about-title")
                                                .font(ext.display_h2)
                                                .color(k.c.text_strong),
                                        )
                                        .child(
                                            text("Local-first vault on Private Base E2EE")
                                                .key("ios-sim/settings/about-sub")
                                                .font(ext.item_subtitle)
                                                .color(k.c.text_muted)
                                                .wrap(),
                                        ),
                                ),
                        )
                        .child(
                            text("POST-QUANTUM CRYPTOGRAPHY")
                                .key("ios-sim/settings/pq-label")
                                .font(ext.section_label)
                                .color(k.c.text_faint)
                                .text_case(TextCase::Uppercase),
                        )
                        .child(
                            text(
                                "X-Wing (X25519 + ML-KEM-768) · ML-DSA-65 · \
                                 XChaCha20-Poly1305 · Argon2id",
                            )
                            .key("ios-sim/settings/pq-summary")
                            .font(k.ty.text_xsmall)
                            .color(k.c.text_muted)
                            .wrap(),
                        ),
                ),
        )
}

fn view_detail_pane(state: &IosSimState, k: &Kit, ext: &BasePassExt) -> El {
    let item = state.selected_item();
    let border_col = if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    };

    let back_btn = Button::new("Back")
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Regular)
        .icon(&icons::raw::CHEVRON_LEFT)
        .press_on_return(true)
        .on_press(|s: &mut IosSimState, tx: &mut Tx| {
            s.secret_revealed = false;
            s.pane = SimPane::List;
            tx.announce("Returned to vault list", LiveRegion::Polite);
        })
        .build(k)
        .key("ios-sim/detail/back-btn")
        .min_h(MOBILE_TOUCH_TARGET_PT);

    let toggle_label = if state.secret_revealed {
        "Conceal"
    } else {
        "Reveal"
    };
    let toggle_icon = if state.secret_revealed {
        &icons::raw::EYE_OFF
    } else {
        &icons::raw::EYE
    };
    let reveal_btn = Button::new(toggle_label)
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Regular)
        .icon(toggle_icon)
        .press_on_return(true)
        .on_press(|s: &mut IosSimState, tx: &mut Tx| {
            s.secret_revealed = !s.secret_revealed;
            let msg = if s.secret_revealed {
                "Demo placeholder revealed"
            } else {
                "Secret concealed"
            };
            tx.announce(msg, LiveRegion::Polite);
        })
        .build(k)
        .key("ios-sim/detail/reveal-btn")
        .min_h(MOBILE_TOUCH_TARGET_PT);

    let secret_display = if state.secret_revealed {
        "Demo-Faience-Placeholder-2026"
    } else {
        "••••••••••••••••••••••••"
    };

    let account_card = col()
        .key("ios-sim/detail/account-card")
        .w_full()
        .px(12.0)
        .py(10.0)
        .gap(4.0)
        .radius(10.0)
        .fill(k.c.bg_base)
        .border(1.0, border_col)
        .child(
            text("Account")
                .key("ios-sim/detail/account-label")
                .font(k.ty.small_medium)
                .color(k.c.text_faint),
        )
        .child(
            text(format!("{} · {}", item.subtitle, item.domain))
                .key("ios-sim/detail/account")
                .font(k.ty.ui)
                .color(k.c.text_base)
                .wrap(),
        );

    let well = col()
        .key("ios-sim/detail/secret-well")
        .w_full()
        .px(12.0)
        .py(10.0)
        .gap(8.0)
        .radius(10.0)
        .fill(ext.surface_well)
        .border(1.0, border_col)
        .child(
            text("Password (Demo Fixture)")
                .key("ios-sim/detail/secret-label")
                .font(k.ty.small_medium)
                .color(k.c.text_faint),
        )
        .child(
            text(secret_display)
                .key("ios-sim/detail/secret-value")
                .font(ext.secret_mono)
                .color(ext.secret_alpha)
                .truncate(),
        )
        .child(reveal_btn);

    col()
        .key("ios-sim/detail/container")
        .grow(1.0)
        .min_h(0.0)
        .w_full()
        .fill(k.c.layer_01)
        .px(16.0)
        .pt(8.0)
        .gap(12.0)
        .child(
            row()
                .key("ios-sim/detail/header")
                .w_full()
                .items_center()
                .gap(8.0)
                .child(back_btn)
                .child(
                    text(item.title)
                        .key("ios-sim/detail/title")
                        .font(ext.display_h2)
                        .color(k.c.text_strong)
                        .grow(1.0)
                        .min_w(0.0)
                        .truncate(),
                ),
        )
        .child(
            col()
                .key("ios-sim/detail/scroll")
                .grow(1.0)
                .min_h(0.0)
                .w_full()
                .scroll(ScrollSpec::default())
                .child(
                    col()
                        .key("ios-sim/detail/body")
                        .w_full()
                        .gap(12.0)
                        .pb(16.0)
                        .child(
                            row()
                                .key("ios-sim/detail/hero")
                                .w_full()
                                .gap(12.0)
                                .items_center()
                                .child(sim_avatar(
                                    "ios-sim/detail/avatar",
                                    item.title,
                                    true,
                                    k,
                                    ext,
                                ))
                                .child(quiet_pill(
                                    "ios-sim/detail/badge",
                                    item.badge,
                                    Some(&icons::raw::SHIELD_CHECK),
                                    false,
                                    k,
                                    ext,
                                )),
                        )
                        .child(account_card)
                        .child(well),
                ),
        )
}

fn view_workspace(state: &IosSimState, k: &Kit, ext: &BasePassExt, safe: [f32; 4]) -> El {
    let lock_btn = Button::new("Lock")
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Regular)
        .icon(&icons::raw::LOCK)
        .press_on_return(true)
        .on_press(|s: &mut IosSimState, tx: &mut Tx| {
            s.secret_revealed = false;
            s.pane = SimPane::Lock;
            tx.announce("Vault locked", LiveRegion::Polite);
        })
        .build(k)
        .key("ios-sim/topbar/lock-btn")
        .min_h(MOBILE_TOUCH_TARGET_PT);

    let topbar = row()
        .key("ios-sim/topbar")
        .w_full()
        .pt(6.0)
        .pr(safe[1] + 12.0)
        .pb(6.0)
        .pl(safe[3] + 16.0)
        .gap(8.0)
        .items_center()
        .fill(k.c.layer_01)
        .child(
            brand::lockup(k, ext, 18.0, true, "ios-sim/brand")
                .min_w(0.0)
                .shrink(),
        )
        .child(
            el().key("ios-sim/topbar/spacer")
                .grow(1.0)
                .min_w(0.0)
                .a11y_hidden(),
        )
        .child(lock_btn);

    let content = match state.pane {
        SimPane::Detail => view_detail_pane(state, k, ext),
        SimPane::List | SimPane::Lock => match state.tab {
            SimTab::Vault => view_list_pane(state, k, ext),
            SimTab::Generator => view_generator_pane(state, k, ext),
            SimTab::Sends => view_sends_pane(k, ext),
            SimTab::Settings => view_settings_pane(k, ext),
        },
    };

    let ic = k.is_increased_contrast();
    let mut tab_bar = row()
        .key("ios-sim/bottom-tabs")
        .role("tablist")
        .label("Primary navigation")
        .w_full()
        .pt(6.0)
        .pr(safe[1] + 8.0)
        .pb(safe[2] + 6.0)
        .pl(safe[3] + 8.0)
        .gap(4.0)
        .fill(k.c.layer_01);

    for tab in SimTab::ALL {
        let active = state.tab == tab;
        let mut tab_btn = col()
            .key(format!("ios-sim/tab/{}", tab.slug()))
            .role("tab")
            .label(tab.label())
            .a11y_selected(active)
            .focusable(true)
            .press_on_return()
            .grow(1.0)
            .min_w(MOBILE_TOUCH_TARGET_PT)
            .min_h(MOBILE_TOUCH_TARGET_PT)
            .center()
            .gap(2.0)
            .radius(k.radius.sm)
            .fill(if active {
                ext.primary_soft
            } else {
                Color::TRANSPARENT
            })
            .hover_fill(k.c.hover)
            .press_fill(k.c.pressed)
            .on_press(move |s: &mut IosSimState, tx: &mut Tx| {
                s.tab = tab;
                s.pane = SimPane::List;
                tx.announce(
                    format!("Switched to {} tab", tab.label()),
                    LiveRegion::Polite,
                );
            })
            .child(
                icons::render(
                    tab.icon(),
                    16.0,
                    if active {
                        k.c.icon_accent
                    } else {
                        k.c.icon_muted
                    },
                )
                .key(format!("ios-sim/tab/{}/icon", tab.slug())),
            )
            .child(
                text(tab.label())
                    .key(format!("ios-sim/tab/{}/label", tab.slug()))
                    .font(if active {
                        k.ty.small_medium
                    } else {
                        k.ty.small
                    })
                    .color(if active {
                        k.c.text_accent
                    } else {
                        k.c.text_muted
                    })
                    .truncate(),
            );
        if active && ic {
            tab_btn = tab_btn.border(1.0, k.c.text_accent);
        }
        tab_bar = tab_bar.child(tab_btn);
    }

    let mut root = col()
        .key("ios-sim/workspace/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base);

    if safe[0] > 0.0 {
        root = root.child(
            el().key("ios-sim/safe-top")
                .w_full()
                .h(safe[0])
                .fill(k.c.layer_01)
                .a11y_hidden(),
        );
    }

    root.child(topbar)
        .child(Divider::horizontal().build(k).key("ios-sim/topbar/divider"))
        .child(content)
        .child(Divider::horizontal().build(k).key("ios-sim/tabs/divider"))
        .child(tab_bar)
}

fn view(state: &IosSimState, cx: &mut Cx<IosSimState>) -> El {
    let safe_raw = cx.safe_area();
    let bottom = safe_raw[2].max(cx.keyboard_inset());
    let safe = [safe_raw[0], safe_raw[1], bottom, safe_raw[3]];

    cx.with_kit(&state.theme, |cx| {
        let kit = cx.kit();
        let ext = kit.ext::<BasePassExt>();
        let body = match state.pane {
            SimPane::Lock => view_lock(&kit, &ext, safe),
            SimPane::List | SimPane::Detail => view_workspace(state, &kit, &ext, safe),
        };
        rune_kit_core::root(body, Vec::new())
    })
}

fn build_ios_sim_app() -> App<IosSimState> {
    let spec = AppSpec {
        min_size: Some((320.0, 480.0)),
        fonts: fonts::FONTS,
        families: fonts::FAMILIES,
        ..AppSpec::new("BasePass", IPHONE_WINDOW_SIZE, IosSimState::from_env, view)
    };
    App::new(spec)
        .strict_keys(true)
        .family_features(fonts::MONO_FAMILY, fonts::SECRET_FEATURES)
}

fn main() {
    build_ios_sim_app().run();
}
