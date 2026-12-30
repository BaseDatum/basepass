// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Standalone iOS Simulator Rune launch binary for BasePass (BP-42 / Seam W6-S4).
//!
//! Uses `anomalyco/rune@9f5126a`'s standalone `App::run` iOS model (`UIApplicationSceneManifest`
//! -> `RuneIosSceneDelegate`, zero `unsafe`, zero `#[unsafe(no_mangle)]`), keeping `rune`
//! strictly confined to `basepass-app` and `basepass-theme` without pulling desktop-only crates
//! (`basepass-ssh`, `basepass-ipc`, `interprocess`, `nix`, `arboard`, `ctap-hid-fido2`) onto
//! `aarch64-apple-ios-sim`.
//!
//! Honors `BASEPASS_LAUNCH_SCENE` (default `"responsive-phone-list"`; also accepts
//! `"responsive-phone-detail"`, `"lock-dark"`, `"lock-light"`).

#![forbid(unsafe_code)]

use basepass_theme::{BasePassExt, Kit, KitCx, KitTheme, fonts, icons};
use rune::{App, AppSpec, Color, Cx, El, LiveRegion, ScrollSpec, Tx, col, el, row, text};
use rune_kit_core::{Badge, BadgeVariant, Button, ButtonVariant, ControlSize, Divider};

/// Minimum mobile touch target dimension in logical points (WCAG 2.5.5 / Apple HIG).
const MOBILE_TOUCH_TARGET_PT: f32 = 44.0;

/// Default logical iPhone viewport dimensions in points.
const IPHONE_WINDOW_SIZE: (f32, f32) = (390.0, 844.0);

/// Environment variable selecting the initial BasePass Rune scene on iOS Simulator launch.
const ENV_LAUNCH_SCENE: &str = "BASEPASS_LAUNCH_SCENE";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SimPane {
    Lock,
    List,
    Detail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SimTab {
    Vault,
    Watchtower,
    Sharing,
    Security,
}

impl SimTab {
    const ALL: [Self; 4] = [Self::Vault, Self::Watchtower, Self::Sharing, Self::Security];

    const fn slug(self) -> &'static str {
        match self {
            Self::Vault => "vault",
            Self::Watchtower => "watchtower",
            Self::Sharing => "sharing",
            Self::Security => "security",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Vault => "Vault",
            Self::Watchtower => "Watchtower",
            Self::Sharing => "Sharing",
            Self::Security => "Security",
        }
    }

    const fn icon(self) -> &'static rune::Icon {
        match self {
            Self::Vault => &icons::raw::KEY_ROUND,
            Self::Watchtower => &icons::raw::SHIELD_ALERT,
            Self::Sharing => &icons::raw::USERS,
            Self::Security => &icons::raw::SHIELD_CHECK,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct DemoCredential {
    id: &'static str,
    title: &'static str,
    subtitle: &'static str,
    domain: &'static str,
    badge: &'static str,
}

const DEMO_ITEMS: &[DemoCredential] = &[
    DemoCredential {
        id: "example-cloud",
        title: "Example Cloud",
        subtitle: "alice@example.com",
        domain: "login.example.com",
        badge: "ML-DSA-65",
    },
    DemoCredential {
        id: "github-work",
        title: "GitHub Enterprise",
        subtitle: "octocat@example.com",
        domain: "github.com",
        badge: "TOTP + Passkey",
    },
    DemoCredential {
        id: "privatebase-console",
        title: "Private Base Vault",
        subtitle: "security@basedatum.dev",
        domain: "privatebase.io",
        badge: "X-Wing",
    },
    DemoCredential {
        id: "corp-vpn",
        title: "WireGuard Bastion",
        subtitle: "ops@example.net",
        domain: "vpn.example.net",
        badge: "Login",
    },
];

struct IosSimState {
    theme: KitTheme,
    pane: SimPane,
    tab: SimTab,
    selected_index: usize,
    secret_revealed: bool,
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
        let (pane, force_dark) = match scene {
            "lock-dark" => (SimPane::Lock, Some(true)),
            "lock-light" => (SimPane::Lock, Some(false)),
            "responsive-phone-detail" => (SimPane::Detail, None),
            _ => (SimPane::List, None),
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
            tab: SimTab::Vault,
            selected_index: 0,
            secret_revealed: false,
        }
    }

    fn selected_item(&self) -> DemoCredential {
        DEMO_ITEMS
            .get(self.selected_index)
            .copied()
            .unwrap_or(DEMO_ITEMS[0])
    }
}

fn view_lock(k: &Kit, ext: &BasePassExt, safe: [f32; 4]) -> El {
    let corona = el()
        .key("ios-sim/lock/corona")
        .size(92.0, 92.0)
        .radius(46.0)
        .center()
        .radial_gradient(
            [0.5, 0.5],
            46.0_f32,
            [(0.0, ext.primary_glow), (1.0, Color::TRANSPARENT)],
        )
        .child(
            el().key("ios-sim/lock/emblem")
                .size(56.0, 56.0)
                .radius(28.0)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_base)
                .center()
                .child(
                    icons::render(&icons::raw::LOCK, 24.0, k.c.icon_accent)
                        .key("ios-sim/lock/icon"),
                ),
        );

    let unlock_btn = Button::new("Unlock Vault")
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
        .min_h(MOBILE_TOUCH_TARGET_PT);

    let card = col()
        .key("ios-sim/lock/card")
        .w_full()
        .max_w(358.0)
        .padding(20.0)
        .gap(16.0)
        .radius(k.radius.lg)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_base)
        .items_center()
        .child(corona)
        .child(
            text("BasePass")
                .key("ios-sim/lock/title")
                .font(ext.display_h1)
                .color(k.c.text_strong),
        )
        .child(
            Badge::new("PQ X-Wing + ML-DSA-65")
                .variant(BadgeVariant::Subtle)
                .icon(&icons::raw::SHIELD_CHECK)
                .build(k)
                .key("ios-sim/lock/pq-badge"),
        )
        .child(
            text("End-to-end encrypted on Private Base")
                .key("ios-sim/lock/subtitle")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap(),
        )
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
        .child(card)
}

fn view_list_pane(state: &IosSimState, k: &Kit, ext: &BasePassExt) -> El {
    let mut rows = col().key("ios-sim/list/rows").w_full().gap(10.0).pb(12.0);

    for (idx, item) in DEMO_ITEMS.iter().enumerate() {
        let is_selected = state.selected_index == idx;
        let row_card = row()
            .key(format!("ios-sim/item/{}", item.id))
            .role("button")
            .label(format!("{}, {}", item.title, item.subtitle))
            .a11y_selected(is_selected)
            .focusable(true)
            .press_on_return()
            .w_full()
            .min_h(56.0)
            .px(14.0)
            .py(10.0)
            .gap(12.0)
            .items_center()
            .radius(k.radius.md)
            .fill(if is_selected {
                ext.primary_soft
            } else {
                k.c.layer_01
            })
            .hover_fill(k.c.hover)
            .press_fill(k.c.pressed)
            .border(
                1.0,
                if is_selected {
                    k.c.border_active
                } else {
                    k.c.border_base
                },
            )
            .on_press(move |s: &mut IosSimState, tx: &mut Tx| {
                s.selected_index = idx;
                s.secret_revealed = false;
                s.pane = SimPane::Detail;
                tx.announce("Opened credential details", LiveRegion::Polite);
            })
            .child(
                el().key(format!("ios-sim/item/{}/icon-wrap", item.id))
                    .size(36.0, 36.0)
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .center()
                    .child(
                        icons::render(&icons::raw::KEY_ROUND, 16.0, k.c.icon_accent)
                            .key(format!("ios-sim/item/{}/icon", item.id)),
                    ),
            )
            .child(
                col()
                    .key(format!("ios-sim/item/{}/meta", item.id))
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(2.0)
                    .child(
                        text(item.title)
                            .key(format!("ios-sim/item/{}/title", item.id))
                            .font(k.ty.body_medium)
                            .color(k.c.text_strong)
                            .truncate(),
                    )
                    .child(
                        text(item.subtitle)
                            .key(format!("ios-sim/item/{}/subtitle", item.id))
                            .font(k.ty.text_xsmall)
                            .color(k.c.text_muted)
                            .truncate(),
                    ),
            )
            .child(
                Badge::new(item.badge)
                    .variant(BadgeVariant::Subtle)
                    .build(k)
                    .key(format!("ios-sim/item/{}/badge", item.id)),
            );

        rows = rows.child(row_card);
    }

    // Every intermediate flex column above `.scroll(...)` sets `.min_h(0.0)` per Rune invariant.
    col()
        .key("ios-sim/list/container")
        .grow(1.0)
        .min_h(0.0)
        .w_full()
        .px(16.0)
        .pt(12.0)
        .child(
            col()
                .key("ios-sim/list/scroll")
                .grow(1.0)
                .min_h(0.0)
                .w_full()
                .scroll(ScrollSpec::default())
                .child(rows),
        )
}

fn view_detail_pane(state: &IosSimState, k: &Kit, ext: &BasePassExt) -> El {
    let item = state.selected_item();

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

    let well = col()
        .key("ios-sim/detail/secret-well")
        .w_full()
        .padding(14.0)
        .gap(8.0)
        .radius(k.radius.md)
        .fill(k.c.layer_03)
        .border(1.0, k.c.border_strong)
        .child(
            text("Password (Demo Fixture)")
                .key("ios-sim/detail/secret-label")
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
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
                            Badge::new(item.badge)
                                .variant(BadgeVariant::Subtle)
                                .icon(&icons::raw::SHIELD_CHECK)
                                .build(k)
                                .key("ios-sim/detail/badge"),
                        )
                        .child(
                            text(format!("Account: {} ({})", item.subtitle, item.domain))
                                .key("ios-sim/detail/account")
                                .font(k.ty.body)
                                .color(k.c.text_muted)
                                .wrap(),
                        )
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
        .pt(safe[0] + 8.0)
        .pr(safe[1] + 16.0)
        .pb(8.0)
        .pl(safe[3] + 16.0)
        .gap(8.0)
        .items_center()
        .fill(k.c.layer_01)
        .child(
            icons::render(&icons::raw::SHIELD_CHECK, 18.0, k.c.icon_accent)
                .key("ios-sim/topbar/icon"),
        )
        .child(
            text(format!("BasePass · {}", state.tab.label()))
                .key("ios-sim/topbar/title")
                .font(k.ty.body_medium)
                .color(k.c.text_strong)
                .grow(1.0)
                .min_w(0.0)
                .truncate(),
        )
        .child(lock_btn);

    let content = match state.pane {
        SimPane::Detail => view_detail_pane(state, k, ext),
        SimPane::List | SimPane::Lock => view_list_pane(state, k, ext),
    };

    let mut tab_bar = row()
        .key("ios-sim/bottom-tabs")
        .w_full()
        .pt(6.0)
        .pr(safe[1] + 8.0)
        .pb(safe[2] + 6.0)
        .pl(safe[3] + 8.0)
        .gap(4.0)
        .fill(k.c.layer_01);

    for tab in SimTab::ALL {
        let active = state.tab == tab;
        let tab_btn = col()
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
                    .font(k.ty.small)
                    .color(if active {
                        k.c.text_accent
                    } else {
                        k.c.text_muted
                    })
                    .truncate(),
            );
        tab_bar = tab_bar.child(tab_btn);
    }

    col()
        .key("ios-sim/workspace/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base)
        .child(topbar)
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
