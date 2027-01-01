// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Shared Wave 8 UI components (Seam W8-S2):
//! - [`avatar`]: rounded-square monogram avatars (`32x32` list rows, `44x44` detail header)
//! - [`field_card`]: recessed `.field` containers, `92 pt` labeled inspector rows, and wrapping
//!   tag chips
//! - [`status_pill`]: quiet semantic pills paired with text/icon cues (WCAG 1.4.1)
//! - [`titlebar`]: `38 pt` window-drag strips and titlebar rows honoring Contract §2.3 drag rules

pub mod avatar;
pub mod field_card;
pub mod status_pill;
pub mod titlebar;

pub use avatar::{AvatarSize, monogram_avatar};
pub use field_card::{
    FieldCard, FieldRow, field_card, field_row, scroll_safe_disabled, tag_chips_row,
};
pub use status_pill::{PillTone, status_banner, status_pill};
pub use titlebar::{drag_strip, titlebar_row};
