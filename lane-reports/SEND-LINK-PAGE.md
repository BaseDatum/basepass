<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Send link & Send page (branch `send-link-and-page`)

Private Base reference: `BaseDatum/privatebase` at `66a716ba` (same engine code as Arxiph's pin `9f0ea853` for every file cited below).

## Summary

| Problem | Where it was caused | Status |
| :--- | :--- | :--- |
| Sends made with no Virtual Device were "Same Network Only" with an `http://<lan-ip>:47474/#…` URL | Arxiph never set `LinkConfig.relay_ws_url` | **Fixed in Arxiph.** The same Send is now `WhileYourDevicesAreOnline` with an `https://link.arxiph.com/s/#1…` URL; checked end to end against the live relay and the live `link.arxiph.com` |
| Copied link ≠ displayed link | The app made up the displayed text | **Fixed.** Display, Copy, QR and share all come from the one real URL; only the key is masked on screen |
| Recipient page showed a raw `send_payloads` table | Every Send opens in Private Base's stock viewer, which shows a `rows` link as tables. Arxiph cannot change what that viewer renders | **Arxiph page built and verified. Going live needs Private Base** (see "Needs Private Base") |

## Bug 1 and the LAN-only label: root cause

1. **Why the link was LAN-only.** Private Base puts a relay hint in a link only when the browser WebSocket URL of a relay is known. In `crates/sync-engine/src/links/core.rs:138` it sets `let relay = env.relay_ws_url.is_some() && options.reach != LinkReach::SameNetwork;`. `env.relay_ws_url` comes from `links/hub.rs:461` `resolve_relay_ws_url`, which reads `LinkConfig.relay_ws_url` or else the env var `PRIVATEBASE_RELAY_WS_URL`. It is never taken from the native `tls://` sync relay; `docs/contract-share-links.md:44` documents that it is "Not derivable".
   - Arxiph gave the engine only `tls://relay-0.fra1.relay.privatebase.io:7443` (`crates/arxiph-core/src/project.rs:29`) as the sync relay. It never set `relay_ws_url`: on `origin/main` the only `relay_ws_url` writes are in tests, and `vault.rs:950` sets only `hosted_viewer_host`.
   - So the inputs were `lan=true, relay=false, store=false`. `compute_availability` (`core.rs:65-82`) returned `SameNetworkOnly`, and `core.rs:292-298` then returned the **LAN URL as the link URL**.
   - The existing test `default_send_uses_devices_with_no_vd_configured_…` set `relay_ws_url` by hand, which hid the gap.
   - It did not depend on sync being healthy, on the relay being up, or on the link host. Creating a link never contacts the relay.
2. **Why the copied link differed from the displayed one.** On `origin/main`, `crates/arxiph-app/src/views/sends.rs:463-467` built the on-screen text as `format!("{DEFAULT_LINK_HOST}/s/{pb_link_id}#••••")`, a made-up string: the link id never appears in a real URL. Meanwhile Copy (`:461`, `:1439`) and the QR code (`:1428`) used the real `created.url`, which for the reason in item 1 was the LAN URL. The LAN URL did open the Send only because the sender's Mac serves the stock viewer on port 47474 (`lan_http.rs:142,232`).
3. **Is a relay-backed `https://link.arxiph.com/s/` link supported with no Virtual Device?** Yes. It is `LinkReach::Devices` plus a relay hint: the sender's devices answer over the relay inbox (`links/relay_serve.rs`) whenever sync is running, and the browser reaches them over `wss://` (`link-web`). Each hosted relay pod `relay-<n>.<zone>:7443` has its browser listener at `wss://ws-<n>.<zone>/relay` (`deploy/kustomize/base/relay/statefulset.yaml:98`). `wss://ws-0.fra1.relay.privatebase.io/relay` answers `101 Switching Protocols`. The sender must subscribe on the same pod the browser posts to, so only that exact pairing is derived.

### What changed

- `crates/arxiph-core/src/project.rs:81` adds `hosted_relay_ws_url(endpoint)`. It maps `tls://relay-<n>.<zone>.relay.privatebase.io:<port>` to `wss://ws-<n>.<zone>.relay.privatebase.io/relay` and returns `None` for anything else: plaintext, non-hosted, IP, or look-alike hosts. Self-hosters keep `PRIVATEBASE_RELAY_WS_URL`.
- `crates/arxiph-store/src/vault.rs:465-483`: `ArxiphVault::open` and the join path in `sync_control.rs` derive the URL from the configured sync relay. They set `LinkConfig.relay_ws_url` when it is unset, and `initialize_unlocked` re-applies it on every unlock. This covers the desktop app, CLI and `arxiph-ffi`, which all open vaults through `ArxiphVault::open`. `arxiph-ffi` has no Send API today; iOS and Android get the same link config through the store.
- `crates/arxiph-store/src/sends/mod.rs:193,200` adds `CreatedSend::display_url()` and `link_display_text(url)`. They return the real URL with only the `#` key masked, for example `https://link.arxiph.com/s/#••••••••`.
- `crates/arxiph-app/src/views/sends.rs` (Rune UI, following the rune skill): the link well shows `created.display_url()`, the same URL that Copy, QR and "Send to a contact" use. If a link still comes back `SameNetworkOnly` (no relay configured), a warning callout, "Local Network Only", says plainly that it only opens on the sender's network and explains why. This is in the card and in the QR dialog.
- CLI needed no change: it prints `created.url`, which is now the https URL.

## Bug 2: root cause

- The page the owner saw is Private Base's stock viewer, not Arxiph's. For a `rows` link it always renders tables: `crates/link-viewer/web/viewer.js:665`, then `buildRowsView` at `:345`, which prints the table name, column names and every cell. Sends are `LinkTarget::row("send_payloads", …)` (`crates/arxiph-store/src/sends/mod.rs`), so the recipient sees `send_payloads` / `payload_json`.
- **On `link.arxiph.com`:** Private Base serves only its stock bundle. Apps can brand it only with a signed **Theme** or **Kit** release (`crates/link-core/src/viewer_release.rs:52-57`; the `Bundle` kind no longer exists). Kits can arrange and style the page, but the `content` component, which holds the decrypted tables and files, "is never styleable by the kit" (`website/docs/guides/share-page-kit.md` §4). So even a published and pinned Arxiph theme would still show the table.
  - In any case nothing is pinned today. `BrandedViewerConfig::key_id` defaults to `None`, and `apply_to_vault` is never called by the app.
- **On the LAN path:** `lan_http.rs:142,232` serves `link_viewer_assets` compiled into Private Base. Arxiph has no hook to replace them.
- Arxiph's own page (`web/send/`, over `arxiph-wasm::viewer`) was never deployed anywhere. `web/README.md` calls it a local verification harness, and Arxiph ships no server.

### What changed (the Arxiph Send page)

- `web/send/index.html`, `index.ts`, `send.css` were rewritten, and `web/send/view_model.ts` is new (pure, tested).
  - **Brand:** the repo's lockup PNGs (`web/branded-viewer/assets/logo{,-dark}.png`, "Arx" in the accent colour, "iph" in the text colour), Faience tokens from `web/tokens/arxiph.css`, light and dark following the system, a toggle, and high-contrast tokens.
  - **Text Send:** the title, then the message in a readable block with **Copy**.
  - **Login Send:** Username, Password (concealed, with **Show/Hide** and **Copy** on each field), and Notes.
  - **File Send:** file name, friendly type and size ("PDF document · 2.5 MB"), and **Download**.
  - **Unknown kind or newer payload schema:** "This Send needs a newer page", never a dump. `arxiph-wasm` no longer rejects newer `schema_version`s as tampering.
  - **Plain-language facts:** expiry ("Stops working 8 Jan 2027, 09:00 (in 7 days)"), "The sender chose not to show their name" when `hide_sender` is set, and the view-only snapshot state.
  - **States** (`web/send/portal.ts` `describeSendError`): expired, withdrawn, already opened or view limit reached, wrong or missing password, incomplete or damaged link, failed verification, **sender's device offline** (with Try again), and too many attempts.
  - There are no table names, column names, ids, locators, schema versions or JSON anywhere.
  - **Accessibility:** semantic headings with focus moved to them, labelled buttons (`aria-label`, `aria-pressed`), a polite live region for Copied, Downloaded and opened announcements, 44 px touch targets, visible focus rings, and reduced motion respected.
  - **Privacy and security:** no third-party requests and no web fonts. The strict CSP is unchanged. It uses `textContent` only, does no storage, scrubs `#` before anything else runs, and decrypts in the browser.
- **Fix:** the page used same-origin LAN fetches whenever it was served over `http:`. It now does so only when the page origin *is* one of the link's LAN hints, as `link-web` requires. Otherwise it uses relay or store hints.
- **Request links:** not changed. `web/request/` is a separate template; the production request form is Private Base's stock page.

## Verified

| Check | Result |
| :--- | :--- |
| `cargo test -p arxiph-core` | green (incl. `hosted_relay_ws_url` mapping and negative cases) |
| `cargo test -p arxiph-store` | green (all suites) |
| New: `send_with_hosted_relay_configured_is_not_same_network_only` | green. Before the fix it fails with `left: SameNetworkOnly, right: WhileYourDevicesAreOnline` (reproduced by disabling the fix) |
| New: `link_display_text_keeps_host_and_path_and_masks_only_the_key` | display == copied up to `#`, key never shown |
| `cargo test -p arxiph-wasm` | green |
| `cargo test -p arxiph-app --no-fail-fast` | 23 test binaries green; 1 failure `onboarding_flow::security_key_enrollment_prompts_for_master_password_and_sends_some_password` (`settings/prf-enroll-btn` not found) is pre-existing and unrelated: it fails identically with this branch's `views/sends.rs` change stashed |
| `cargo clippy -p arxiph-core -p arxiph-store -p arxiph-wasm -p arxiph-app --all-targets -- -D warnings`, `cargo fmt --check` | clean |
| `node --experimental-strip-types --test web/tests/*.test.ts` | 19/19. New `send_view.test.ts` covers rendering of text, login and file Sends, unknown kinds and newer schemas, fallback title, size and expiry formatting, and every failure state in plain words; it also asserts no internal names or JSON leak into the view |
| **Real end to end** (`crates/arxiph-store/tests/live_relay_send.rs`, ignored by default) | A throwaway vault (temp dir, in-memory keystore, no Virtual Device, hosted relay) created a text Send. Result: `WhileYourDevicesAreOnline`, displayed link `https://link.arxiph.com/s/#••••••••`. The URL went only to a 0600 temp file, never to logs. The built page, served on loopback, opened it in headless Chromium **over `wss://ws-0.fra1…` (no LAN request)** and rendered it. The same URL also opened on the live `https://link.arxiph.com/s/` |

**`link.arxiph.com/s/` 404 (orchestrator question).** This was edge propagation, not by design. A few minutes after `share_links_enabled` was turned on, `GET /s/`, `/s/index.html` and `/s/viewer/viewer.js` all returned `200` (7 090 B index). A real link from the fixed code opened there end to end: header, Open, decrypted. It showed the stock table, which is Bug 2.

### Screenshots (`lane-reports/send-page-snaps/`)

- **Real Send, opened:** `text-send-{desktop,phone}-{light,dark}.webp`.
- **Real Send, before Open:** `ready-{desktop,phone}-{light,dark}.webp`.
- **Each kind and state, with the real page and a stubbed decrypt bridge:** `fixture-{credential,file,unknown,expired,used,offline,wrongpw}-{desktop-light,phone-dark}.webp`.
- **Current production page, same real link:** `before-link-arxiph-com-stock-viewer.png`, the stock viewer dumping `send_payloads`.

## Needs Private Base / the owner

1. **The Arxiph Send page cannot be served at `link.arxiph.com` today.** Private Base serves only its stock viewer there, and neither a signed Theme nor a Kit can change how decrypted content is drawn. Options:
   - **(a) Recommended, a Private Base change:** the stock viewer renders a typed "secret card" content kind instead of tables, either as a documented rows convention or as a new `application/vnd.privatebase.card+json` entry with title, labelled fields with a concealed flag, notes and files. Arxiph would switch the Send payload to it, and Kits could style it. This is generic, so other apps get it too.
   - **(b) A Private Base change:** let an app serve its own signed code bundle on its **own** custom domain (the old v1.1 "Bundle on app-owned origin" plan). Arxiph would publish `web/dist/send` to `link.arxiph.com` as is.
   - **(c) Owner decision, conflicts with "no server":** host `web/dist/send` as static files on an Arxiph-owned origin.
   - Until one of these lands, recipients keep seeing the stock table. The link itself now works anywhere, which it did not before.
2. **Branded theme pinning.** No viewer signing key is pinned (`ARXIPH_PRIVATEBASE_VIEWER_KEY_ID` unset, `apply_to_vault` unused). Pinning it only changes colours, logo and copy on the stock page. The owner step is `pb viewer keys create`, then `keys register`, then `web/branded-viewer/scripts/publish-viewer.sh`, then setting the key id.
3. **No sender name in Sends.** The payload carries no sender name (only `hide_sender`), so the page shows who sent it only by omission. Adding it needs a product decision on which identity to show (handle or display name) and a payload field.
4. **Relay pairing rule.** The derived `wss://ws-<n>…` mirrors Private Base's deploy convention. A supported engine-side derivation or a published mapping would be more robust.
