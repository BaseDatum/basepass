// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Passkey-aware offline Watchtower analysis (`Seam W10-S3` / `G21`).
//!
//! Collects all domains already covered by standalone [`ItemContent::Passkey`] items or
//! login-attached [`LoginItem::passkeys`] and identifies password-only logins whose domain
//! supports passkeys (`WatchtowerIssueKind::PasskeyAvailable`), with zero network I/O and
//! full `wasm32-unknown-unknown` compatibility.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::LazyLock;

use cipharx_core::item::{ItemContent, LoginItem, LoginUri, VaultItem};
use cipharx_core::uri::{MatchMode, extract_primary_domain, registrable_domain};
use url::{Host, Url};

use crate::directory::TwoFactorDirectory;
use crate::offline::{IssueSeverity, WatchtowerFinding, WatchtowerIssueKind};

/// Curated passkey-capable service descriptor stored in `.rodata` for zero-allocation lookup.
struct CuratedPasskeySite {
    domain: &'static str,
    aliases: &'static [&'static str],
    docs_url: &'static str,
}

/// Curated offline passkey enrollment directory covering major consumer, developer, and
/// financial services with official HTTPS passkey setup guides.
const CURATED_PASSKEY_SITES: &[CuratedPasskeySite] = &[
    CuratedPasskeySite {
        domain: "1password.com",
        aliases: &[],
        docs_url: "https://support.1password.com/sign-in-with-passkey/",
    },
    CuratedPasskeySite {
        domain: "adobe.com",
        aliases: &[],
        docs_url: "https://helpx.adobe.com/manage-account/using/sign-in-with-passkeys.html",
    },
    CuratedPasskeySite {
        domain: "amazon.com",
        aliases: &["amazon.co.uk", "amazon.de", "amazon.ca", "amazon.co.jp"],
        docs_url: "https://www.amazon.com/gp/help/customer/display.html?nodeId=G246537898657526",
    },
    CuratedPasskeySite {
        domain: "apple.com",
        aliases: &["icloud.com"],
        docs_url: "https://support.apple.com/en-us/102195",
    },
    CuratedPasskeySite {
        domain: "atlassian.com",
        aliases: &["bitbucket.org", "trello.com"],
        docs_url: "https://support.atlassian.com/atlassian-account/docs/log-in-with-a-passkey/",
    },
    CuratedPasskeySite {
        domain: "bestbuy.com",
        aliases: &[],
        docs_url: "https://www.bestbuy.com/site/help-topics/passkeys/pcmcat1696966623819.c",
    },
    CuratedPasskeySite {
        domain: "binance.com",
        aliases: &[],
        docs_url: "https://www.binance.com/en/support/faq/how-to-create-a-passkey-for-my-binance-account-2409f4c4d03441068a735e86a42b8e2e",
    },
    CuratedPasskeySite {
        domain: "bitwarden.com",
        aliases: &[],
        docs_url: "https://bitwarden.com/help/login-with-passkeys/",
    },
    CuratedPasskeySite {
        domain: "cloudflare.com",
        aliases: &[],
        docs_url: "https://developers.cloudflare.com/fundamentals/setup/account/account-security/2fa/",
    },
    CuratedPasskeySite {
        domain: "coinbase.com",
        aliases: &[],
        docs_url: "https://help.coinbase.com/en/coinbase/getting-started/getting-started-with-coinbase/2-step-verification",
    },
    CuratedPasskeySite {
        domain: "discord.com",
        aliases: &[],
        docs_url: "https://support.discord.com/hc/en-us/articles/219576828-Setting-up-Multi-Factor-Authentication",
    },
    CuratedPasskeySite {
        domain: "dropbox.com",
        aliases: &[],
        docs_url: "https://help.dropbox.com/account-access/enable-two-step-verification",
    },
    CuratedPasskeySite {
        domain: "ebay.com",
        aliases: &["ebay.co.uk", "ebay.de"],
        docs_url: "https://www.ebay.com/help/account/protecting-account/signing-passkey?id=5359",
    },
    CuratedPasskeySite {
        domain: "fastmail.com",
        aliases: &[],
        docs_url: "https://www.fastmail.help/hc/en-us/articles/360060591153-Two-step-verification-2FA",
    },
    CuratedPasskeySite {
        domain: "figma.com",
        aliases: &[],
        docs_url: "https://help.figma.com/hc/en-us/articles/360040518413-Set-up-two-factor-authentication",
    },
    CuratedPasskeySite {
        domain: "github.com",
        aliases: &[],
        docs_url: "https://docs.github.com/en/authentication/authenticating-with-a-passkey/managing-your-passkeys",
    },
    CuratedPasskeySite {
        domain: "gitlab.com",
        aliases: &[],
        docs_url: "https://docs.gitlab.com/ee/user/profile/account/two_factor_authentication.html",
    },
    CuratedPasskeySite {
        domain: "google.com",
        aliases: &["gmail.com", "youtube.com"],
        docs_url: "https://support.google.com/accounts/answer/13548313",
    },
    CuratedPasskeySite {
        domain: "kraken.com",
        aliases: &[],
        docs_url: "https://support.kraken.com/hc/en-us/articles/360000570283-Using-a-Security-Key-for-two-factor-authentication-2FA",
    },
    CuratedPasskeySite {
        domain: "linear.app",
        aliases: &[],
        docs_url: "https://linear.app/docs/account-preferences",
    },
    CuratedPasskeySite {
        domain: "linkedin.com",
        aliases: &[],
        docs_url: "https://www.linkedin.com/help/linkedin/answer/a1667909",
    },
    CuratedPasskeySite {
        domain: "microsoft.com",
        aliases: &["live.com", "outlook.com", "office.com", "xbox.com"],
        docs_url: "https://support.microsoft.com/en-us/account-billing/signing-in-with-a-passkey-09a49a86-ca47-406c-8acc-ed0e3c852c6d",
    },
    CuratedPasskeySite {
        domain: "nintendo.com",
        aliases: &[],
        docs_url: "https://en-americas-support.nintendo.com/app/answers/detail/a_id/63227",
    },
    CuratedPasskeySite {
        domain: "notion.so",
        aliases: &["notion.site"],
        docs_url: "https://www.notion.so/help/account-settings",
    },
    CuratedPasskeySite {
        domain: "nvidia.com",
        aliases: &[],
        docs_url: "https://www.nvidia.com/en-us/account/",
    },
    CuratedPasskeySite {
        domain: "okta.com",
        aliases: &[],
        docs_url: "https://help.okta.com/eu/en/content/topics/end-user/eu-manage-passkey.htm",
    },
    CuratedPasskeySite {
        domain: "openai.com",
        aliases: &["chatgpt.com"],
        docs_url: "https://help.openai.com/en/articles/7967234-enabling-multi-factor-authentication-mfa",
    },
    CuratedPasskeySite {
        domain: "paypal.com",
        aliases: &[],
        docs_url: "https://www.paypal.com/us/cshelp/article/what-is-a-passkey-help965",
    },
    CuratedPasskeySite {
        domain: "playstation.com",
        aliases: &["sony.com"],
        docs_url: "https://www.playstation.com/en-us/passkey/",
    },
    CuratedPasskeySite {
        domain: "proton.me",
        aliases: &["protonmail.com"],
        docs_url: "https://proton.me/support/two-factor-authentication-2fa",
    },
    CuratedPasskeySite {
        domain: "pypi.org",
        aliases: &[],
        docs_url: "https://pypi.org/help/#twofa",
    },
    CuratedPasskeySite {
        domain: "roblox.com",
        aliases: &[],
        docs_url: "https://en.help.roblox.com/hc/en-us/articles/212459863-Add-2-Step-Verification-to-Your-Account",
    },
    CuratedPasskeySite {
        domain: "shopify.com",
        aliases: &[],
        docs_url: "https://help.shopify.com/en/manual/your-account/logging-in/two-step-authentication",
    },
    CuratedPasskeySite {
        domain: "slack.com",
        aliases: &[],
        docs_url: "https://slack.com/help/articles/204509068-Set-up-two-factor-authentication",
    },
    CuratedPasskeySite {
        domain: "stripe.com",
        aliases: &[],
        docs_url: "https://docs.stripe.com/get-started/account/two-step-authentication",
    },
    CuratedPasskeySite {
        domain: "tailscale.com",
        aliases: &[],
        docs_url: "https://tailscale.com/kb/1368/passkeys",
    },
    CuratedPasskeySite {
        domain: "target.com",
        aliases: &[],
        docs_url: "https://help.target.com/help/targetguesthelparticledetail?articleId=ka95d000000gG4RAAU",
    },
    CuratedPasskeySite {
        domain: "tiktok.com",
        aliases: &[],
        docs_url: "https://support.tiktok.com/en/safety-hc/account-and-user-safety/passkey",
    },
    CuratedPasskeySite {
        domain: "uber.com",
        aliases: &[],
        docs_url: "https://help.uber.com/riders/article/passkeys-faq",
    },
    CuratedPasskeySite {
        domain: "vercel.com",
        aliases: &[],
        docs_url: "https://vercel.com/docs/accounts/account-settings#two-factor-authentication",
    },
    CuratedPasskeySite {
        domain: "walmart.com",
        aliases: &[],
        docs_url: "https://www.walmart.com/help/article/passkeys/9e193884795d464ba5674e8a16b08a06",
    },
    CuratedPasskeySite {
        domain: "whatsapp.com",
        aliases: &[],
        docs_url: "https://faq.whatsapp.com/527079382829094",
    },
    CuratedPasskeySite {
        domain: "wordpress.com",
        aliases: &[],
        docs_url: "https://wordpress.com/support/security/two-step-authentication/",
    },
    CuratedPasskeySite {
        domain: "x.com",
        aliases: &["twitter.com"],
        docs_url: "https://help.x.com/en/managing-your-account/how-to-use-passkey",
    },
    CuratedPasskeySite {
        domain: "yahoo.com",
        aliases: &[],
        docs_url: "https://help.yahoo.com/kb/SLN36652.html",
    },
];

/// Lazily parsed bundled 2FA directory reused for `"webauthn"` capability lookups.
static BUNDLED_TWO_FACTOR_DIR: LazyLock<TwoFactorDirectory> =
    LazyLock::new(TwoFactorDirectory::bundled);

/// Collect all normalized domains and RP IDs already protected by at least one active passkey
/// across the vault (both standalone [`ItemContent::Passkey`] items and passkeys attached to
/// [`ItemContent::Login`] items).
///
/// Soft-deleted (trashed) items are skipped.
#[must_use]
pub fn collect_passkey_domains(items: &[VaultItem]) -> HashSet<String> {
    let mut domains = HashSet::new();

    for item in items {
        if item.metadata.is_deleted() {
            continue;
        }
        match &item.payload.content {
            ItemContent::Passkey(pk) => {
                insert_domain_and_registrable(&mut domains, &pk.passkey.rp_id);
                insert_uri_domains(&mut domains, &pk.uris);
                insert_uri_domains(&mut domains, &item.metadata.uris);
                if let Some(primary) = item.metadata.primary_domain.as_deref() {
                    insert_domain_and_registrable(&mut domains, primary);
                }
            }
            ItemContent::Login(login) if !login.passkeys.is_empty() => {
                for pk in &login.passkeys {
                    insert_domain_and_registrable(&mut domains, &pk.rp_id);
                }
                insert_uri_domains(&mut domains, &login.uris);
                insert_uri_domains(&mut domains, &item.metadata.uris);
                if let Some(primary) = item.metadata.primary_domain.as_deref() {
                    insert_domain_and_registrable(&mut domains, primary);
                }
            }
            _ => {}
        }
    }

    domains
}

/// Check whether an active login item can upgrade to a passkey.
///
/// Returns `None` when:
/// - the login already has an attached passkey (`!login.passkeys.is_empty()`),
/// - any of the login's domains is already present in `passkey_domains` (e.g. covered by a
///   standalone passkey item), or
/// - none of the login's domains is known to support passkeys / WebAuthn in our offline
///   directories.
#[must_use]
pub fn check_passkey_adoption(
    item: &VaultItem,
    login: &LoginItem,
    passkey_domains: &HashSet<String>,
) -> Option<WatchtowerFinding> {
    if !login.passkeys.is_empty() {
        return None;
    }

    let uris: &[LoginUri] = if login.uris.is_empty() {
        &item.metadata.uris
    } else {
        &login.uris
    };

    // Gather normalized candidate hosts from the login's URIs and primary domain.
    let mut candidate_hosts: Vec<String> = Vec::with_capacity(uris.len() + 1);
    for entry in uris {
        if matches!(
            entry.match_mode,
            Some(MatchMode::Never | MatchMode::RegularExpression)
        ) {
            continue;
        }
        if let Some(host) = extract_host(&entry.uri) {
            if is_domain_covered(&host, passkey_domains) {
                return None;
            }
            candidate_hosts.push(host);
        }
    }
    if let Some(primary) = item.metadata.primary_domain.as_deref()
        && let Some(norm) = normalize_domain(primary)
    {
        if is_domain_covered(&norm, passkey_domains) {
            return None;
        }
        if !candidate_hosts.contains(&norm) {
            candidate_hosts.push(norm);
        }
    }

    for host in &candidate_hosts {
        if let Some((canonical_domain, docs_url)) = lookup_passkey_support(host) {
            if is_domain_covered(&canonical_domain, passkey_domains) {
                return None;
            }
            return Some(WatchtowerFinding {
                item_id: item.metadata.id,
                item_title: item.metadata.title.clone(),
                severity: IssueSeverity::Info,
                issue: WatchtowerIssueKind::PasskeyAvailable {
                    domain: canonical_domain,
                    docs_url,
                },
            });
        }
    }

    None
}

fn lookup_passkey_support(host: &str) -> Option<(String, Option<String>)> {
    let reg = registrable_domain(host);
    for site in CURATED_PASSKEY_SITES {
        if domain_matches_host(site.domain, host, reg.as_deref())
            || site
                .aliases
                .iter()
                .any(|alias| domain_matches_host(alias, host, reg.as_deref()))
        {
            return Some((site.domain.to_owned(), Some(site.docs_url.to_owned())));
        }
    }

    if let Some(entry) = BUNDLED_TWO_FACTOR_DIR.lookup(host)
        && entry
            .methods
            .iter()
            .any(|method| method.eq_ignore_ascii_case("webauthn"))
    {
        return Some((entry.domain.clone(), entry.docs_url.clone()));
    }

    None
}

fn domain_matches_host(site_domain: &str, host: &str, registrable: Option<&str>) -> bool {
    if host == site_domain || registrable == Some(site_domain) {
        return true;
    }
    host.strip_suffix(site_domain)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

fn is_domain_covered(host: &str, passkey_domains: &HashSet<String>) -> bool {
    if passkey_domains.contains(host) {
        return true;
    }
    if let Some(reg) = registrable_domain(host)
        && passkey_domains.contains(&reg)
    {
        return true;
    }
    // Also check if `host` is an alias of a curated site whose canonical domain is covered.
    let reg = registrable_domain(host);
    for site in CURATED_PASSKEY_SITES {
        if domain_matches_host(site.domain, host, reg.as_deref())
            || site
                .aliases
                .iter()
                .any(|alias| domain_matches_host(alias, host, reg.as_deref()))
        {
            if passkey_domains.contains(site.domain)
                || site
                    .aliases
                    .iter()
                    .any(|alias| passkey_domains.contains(*alias))
            {
                return true;
            }
            break;
        }
    }
    false
}

fn insert_uri_domains(domains: &mut HashSet<String>, uris: &[LoginUri]) {
    for entry in uris {
        if matches!(
            entry.match_mode,
            Some(MatchMode::Never | MatchMode::RegularExpression)
        ) {
            continue;
        }
        if let Some(host) = extract_host(&entry.uri) {
            insert_domain_and_registrable(domains, &host);
        }
        if let Some(primary) = extract_primary_domain(&entry.uri) {
            insert_domain_and_registrable(domains, &primary);
        }
    }
}

fn insert_domain_and_registrable(domains: &mut HashSet<String>, raw: &str) {
    if let Some(norm) = normalize_domain(raw) {
        if let Some(reg) = registrable_domain(&norm) {
            domains.insert(reg);
        }
        domains.insert(norm);
    }
}

fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.starts_with('.')
        || trimmed.contains("..")
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn extract_host(raw_uri: &str) -> Option<String> {
    let trimmed = raw_uri.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = if trimmed.contains("://") {
        Url::parse(trimmed).ok()?
    } else {
        let mut with_scheme = String::with_capacity("https://".len() + trimmed.len());
        with_scheme.push_str("https://");
        with_scheme.push_str(trimmed);
        Url::parse(&with_scheme).ok()?
    };

    if matches!(parsed.scheme(), "androidapp" | "iosapp") {
        return None;
    }

    match parsed.host()? {
        Host::Domain(domain) => {
            let stripped = domain.trim_end_matches('.');
            if stripped.is_empty() || stripped.parse::<IpAddr>().is_ok() {
                None
            } else {
                Some(stripped.to_ascii_lowercase())
            }
        }
        Host::Ipv4(_) | Host::Ipv6(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use cipharx_core::ItemType;
    use cipharx_core::ids::{ItemId, VaultId};
    use cipharx_core::item::{ItemMetadata, ItemPayload, PasskeyItem};
    use cipharx_core::passkey::{BackupFlags, PasskeyAlgorithm, StoredPasskey};
    use cipharx_crypto::secret::{SecretString, secret_bytes};

    use super::*;

    const NOW_MS: u64 = 1_798_588_800_000;

    fn test_vault_id() -> VaultId {
        VaultId::new_v7(NOW_MS, [7; 10])
    }

    fn make_passkey(rp_id: &str) -> StoredPasskey {
        StoredPasskey {
            credential_id: vec![1, 2, 3, 4],
            rp_id: rp_id.to_owned(),
            rp_name: Some(rp_id.to_owned()),
            user_handle: Some(vec![9, 9]),
            user_name: Some("alice@example.com".to_owned()),
            display_name: Some("Alice".to_owned()),
            algorithm: PasskeyAlgorithm::Es256,
            private_key: secret_bytes(vec![0xaa; 32]),
            sign_count: 1,
            backup_flags: BackupFlags {
                eligible: true,
                backed_up: true,
            },
            created_at_ms: NOW_MS as i64,
            prf_seeds: None,
        }
    }

    fn make_standalone_passkey_item(seed: u8, rp_id: &str, uri: &str) -> VaultItem {
        let id = ItemId::new_v7(NOW_MS, [seed; 10]);
        let meta = ItemMetadata::new(id, test_vault_id(), ItemType::Passkey, rp_id, NOW_MS);
        let payload = ItemPayload::new(ItemContent::Passkey(Box::new(PasskeyItem {
            passkey: make_passkey(rp_id),
            uris: vec![LoginUri::new(uri, None)],
        })));
        let mut item = VaultItem::new(meta, payload).unwrap();
        item.sync_metadata_from_payload();
        item
    }

    fn make_login_item(seed: u8, title: &str, uri: &str, with_passkey: bool) -> VaultItem {
        let id = ItemId::new_v7(NOW_MS, [seed; 10]);
        let meta = ItemMetadata::new(id, test_vault_id(), ItemType::Login, title, NOW_MS);
        let login = LoginItem {
            username: Some("alice".to_owned()),
            password: Some(SecretString::from("Str0ng!Pass#2026$Xy")),
            uris: vec![LoginUri::new(uri, None)],
            passkeys: if with_passkey {
                vec![make_passkey("github.com")]
            } else {
                Vec::new()
            },
            ..LoginItem::default()
        };
        let mut item =
            VaultItem::new(meta, ItemPayload::new(ItemContent::Login(Box::new(login)))).unwrap();
        item.sync_metadata_from_payload();
        item
    }

    #[test]
    fn curated_passkey_sites_all_use_https_docs_and_lowercase_domains() {
        let mut seen = HashSet::new();
        for site in CURATED_PASSKEY_SITES {
            assert_eq!(site.domain, site.domain.to_ascii_lowercase());
            assert!(
                seen.insert(site.domain),
                "duplicate curated passkey site: {}",
                site.domain
            );
            assert!(
                site.docs_url.starts_with("https://"),
                "passkey docs_url must use https: {}",
                site.docs_url
            );
        }
    }

    #[test]
    fn collect_passkey_domains_reads_standalone_and_attached_and_skips_trashed() {
        let standalone =
            make_standalone_passkey_item(1, "github.com", "https://login.github.com/session");
        let attached = make_login_item(2, "GitHub Attached", "https://github.com/login", true);
        let mut trashed =
            make_standalone_passkey_item(3, "google.com", "https://accounts.google.com/");
        trashed.metadata.deleted_at_ms = Some(NOW_MS);

        let domains = collect_passkey_domains(&[standalone, attached, trashed]);
        assert!(domains.contains("github.com"));
        assert!(domains.contains("login.github.com"));
        assert!(!domains.contains("google.com"));
    }

    #[test]
    fn check_passkey_adoption_flags_supported_login_and_suppresses_when_covered() {
        let gh_login = make_login_item(10, "GitHub", "https://github.com/login", false);
        let ItemContent::Login(ref login_data) = gh_login.payload.content else {
            unreachable!();
        };

        let empty = HashSet::new();
        let finding = check_passkey_adoption(&gh_login, login_data, &empty)
            .expect("github.com supports passkeys");
        assert_eq!(finding.severity, IssueSeverity::Info);
        assert!(matches!(
            finding.issue,
            WatchtowerIssueKind::PasskeyAvailable { ref domain, ref docs_url }
                if domain == "github.com" && docs_url.as_deref().is_some_and(|u| u.starts_with("https://"))
        ));

        // Standalone passkey for github.com suppresses the adoption finding.
        let standalone = make_standalone_passkey_item(11, "github.com", "https://github.com");
        let covered = collect_passkey_domains(&[standalone]);
        assert!(check_passkey_adoption(&gh_login, login_data, &covered).is_none());

        // Unknown domain emits no finding.
        let unknown = make_login_item(12, "Internal", "https://unlisted.example.invalid", false);
        let ItemContent::Login(ref unknown_login) = unknown.payload.content else {
            unreachable!();
        };
        assert!(check_passkey_adoption(&unknown, unknown_login, &empty).is_none());
    }
}
