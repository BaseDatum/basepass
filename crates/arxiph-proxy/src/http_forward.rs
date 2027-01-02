// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! HTTP request forwarding, host/scheme/port/path policy enforcement, credential injection,
//! upstream TLS/TCP dispatch, and defense-in-depth response header & body scrubbing.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;

use arxiph_crypto::secret::{ExposeSecret, SecretString};
use rustls::pki_types::ServerName;
use tokio::io::AsyncWrite;
use tokio_rustls::TlsConnector;

use crate::http_inject::{
    InjectionError, apply_injection_mode, collect_cx_references, replace_reference_in_request,
};
use crate::http_proxy_config::UpstreamTlsRouter;
use crate::http_wire::{
    HttpMessage, has_non_identity_content_encoding, read_http_message,
    validate_and_canonicalize_host_header, write_http_message, write_simple_http_response,
};
use crate::policy::{InjectionMode, PolicyEngine, ProxyAuditAction, SeatGrant, SecretResolver};
use crate::scrub::{scrub_response_body, scrub_response_headers};
use crate::sigv4::is_aws_sigv4_authorization;
use crate::ssrf::{UpstreamConnectError, connect_upstream_tcp};

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_http_request<W: AsyncWrite + Unpin>(
    client_writer: &mut W,
    mut req: HttpMessage,
    grant: &SeatGrant,
    host: &str,
    port: u16,
    use_upstream_tls: bool,
    policy: &PolicyEngine,
    resolver: &Arc<dyn SecretResolver>,
    upstream_tls: &UpstreamTlsRouter,
    overrides: &HashMap<String, SocketAddr>,
) -> Result<(), String> {
    let mut parts = req.start_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_owned();
    let mut target = parts.next().unwrap_or("/").to_owned();
    let version = parts.next().unwrap_or("HTTP/1.1").to_owned();
    let path_only = target.split('?').next().unwrap_or("/").to_owned();
    let scheme = if use_upstream_tls { "https" } else { "http" };

    req.headers.retain(|(k, _)| {
        !k.eq_ignore_ascii_case("proxy-authorization")
            && !k.eq_ignore_ascii_case("proxy-connection")
    });

    // Enforce Host header binding against (host, port) to prevent CDN domain fronting.
    if let Err(reason) =
        validate_and_canonicalize_host_header(&mut req.headers, host, port, use_upstream_tls)
    {
        policy.record_audit(
            grant,
            "host_header",
            host,
            &method,
            &path_only,
            ProxyAuditAction::BlockedHostMismatch,
            &reason,
        );
        write_simple_http_response(client_writer, "403 Forbidden", &[], &reason).await?;
        return Ok(());
    }

    // 1. Scan for ANY `cx://...` references in URI, headers, and UTF-8 body.
    let cx_refs = collect_cx_references(&target, &req.headers, &req.body);

    // Refuse plaintext HTTP for any request carrying cx:// references OR targeting a secret-bound host.
    if !use_upstream_tls && (!cx_refs.is_empty() || policy.has_any_rule_for_host(host)) {
        let reason =
            "Blocked: secret injection requires HTTPS (TLS); refusing plaintext HTTP.".to_owned();
        policy.record_audit(
            grant,
            cx_refs
                .first()
                .map(String::as_str)
                .unwrap_or("plaintext_http"),
            host,
            &method,
            &path_only,
            ProxyAuditAction::BlockedHostMismatch,
            &reason,
        );
        write_simple_http_response(client_writer, "403 Forbidden", &[], &reason).await?;
        return Ok(());
    }

    let mut injected_secrets: Vec<(String, SecretString)> = Vec::new();
    let mut applied_rule_ids: HashSet<String> = HashSet::new();

    for cx_ref in cx_refs {
        let Some(rule) = policy.find_rule_by_ref(&cx_ref) else {
            policy.record_audit(
                grant,
                &cx_ref,
                host,
                &method,
                &path_only,
                ProxyAuditAction::BlockedHostMismatch,
                "reference has no rule bound to destination host",
            );
            write_simple_http_response(
                client_writer,
                "403 Forbidden",
                &[],
                &format!("Blocked: secret reference '{cx_ref}' is not bound to host '{host}'."),
            )
            .await?;
            return Ok(());
        };
        if !rule.matches_endpoint(scheme, host, port, &path_only) {
            policy.record_audit(
                grant,
                &rule.name,
                host,
                &method,
                &path_only,
                ProxyAuditAction::BlockedHostMismatch,
                "reference sent to unbound scheme/host/port/path",
            );
            write_simple_http_response(
                client_writer,
                "403 Forbidden",
                &[],
                &format!(
                    "Blocked: secret '{}' is not bound to '{scheme}://{host}:{port}{path_only}'.",
                    rule.name
                ),
            )
            .await?;
            return Ok(());
        }
        if let Err(reason) = policy
            .authorize_rule_use_for_endpoint(grant, &rule, scheme, host, port, &method, &path_only)
            .await
        {
            write_simple_http_response(client_writer, "403 Forbidden", &[], &reason).await?;
            return Ok(());
        }
        if resolver.is_locked() {
            policy.record_audit(
                grant,
                &rule.name,
                host,
                &method,
                &path_only,
                ProxyAuditAction::BlockedLocked,
                "vault is locked",
            );
            write_simple_http_response(
                client_writer,
                "503 Service Unavailable",
                &[],
                "Arxiph vault is locked.",
            )
            .await?;
            return Ok(());
        }
        let secret = match resolver.resolve(&rule.secret_ref) {
            Ok(s) => s,
            Err(err) => {
                write_simple_http_response(
                    client_writer,
                    "502 Bad Gateway",
                    &[],
                    &format!("Unable to resolve secret '{}': {err}", rule.name),
                )
                .await?;
                return Ok(());
            }
        };
        replace_reference_in_request(
            &cx_ref,
            secret.expose_secret(),
            &mut target,
            &mut req.headers,
            &mut req.body,
        );
        policy.record_audit(
            grant,
            &rule.name,
            host,
            &method,
            &path_only,
            ProxyAuditAction::Injected,
            "replaced cx:// reference on bound host",
        );
        injected_secrets.push((rule.secret_ref.clone(), secret));
        applied_rule_ids.insert(rule.id.clone());
    }

    // 2. Apply matching host/scheme/port/path-bound injection rules.
    let rules = policy.matching_rules_for_endpoint(grant, scheme, host, port, &path_only);

    // Strip client `Accept-Encoding` and force `identity` BEFORE SigV4 signing whenever secrets
    // will be injected so upstream returns an uncompressed scrubbable body.
    if !injected_secrets.is_empty() || !rules.is_empty() {
        req.headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case("accept-encoding"));
        req.headers
            .push(("Accept-Encoding".to_owned(), "identity".to_owned()));
    }

    for rule in rules {
        if matches!(rule.injection, InjectionMode::ReplaceRef) {
            continue;
        }
        if matches!(rule.injection, InjectionMode::AwsSigV4 { .. })
            && !req.headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("authorization") && is_aws_sigv4_authorization(v)
            })
        {
            continue;
        }
        if applied_rule_ids.contains(&rule.id) {
            continue;
        }
        if let Err(reason) = policy
            .authorize_rule_use_for_endpoint(grant, &rule, scheme, host, port, &method, &path_only)
            .await
        {
            write_simple_http_response(client_writer, "403 Forbidden", &[], &reason).await?;
            return Ok(());
        }
        if resolver.is_locked() {
            policy.record_audit(
                grant,
                &rule.name,
                host,
                &method,
                &path_only,
                ProxyAuditAction::BlockedLocked,
                "vault is locked",
            );
            write_simple_http_response(
                client_writer,
                "503 Service Unavailable",
                &[],
                "Arxiph vault is locked.",
            )
            .await?;
            return Ok(());
        }
        let secret = match resolver.resolve(&rule.secret_ref) {
            Ok(s) => s,
            Err(err) => {
                write_simple_http_response(
                    client_writer,
                    "502 Bad Gateway",
                    &[],
                    &format!("Unable to resolve secret '{}': {err}", rule.name),
                )
                .await?;
                return Ok(());
            }
        };
        if let Err(err) = apply_injection_mode(
            &rule,
            &secret,
            &method,
            host,
            port,
            use_upstream_tls,
            &mut target,
            &mut req.headers,
            &req.body,
        ) {
            match err {
                InjectionError::Forbidden(reason) => {
                    policy.record_audit(
                        grant,
                        &rule.name,
                        host,
                        &method,
                        &path_only,
                        ProxyAuditAction::BlockedUnauthorized,
                        &reason,
                    );
                    write_simple_http_response(client_writer, "403 Forbidden", &[], &reason)
                        .await?;
                    return Ok(());
                }
                InjectionError::Internal(msg) => {
                    write_simple_http_response(client_writer, "502 Bad Gateway", &[], &msg).await?;
                    return Err(msg);
                }
            }
        }
        policy.record_audit(
            grant,
            &rule.name,
            host,
            &method,
            &path_only,
            ProxyAuditAction::Injected,
            "injected credential on bound host",
        );
        injected_secrets.push((rule.secret_ref.clone(), secret));
        applied_rule_ids.insert(rule.id.clone());
    }

    if !use_upstream_tls && !injected_secrets.is_empty() {
        let msg = "Blocked: refusing plaintext HTTP transmission of injected secrets.".to_owned();
        write_simple_http_response(client_writer, "403 Forbidden", &[], &msg).await?;
        return Err(msg);
    }

    req.start_line = format!("{method} {target} {version}");
    req.headers.retain(|(k, _)| {
        !k.eq_ignore_ascii_case("content-length")
            && !k.eq_ignore_ascii_case("transfer-encoding")
            && !k.eq_ignore_ascii_case("connection")
    });
    if !req.body.is_empty() || matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
        req.headers
            .push(("Content-Length".to_owned(), req.body.len().to_string()));
    }
    req.headers
        .push(("Connection".to_owned(), "close".to_owned()));

    // 3. Connect upstream (with SSRF IP validation) and forward over TLS or plain TCP.
    let tcp = match connect_upstream_tcp(host, port, overrides).await {
        Ok(stream) => stream,
        Err(UpstreamConnectError::SsrfBlocked(reason)) => {
            policy.record_audit(
                grant,
                "upstream_connect",
                host,
                &method,
                &path_only,
                ProxyAuditAction::BlockedUnauthorized,
                &reason,
            );
            write_simple_http_response(client_writer, "403 Forbidden", &[], &reason).await?;
            return Ok(());
        }
        Err(UpstreamConnectError::ConnectFailed(err)) => {
            write_simple_http_response(client_writer, "502 Bad Gateway", &[], &err).await?;
            return Err(err);
        }
    };

    let upstream_resp = if use_upstream_tls {
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|e| format!("invalid TLS ServerName '{host}': {e}"))?;
        let effective_policy = upstream_tls.policy_for_host(host);
        let connector = TlsConnector::from(upstream_tls.config_for_host(host));
        let mut tls_up = match connector.connect(server_name, tcp).await {
            Ok(stream) => stream,
            Err(err) => {
                let msg = crate::tls::format_upstream_tls_error(host, effective_policy, &err);
                if effective_policy.is_strict() {
                    policy.record_audit(
                        grant,
                        "upstream_tls",
                        host,
                        &method,
                        &path_only,
                        ProxyAuditAction::BlockedClassicalTls,
                        &msg,
                    );
                }
                let _ =
                    write_simple_http_response(client_writer, "502 Bad Gateway", &[], &msg).await;
                return Err(msg);
            }
        };
        if let Some(group) = tls_up
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name())
        {
            policy.record_negotiated_tls(
                grant,
                "upstream_tls",
                host,
                &method,
                &path_only,
                "Outbound Proxy",
                group,
            );
        }
        write_http_message(&mut tls_up, &req).await?;
        read_http_message(&mut tls_up, true)
            .await?
            .ok_or_else(|| "empty response from upstream TLS server".to_owned())?
    } else {
        let mut tcp = tcp;
        write_http_message(&mut tcp, &req).await?;
        read_http_message(&mut tcp, true)
            .await?
            .ok_or_else(|| "empty response from upstream HTTP server".to_owned())?
    };

    // 4. Defense-in-depth scrubbing of response headers AND body (fail closed on compressed body).
    let mut final_resp = upstream_resp;
    if !injected_secrets.is_empty() {
        if has_non_identity_content_encoding(&final_resp.headers) {
            let reason = "Blocked: upstream returned compressed Content-Encoding while secret scrubbing is active.".to_owned();
            policy.record_audit(
                grant,
                "response_scrub",
                host,
                &method,
                &path_only,
                ProxyAuditAction::BlockedUnauthorized,
                &reason,
            );
            write_simple_http_response(client_writer, "502 Bad Gateway", &[], &reason).await?;
            return Ok(());
        }
        scrub_response_headers(&mut final_resp.headers, &injected_secrets);
        if !final_resp.body.is_empty() {
            final_resp.body = scrub_response_body(&final_resp.body, &injected_secrets);
        }
    }
    final_resp.headers.retain(|(k, _)| {
        !k.eq_ignore_ascii_case("content-length")
            && !k.eq_ignore_ascii_case("transfer-encoding")
            && !k.eq_ignore_ascii_case("connection")
    });
    final_resp.headers.push((
        "Content-Length".to_owned(),
        final_resp.body.len().to_string(),
    ));
    final_resp
        .headers
        .push(("Connection".to_owned(), "close".to_owned()));

    write_http_message(client_writer, &final_resp).await
}
