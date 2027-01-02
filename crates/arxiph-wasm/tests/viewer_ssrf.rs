// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Regression tests ensuring `arxiph-wasm` Send/Request viewer entrypoints reject plaintext,
//! loopback, private, and cloud-metadata link URLs/hints fail-closed before dialing.

#![forbid(unsafe_code)]

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use arxiph_wasm::{
    download_send_entry_bytes, open_request_link_json, open_send_link_json,
    submit_request_link_json,
};
use link_core::{
    LINK_FLAG_COLLECT, LinkFragmentV1, LinkHint, RelayHint, StoreHint, encode_link_url,
};

fn poll_immediate<F: Future>(fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match pin!(fut).poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("expected viewer SSRF validation to fail synchronously"),
    }
}

fn crafted_url(base: &str, flags: u8, hints: Vec<LinkHint>) -> String {
    let raw = hints
        .into_iter()
        .map(|h| h.to_raw().expect("encode raw hint"))
        .collect();
    let frag = LinkFragmentV1 {
        secret: [0x19; 32],
        link_fpr: [0x91; 16],
        flags,
        expires_min: 0,
        hints: raw,
    };
    encode_link_url(base, &frag).expect("encode link url")
}

#[test]
fn viewer_rejects_plaintext_private_loopback_and_metadata_links() {
    let bad_send_urls = [
        crafted_url(
            "http://link.arxiph.com/s/",
            0,
            vec![LinkHint::Relay(RelayHint {
                ws_url: "wss://relay.privatebase.io/v1".to_owned(),
                inbox: [0x01; 16],
            })],
        ),
        crafted_url(
            "https://link.arxiph.com/s/",
            0,
            vec![LinkHint::Store(StoreHint {
                base_url: "http://127.0.0.1:8080/l/v1".to_owned(),
            })],
        ),
        crafted_url(
            "https://link.arxiph.com/s/",
            0,
            vec![LinkHint::Store(StoreHint {
                base_url: "https://169.254.169.254/latest/meta-data".to_owned(),
            })],
        ),
        crafted_url(
            "https://link.arxiph.com/s/",
            0,
            vec![LinkHint::Relay(RelayHint {
                ws_url: "ws://127.0.0.1:9000/v1".to_owned(),
                inbox: [0x02; 16],
            })],
        ),
        crafted_url(
            "https://link.arxiph.com/s/",
            0,
            vec![LinkHint::Lan(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                80,
            ))],
        ),
    ];

    for bad in &bad_send_urls {
        let err = poll_immediate(open_send_link_json(bad.clone(), None, false))
            .expect_err("open_send_link_json must reject SSRF link");
        assert!(
            err.starts_with("E7812:"),
            "expected E7812 malformed rejection for open_send_link_json, got {err}"
        );

        let dl_err = poll_immediate(download_send_entry_bytes(
            bad.clone(),
            None,
            "rows.json".to_owned(),
            false,
        ))
        .expect_err("download_send_entry_bytes must reject SSRF link");
        assert!(
            dl_err.starts_with("E7812:"),
            "expected E7812 malformed rejection for download_send_entry_bytes, got {dl_err}"
        );
    }

    let bad_request_url = crafted_url(
        "https://link.arxiph.com/s/",
        LINK_FLAG_COLLECT,
        vec![LinkHint::Store(StoreHint {
            base_url: "https://169.254.169.254/latest/meta-data".to_owned(),
        })],
    );
    let req_err = poll_immediate(open_request_link_json(bad_request_url.clone(), None, false))
        .expect_err("open_request_link_json must reject metadata store hint");
    assert!(req_err.starts_with("E7812:"), "got {req_err}");

    let sub_err = poll_immediate(submit_request_link_json(
        bad_request_url,
        None,
        "[]".to_owned(),
        false,
    ))
    .expect_err("submit_request_link_json must reject metadata store hint");
    assert!(sub_err.starts_with("E7812:"), "got {sub_err}");
}
