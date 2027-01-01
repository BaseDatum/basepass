// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Unit tests for core handle grammar, security codes, contact links, delivery notes,
//! and contact QR classification (contract §11.1, §11.2, §14 H-01).

use arxiph_core::contact_qr::{
    ContactQrPayload, LAN_PAIR_PREFIX, VERIFY_QR_PREFIX, classify_contact_payload,
};
use arxiph_core::handles::{
    AGENT_ADDRESS_SUFFIX, CONTACT_LINK_APP_URI_PREFIX, CONTACT_LINK_HOST,
    CONTACT_LINK_HTTPS_PREFIX, DELIVERY_NOTE_MAX_BYTES, DELIVERY_NOTE_PREFIX,
    DELIVERY_TITLE_MAX_BYTES, DeliveryKind, DeliveryNote, HANDLE_INPUT_MAX_LEN, HandleInputError,
    MSG_AGENT_ADDRESS_NOT_CLAIMABLE, MSG_AGENT_SUFFIX_RESERVED, MSG_EMPTY, MSG_NON_ASCII,
    MSG_NOT_A_CONTACT_PAYLOAD, MSG_TOO_LONG, MSG_WHITESPACE, RESERVED_HUMAN_SUFFIX,
    RecipientAddress, SECURITY_CODE_DIGITS, SECURITY_CODE_GROUP, check_claimable_by_human,
    contact_link_https, decode_delivery_note, display_agent_address, display_handle,
    encode_delivery_note, format_security_code, is_contact_link, parse_recipient,
    security_code_groups,
};

#[test]
fn parse_recipient_strips_at_lowercases_and_detects_agent() {
    assert_eq!(
        parse_recipient("  @Alice  "),
        Ok(RecipientAddress {
            handle: "alice".to_owned(),
            for_agent: false,
        })
    );
    assert_eq!(
        parse_recipient("Sky.42"),
        Ok(RecipientAddress {
            handle: "sky.42".to_owned(),
            for_agent: false,
        })
    );
    assert_eq!(
        parse_recipient("  @Sky-AGENT \n"),
        Ok(RecipientAddress {
            handle: "sky".to_owned(),
            for_agent: true,
        })
    );
    assert_eq!(
        parse_recipient("alice_1-agent"),
        Ok(RecipientAddress {
            handle: "alice_1".to_owned(),
            for_agent: true,
        })
    );
    assert_eq!(AGENT_ADDRESS_SUFFIX, "-agent");
    assert_eq!(RESERVED_HUMAN_SUFFIX, "_agent");
}

#[test]
fn parse_recipient_rejects_empty_whitespace_non_ascii_and_overlong() {
    assert_eq!(parse_recipient(""), Err(HandleInputError::Empty));
    assert_eq!(parse_recipient("   \t\n "), Err(HandleInputError::Empty));
    assert_eq!(parse_recipient("@"), Err(HandleInputError::Empty));
    assert_eq!(parse_recipient("  @  "), Err(HandleInputError::Empty));

    assert_eq!(parse_recipient("al ice"), Err(HandleInputError::Whitespace));
    assert_eq!(
        parse_recipient("@ alice"),
        Err(HandleInputError::Whitespace)
    );
    assert_eq!(
        parse_recipient("alice\tbob"),
        Err(HandleInputError::Whitespace)
    );

    assert_eq!(parse_recipient("alicé"), Err(HandleInputError::NonAscii));
    assert_eq!(parse_recipient("@🦀"), Err(HandleInputError::NonAscii));

    let exact_max = "a".repeat(HANDLE_INPUT_MAX_LEN);
    assert!(parse_recipient(&exact_max).is_ok());
    assert!(parse_recipient(&format!("@{exact_max}")).is_ok());

    let overlong = "a".repeat(HANDLE_INPUT_MAX_LEN + 1);
    assert_eq!(parse_recipient(&overlong), Err(HandleInputError::TooLong));

    assert_eq!(HandleInputError::Empty.message(), MSG_EMPTY);
    assert_eq!(HandleInputError::Empty.to_string(), MSG_EMPTY);
    assert_eq!(HandleInputError::Whitespace.message(), MSG_WHITESPACE);
    assert_eq!(HandleInputError::NonAscii.message(), MSG_NON_ASCII);
    assert_eq!(HandleInputError::TooLong.message(), MSG_TOO_LONG);
    assert_eq!(
        HandleInputError::AgentSuffixReserved.message(),
        MSG_AGENT_SUFFIX_RESERVED
    );
    assert_eq!(
        HandleInputError::AgentAddressNotClaimable.message(),
        MSG_AGENT_ADDRESS_NOT_CLAIMABLE
    );
    assert_eq!(
        MSG_NOT_A_CONTACT_PAYLOAD,
        "That isn't a handle, contact link or contact QR code."
    );
}

#[test]
fn parse_recipient_bare_agent_suffix_is_empty() {
    assert_eq!(parse_recipient("-agent"), Err(HandleInputError::Empty));
    assert_eq!(parse_recipient("@-agent"), Err(HandleInputError::Empty));
    assert_eq!(parse_recipient("  @-AGENT  "), Err(HandleInputError::Empty));
}

#[test]
fn claimable_refuses_agent_address_and_agent_suffix() {
    assert_eq!(
        check_claimable_by_human("@sky-agent"),
        Err(HandleInputError::AgentAddressNotClaimable)
    );
    assert_eq!(
        check_claimable_by_human("SKY-AGENT"),
        Err(HandleInputError::AgentAddressNotClaimable)
    );
    assert_eq!(
        check_claimable_by_human("-agent"),
        Err(HandleInputError::AgentAddressNotClaimable)
    );
    assert_eq!(
        check_claimable_by_human("@sky_agent"),
        Err(HandleInputError::AgentSuffixReserved)
    );
    assert_eq!(
        check_claimable_by_human("SKY_AGENT"),
        Err(HandleInputError::AgentSuffixReserved)
    );
    assert_eq!(
        check_claimable_by_human("@sky_agent.42"),
        Err(HandleInputError::AgentSuffixReserved)
    );
    assert_eq!(
        check_claimable_by_human("_agent"),
        Err(HandleInputError::AgentSuffixReserved)
    );
}

#[test]
fn claimable_accepts_plain_handles_and_discriminators() {
    assert_eq!(check_claimable_by_human("  @Sky  "), Ok("sky".to_owned()));
    assert_eq!(
        check_claimable_by_human("Alice_42"),
        Ok("alice_42".to_owned())
    );
    assert_eq!(check_claimable_by_human("@Sky.42"), Ok("sky.42".to_owned()));
    assert_eq!(
        check_claimable_by_human("@agent_sky"),
        Ok("agent_sky".to_owned())
    );
    assert_eq!(check_claimable_by_human("agent"), Ok("agent".to_owned()));
}

#[test]
fn display_handle_and_agent_address_format() {
    assert_eq!(display_handle("sky"), "@sky");
    assert_eq!(display_handle("sky.42"), "@sky.42");
    assert_eq!(display_agent_address("sky"), "@sky-agent");
    assert_eq!(display_agent_address("sky.42"), "@sky.42-agent");
}

#[test]
fn security_code_groups_requires_exactly_60_digits() {
    assert_eq!(SECURITY_CODE_DIGITS, 60);
    assert_eq!(SECURITY_CODE_GROUP, 5);

    let sixty = "1234567890".repeat(6);
    let groups = security_code_groups(&sixty);
    assert_eq!(groups.len(), 12);
    assert_eq!(groups[0], "12345");
    assert_eq!(groups[1], "67890");
    assert_eq!(groups[11], "67890");

    let spaced = format!("{}  \n  {}", &sixty[..30], &sixty[30..]);
    assert_eq!(security_code_groups(&spaced), groups);

    assert!(security_code_groups(&sixty[..59]).is_empty());
    assert!(security_code_groups(&format!("{sixty}1")).is_empty());
    assert!(security_code_groups("").is_empty());
    let arabic_zero = format!("{}\u{0660}", &sixty[..59]);
    assert!(security_code_groups(&arabic_zero).is_empty());
}

#[test]
fn format_security_code_rows_of_four_and_three() {
    let sixty = "1234567890".repeat(6);

    let desktop = format_security_code(&sixty, 4);
    assert_eq!(
        desktop,
        "12345 67890 12345 67890\n12345 67890 12345 67890\n12345 67890 12345 67890"
    );
    assert_eq!(desktop.lines().count(), 3);

    let phone = format_security_code(&sixty, 3);
    assert_eq!(
        phone,
        "12345 67890 12345\n67890 12345 67890\n12345 67890 12345\n67890 12345 67890"
    );
    assert_eq!(phone.lines().count(), 4);

    assert!(format_security_code(&sixty, 0).is_empty());
    assert!(format_security_code("12345", 4).is_empty());
}

#[test]
fn contact_link_rehosts_app_uri_and_foreign_https() {
    assert_eq!(CONTACT_LINK_HOST, "link.arxiph.com");
    assert_eq!(CONTACT_LINK_HTTPS_PREFIX, "https://link.arxiph.com/c/#");
    assert_eq!(CONTACT_LINK_APP_URI_PREFIX, "privatebase://contact/v1/");

    let payload = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
    let expected = format!("{CONTACT_LINK_HTTPS_PREFIX}{payload}");

    let app_uri = format!("{CONTACT_LINK_APP_URI_PREFIX}{payload}");
    assert_eq!(contact_link_https(&app_uri), Some(expected.clone()));
    assert!(is_contact_link(&app_uri));

    let foreign = format!("https://privatebase.io/c/#{payload}");
    assert_eq!(contact_link_https(&foreign), Some(expected.clone()));
    assert!(is_contact_link(&foreign));

    let already_rehosted = format!("  https://link.arxiph.com/c/#{payload}  ");
    assert_eq!(contact_link_https(&already_rehosted), Some(expected));
}

#[test]
fn contact_link_rejects_non_contact_urls() {
    for bad in [
        "",
        "http://link.arxiph.com/c/#abc123",
        "https://link.arxiph.com/s/#abc123",
        "https://link.arxiph.com/c/",
        "https://link.arxiph.com/c/#",
        "https://link.arxiph.com/c#abc123",
        "https:///c/#abc123",
        "https://example.com/extra/c/#abc123",
        "https://link.arxiph.com/c/#abc#def",
        "https://link.arxiph.com/c/#abc def",
        "privatebase://contact/v1/",
        "privatebase://contact/v2/abc123",
        "privatebase-pair://v1/abc123",
        "@alice",
    ] {
        assert_eq!(contact_link_https(bad), None, "expected None for {bad:?}");
        assert!(!is_contact_link(bad));
    }
}

#[test]
fn delivery_note_round_trip_all_kinds() {
    assert_eq!(DELIVERY_NOTE_PREFIX, "ax1;");
    assert_eq!(DELIVERY_NOTE_MAX_BYTES, 280);
    assert_eq!(DELIVERY_TITLE_MAX_BYTES, 64);

    assert_eq!(DeliveryKind::parse("item"), Some(DeliveryKind::Item));
    assert_eq!(DeliveryKind::parse("send"), Some(DeliveryKind::Send));
    assert_eq!(DeliveryKind::parse("request"), Some(DeliveryKind::Request));
    assert_eq!(DeliveryKind::parse("other"), None);

    let delivery_id = "0195a0b1c2d374e586f708192a3b4c5d".to_owned();
    for (kind, for_agent) in [
        (DeliveryKind::Item, false),
        (DeliveryKind::Send, true),
        (DeliveryKind::Request, false),
    ] {
        let note = DeliveryNote {
            kind: Some(kind),
            for_agent,
            delivery_id: Some(delivery_id.clone()),
            title: Some("Production Login".to_owned()),
            message: Some("Rotate after deploy.\nSecond line.".to_owned()),
        };
        let encoded = encode_delivery_note(&note);
        assert!(encoded.starts_with(DELIVERY_NOTE_PREFIX));
        assert!(encoded.len() <= DELIVERY_NOTE_MAX_BYTES);
        assert_eq!(decode_delivery_note(Some(&encoded)), note);
    }

    let none_kind = DeliveryNote {
        kind: None,
        for_agent: false,
        delivery_id: None,
        title: None,
        message: None,
    };
    let encoded = encode_delivery_note(&none_kind);
    assert_eq!(encoded, "ax1;k=send;a=0");
    assert_eq!(
        decode_delivery_note(Some(&encoded)),
        DeliveryNote {
            kind: Some(DeliveryKind::Send),
            for_agent: false,
            delivery_id: None,
            title: None,
            message: None,
        }
    );
}

#[test]
fn delivery_note_truncates_message_to_280_bytes_on_char_boundary() {
    let delivery_id = "0123456789abcdef0123456789abcdef".to_owned();
    let long_emoji = "🔐".repeat(100);
    let note = DeliveryNote {
        kind: Some(DeliveryKind::Item),
        for_agent: true,
        delivery_id: Some(delivery_id.clone()),
        title: Some("Vault Secret".to_owned()),
        message: Some(long_emoji),
    };
    let encoded = encode_delivery_note(&note);
    assert!(encoded.len() <= DELIVERY_NOTE_MAX_BYTES);
    assert!(encoded.len() >= DELIVERY_NOTE_MAX_BYTES - 3);

    let decoded = decode_delivery_note(Some(&encoded));
    assert_eq!(decoded.kind, Some(DeliveryKind::Item));
    assert!(decoded.for_agent);
    assert_eq!(decoded.delivery_id, Some(delivery_id.clone()));
    assert_eq!(decoded.title.as_deref(), Some("Vault Secret"));
    let msg = decoded.message.expect("truncated message present");
    assert!(!msg.is_empty());
    assert!(msg.chars().all(|c| c == '🔐'));

    let huge_cjk_title = "秘".repeat(30);
    let note_huge_title = DeliveryNote {
        kind: Some(DeliveryKind::Send),
        for_agent: false,
        delivery_id: Some(delivery_id),
        title: Some(huge_cjk_title),
        message: Some("still fits".to_owned()),
    };
    let encoded_huge = encode_delivery_note(&note_huge_title);
    assert!(encoded_huge.len() <= DELIVERY_NOTE_MAX_BYTES);
    let decoded_huge = decode_delivery_note(Some(&encoded_huge));
    assert_eq!(decoded_huge.kind, Some(DeliveryKind::Send));
    assert_eq!(decoded_huge.title, None);
    assert_eq!(decoded_huge.message.as_deref(), Some("still fits"));
}

#[test]
fn delivery_note_title_percent_encoding_round_trip() {
    let tricky_title = "Acme; key=100%\r\nCafé";
    let note = DeliveryNote {
        kind: Some(DeliveryKind::Item),
        for_agent: false,
        delivery_id: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
        title: Some(tricky_title.to_owned()),
        message: Some("hello".to_owned()),
    };
    let encoded = encode_delivery_note(&note);
    let (header, _) = encoded.split_once('\n').expect("header + message");
    assert!(header.contains("%3B"));
    assert!(header.contains("%3D"));
    assert!(header.contains("%25"));
    assert!(header.contains("%0D%0A"));
    assert!(header.contains("%C3%A9"));
    assert!(encoded.len() <= DELIVERY_NOTE_MAX_BYTES);

    let decoded = decode_delivery_note(Some(&encoded));
    assert_eq!(decoded.title.as_deref(), Some(tricky_title));
    assert_eq!(decoded.message.as_deref(), Some("hello"));
}

#[test]
fn delivery_note_foreign_text_decodes_as_message() {
    assert_eq!(
        decode_delivery_note(None),
        DeliveryNote {
            kind: None,
            for_agent: false,
            delivery_id: None,
            title: None,
            message: None,
        }
    );

    let plain = "Just a plain Private Base note";
    assert_eq!(
        decode_delivery_note(Some(plain)),
        DeliveryNote {
            kind: None,
            for_agent: false,
            delivery_id: None,
            title: None,
            message: Some(plain.to_owned()),
        }
    );

    for malformed in [
        "ax1;k=unknown;a=0",
        "ax1;k=send;a=2",
        "ax1;k=send;a=0;d=nothex",
        "ax1;k=send;a=0;t=%ZZ",
        "ax1;k=send;a=0;t=;t=dup",
        "ax1;garbage",
    ] {
        assert_eq!(
            decode_delivery_note(Some(malformed)),
            DeliveryNote {
                kind: None,
                for_agent: false,
                delivery_id: None,
                title: None,
                message: Some(malformed.to_owned()),
            }
        );
    }
}

#[test]
fn classify_contact_payload_all_variants() {
    let verify = format!("{VERIFY_QR_PREFIX}YWJjMTIz");
    assert_eq!(
        classify_contact_payload(format!("  {verify}\n").as_bytes()),
        ContactQrPayload::VerifyCode(verify)
    );

    let lan = format!("{LAN_PAIR_PREFIX}cGF5bG9hZA");
    assert_eq!(
        classify_contact_payload(format!(" {lan} ").as_bytes()),
        ContactQrPayload::LanPairing(lan)
    );

    let foreign_link = "https://privatebase.io/c/#AQIDBA";
    assert_eq!(
        classify_contact_payload(foreign_link.as_bytes()),
        ContactQrPayload::ContactLink("https://link.arxiph.com/c/#AQIDBA".to_owned())
    );

    let app_link = "privatebase://contact/v1/AQIDBA";
    assert_eq!(
        classify_contact_payload(app_link.as_bytes()),
        ContactQrPayload::ContactLink("https://link.arxiph.com/c/#AQIDBA".to_owned())
    );

    assert_eq!(
        classify_contact_payload(b"  @Alice-agent  "),
        ContactQrPayload::Handle("@Alice-agent".to_owned())
    );
    assert_eq!(
        classify_contact_payload(b"sky"),
        ContactQrPayload::Handle("sky".to_owned())
    );

    for non_contact in [
        "",
        "   ",
        "https://example.com/hello",
        "https://link.arxiph.com/s/#abc123",
        "https://link.arxiph.com/c/#",
        "privatebase://contact/v1/",
        "privatebase-pair://v1/abcdef",
        VERIFY_QR_PREFIX,
        LAN_PAIR_PREFIX,
        "hello world",
        "@-agent",
    ] {
        assert_eq!(
            classify_contact_payload(non_contact.as_bytes()),
            ContactQrPayload::NotContact,
            "expected NotContact for {non_contact:?}"
        );
    }
}

#[test]
fn classify_contact_payload_rejects_invalid_utf8_and_oversize() {
    assert_eq!(
        classify_contact_payload(&[0xff, 0xfe, 0xfd]),
        ContactQrPayload::NotContact
    );

    let max_ok = format!(
        "{LAN_PAIR_PREFIX}{}",
        "a".repeat(4_096 - LAN_PAIR_PREFIX.len())
    );
    assert_eq!(max_ok.len(), 4_096);
    assert_eq!(
        classify_contact_payload(max_ok.as_bytes()),
        ContactQrPayload::LanPairing(max_ok)
    );

    let too_big = format!(
        "{LAN_PAIR_PREFIX}{}",
        "a".repeat(4_097 - LAN_PAIR_PREFIX.len())
    );
    assert_eq!(too_big.len(), 4_097);
    assert_eq!(
        classify_contact_payload(too_big.as_bytes()),
        ContactQrPayload::NotContact
    );
}

#[test]
fn debug_impls_redact_handles_and_notes() {
    let addr = parse_recipient("@secret_user-agent").expect("valid recipient");
    let addr_dbg = format!("{addr:?}");
    assert!(!addr_dbg.contains("secret_user"));
    assert!(addr_dbg.contains("[REDACTED]"));
    assert!(addr_dbg.contains("for_agent: true"));

    let note = DeliveryNote {
        kind: Some(DeliveryKind::Item),
        for_agent: false,
        delivery_id: Some("0123456789abcdef0123456789abcdef".to_owned()),
        title: Some("TopSecretBankTitle".to_owned()),
        message: Some("TopSecretMessageBody".to_owned()),
    };
    let note_dbg = format!("{note:?}");
    assert!(!note_dbg.contains("TopSecretBankTitle"));
    assert!(!note_dbg.contains("TopSecretMessageBody"));
    assert!(note_dbg.contains("[REDACTED]"));

    let cases = [
        (
            ContactQrPayload::Handle("@secret_handle".to_owned()),
            "Handle",
            "secret_handle",
        ),
        (
            ContactQrPayload::ContactLink("https://link.arxiph.com/c/#SECRET_FRAG".to_owned()),
            "ContactLink",
            "SECRET_FRAG",
        ),
        (
            ContactQrPayload::VerifyCode(format!("{VERIFY_QR_PREFIX}SECRET_QR")),
            "VerifyCode",
            "SECRET_QR",
        ),
        (
            ContactQrPayload::LanPairing(format!("{LAN_PAIR_PREFIX}SECRET_LAN")),
            "LanPairing",
            "SECRET_LAN",
        ),
        (ContactQrPayload::NotContact, "NotContact", "SECRET"),
    ];
    for (payload, expected_name, forbidden) in cases {
        let dbg = format!("{payload:?}");
        assert_eq!(dbg, expected_name);
        assert!(!dbg.contains(forbidden));
    }
}
