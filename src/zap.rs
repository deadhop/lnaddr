//! Nostr zaps (NIP-57). A wallet sends a signed zap request (kind 9734) with
//! the callback; the node binds the invoice to it (the invoice's description
//! hash is the SHA-256 of the request exactly as the wallet sent it), and once
//! the invoice is paid the gateway publishes a zap receipt (kind 9735) signed
//! with its zap key to the relays the request names.
//!
//! Both sides check a request with [`check_request`], so the node never hashes
//! text it would not accept from the gateway.

use nostr_sdk::nips::nip01::Coordinate;
use nostr_sdk::prelude::{
    Event, EventBuilder, EventId, JsonUtil, Keys, Kind, PublicKey, RelayUrl, Tag, Timestamp, Url,
};

/// Longest zap request accepted, in bytes. A request is a small event: a
/// short message and a list of relays.
pub const MAX_REQUEST_BYTES: usize = 4096;
/// At most this many relays get a receipt; the rest of the list is ignored.
pub const MAX_RELAYS: usize = 10;

/// A zap request that passed [`check_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZapRequest {
    /// The request exactly as the wallet sent it: what the invoice commits to
    /// and what the receipt's `description` carries.
    pub json: String,
    pub event: Event,
    /// The `ws://` and `wss://` relays it names, at most [`MAX_RELAYS`], once each.
    pub relays: Vec<String>,
}

/// The values of every `name` tag of `event`.
fn values<'a>(event: &'a Event, name: &str) -> Vec<&'a [String]> {
    event
        .tags
        .iter()
        .map(Tag::as_slice)
        .filter(|t| t.first().is_some_and(|n| n == name))
        .map(|t| &t[1..])
        .collect()
}

/// The first value of the first `name` tag of `event`.
pub fn tag_value<'a>(event: &'a Event, name: &str) -> Option<&'a str> {
    values(event, name).first().and_then(|v| v.first()).map(String::as_str)
}

/// At most one `name` tag, and its value passes `ok`.
fn at_most_one(event: &Event, name: &str, ok: impl Fn(&str) -> bool) -> Result<(), String> {
    match values(event, name).as_slice() {
        [] => Ok(()),
        [v] if v.first().is_some_and(|s| ok(s)) => Ok(()),
        [_] => Err(format!("the zap request's {name} tag is not valid")),
        _ => Err(format!("a zap request has at most one {name} tag")),
    }
}

/// Check a zap request the way NIP-57 (appendix D) asks: a signed kind 9734
/// event with exactly one `p` tag, at most one `e`, `a` and `P` tag, and an
/// `amount` tag, if any, equal to `amount_msat`.
pub fn check_request(json: &str, amount_msat: u64) -> Result<ZapRequest, String> {
    if json.len() > MAX_REQUEST_BYTES {
        return Err(format!("a zap request is at most {MAX_REQUEST_BYTES} bytes"));
    }
    let event = Event::from_json(json).map_err(|_| "the zap request is not a Nostr event".to_string())?;
    if event.kind != Kind::ZapRequest {
        return Err("the zap request must be of kind 9734".into());
    }
    event
        .verify()
        .map_err(|_| "the zap request's signature does not verify".to_string())?;
    let is_key = |s: &str| PublicKey::from_hex(s).is_ok();
    match values(&event, "p").as_slice() {
        [v] if v.first().is_some_and(|s| is_key(s)) => {}
        _ => return Err("a zap request names exactly one recipient (p tag)".into()),
    }
    at_most_one(&event, "e", |s| EventId::from_hex(s).is_ok())?;
    at_most_one(&event, "a", |s| Coordinate::parse(s).is_ok())?;
    at_most_one(&event, "P", is_key)?;
    match values(&event, "amount").as_slice() {
        [] => {}
        [v] if v.first().is_some_and(|s| s.parse::<u64>() == Ok(amount_msat)) => {}
        _ => return Err("the zap request's amount differs from the amount asked for".into()),
    }
    let mut relays: Vec<String> = Vec::new();
    // Read the way the relay pool will read them: a URL it would refuse is
    // skipped here, so it cannot keep the receipt from the others.
    for url in values(&event, "relays").into_iter().flatten() {
        let ok = RelayUrl::parse(url).is_ok() && Url::parse(url).is_ok_and(|u| u.host_str().is_some());
        if ok && !relays.contains(url) && relays.len() < MAX_RELAYS {
            relays.push(url.clone());
        }
    }
    Ok(ZapRequest {
        json: json.to_string(),
        event,
        relays,
    })
}

/// Whether a receipt may go to `relay`: `wss://` on a host that does not
/// name this machine or a private network, so a zap request cannot point the
/// gateway at something internal by its address. A public name that resolves
/// to a private address is not caught here.
pub fn public_relay(relay: &str) -> bool {
    Url::parse(relay).is_ok_and(|u| u.scheme() == "wss" && u.host_str().is_some_and(public_host))
}

/// A host as a URL parser gives it: not this machine or a private network,
/// written in any of the ways an address can be (a trailing dot, the
/// unspecified address, an IPv4 address inside IPv6).
fn public_host(host: &str) -> bool {
    use std::net::{IpAddr, Ipv4Addr};
    let host = host.trim_start_matches('[').trim_end_matches(']').trim_end_matches('.');
    let v4 = |ip: Ipv4Addr| !(ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast());
    let ok = match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => v4(ip),
        Ok(IpAddr::V6(ip)) => match ip.to_ipv4_mapped() {
            Some(mapped) => return v4(mapped) && public_host(&mapped.to_string()),
            None => !(ip.is_unspecified() || ip.is_multicast()),
        },
        Err(_) => true,
    };
    ok && !deadhop_net::hosts::is_private_host(host)
}

/// The zap receipt for a paid `request`, signed by `keys` (the gateway's zap
/// key). It carries the request verbatim, so its hash matches the invoice.
pub fn receipt(keys: &Keys, request: &ZapRequest, bolt11: &str, preimage: Option<&str>, paid_at: u64) -> Event {
    let copy = |name: &str| {
        values(&request.event, name).first().map(|v| {
            std::iter::once(name.to_string())
                .chain(v.iter().cloned())
                .collect::<Vec<_>>()
        })
    };
    let mut tags: Vec<Vec<String>> = ["p", "e", "a"].into_iter().filter_map(copy).collect();
    tags.push(vec!["P".into(), request.event.pubkey.to_hex()]);
    tags.push(vec!["bolt11".into(), bolt11.into()]);
    tags.push(vec!["description".into(), request.json.clone()]);
    if let Some(p) = preimage {
        tags.push(vec!["preimage".into(), p.into()]);
    }
    let tags = tags
        .into_iter()
        .map(|t| Tag::parse(t).expect("a tag with a name always parses"));
    EventBuilder::new(Kind::ZapReceipt, "")
        .tags(tags)
        .custom_created_at(Timestamp::from_secs(paid_at))
        .sign_with_keys(keys)
        .expect("signing with local keys never fails")
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A zap request signed by `sender` with the given extra tags.
    pub fn request(sender: &Keys, tags: Vec<Vec<&str>>) -> String {
        let tags = tags.into_iter().map(|t| Tag::parse(t).unwrap());
        EventBuilder::new(Kind::ZapRequest, "great post")
            .tags(tags)
            .sign_with_keys(sender)
            .unwrap()
            .as_json()
    }

    pub fn recipient() -> String {
        Keys::parse(&"07".repeat(32)).unwrap().public_key().to_hex()
    }

    #[test]
    fn a_good_request_passes_and_keeps_its_relays() {
        let sender = Keys::generate();
        let r = recipient();
        let json = request(
            &sender,
            vec![
                vec!["p", &r],
                vec!["amount", "21000"],
                vec![
                    "relays",
                    "wss://relay.example",
                    "wss://relay.example",
                    "https://no.example",
                    "nonsense",
                    "wss://a.example,wss://b.example",
                ],
                vec!["e", &"ab".repeat(32)],
            ],
        );
        let z = check_request(&json, 21_000).unwrap();
        assert_eq!(z.json, json);
        assert_eq!(z.relays, vec!["wss://relay.example".to_string()]);
        // Without an amount tag any amount goes.
        let json = request(&sender, vec![vec!["p", &r]]);
        assert!(check_request(&json, 5).unwrap().relays.is_empty());
        // The relay list is cut at MAX_RELAYS.
        let many: Vec<String> = (0..15).map(|i| format!("wss://r{i}.example")).collect();
        let mut tag = vec!["relays"];
        tag.extend(many.iter().map(String::as_str));
        let json = request(&sender, vec![vec!["p", &r], tag]);
        assert_eq!(check_request(&json, 1).unwrap().relays.len(), MAX_RELAYS);
    }

    #[test]
    fn bad_requests_are_refused_with_a_reason() {
        let sender = Keys::generate();
        let r = recipient();
        let coordinate = format!("30023:{r}:post");
        let case = |tags: Vec<Vec<&str>>, want: &str| {
            let e = check_request(&request(&sender, tags), 1000).unwrap_err();
            assert!(e.contains(want), "{e} does not say {want}");
        };
        case(vec![], "exactly one recipient");
        case(vec![vec!["p", &r], vec!["p", &r]], "exactly one recipient");
        case(vec![vec!["p", "nokey"]], "exactly one recipient");
        case(vec![vec!["p", &r], vec!["e", "x"]], "e tag is not valid");
        case(
            vec![vec!["p", &r], vec!["e", &"ab".repeat(32)], vec!["e", &"cd".repeat(32)]],
            "at most one e tag",
        );
        case(vec![vec!["p", &r], vec!["a", "nope"]], "a tag is not valid");
        case(vec![vec!["p", &r], vec!["P", "nope"]], "P tag is not valid");
        case(vec![vec!["p", &r], vec!["amount", "999"]], "amount differs");
        case(vec![vec!["p", &r], vec!["amount", "x"]], "amount differs");
        // A valid coordinate and P tag pass.
        let json = request(&sender, vec![vec!["p", &r], vec!["a", &coordinate], vec!["P", &r]]);
        assert!(check_request(&json, 1000).is_ok());

        let long = "x".repeat(MAX_REQUEST_BYTES + 1);
        assert!(check_request(&long, 1).unwrap_err().contains("at most"));
        assert!(check_request("{}", 1).unwrap_err().contains("not a Nostr event"));
        let note = EventBuilder::text_note("hi").sign_with_keys(&sender).unwrap().as_json();
        assert!(check_request(&note, 1).unwrap_err().contains("kind 9734"));
        // A changed message breaks the signature.
        let forged = request(&sender, vec![vec!["p", &r]]).replace("great post", "other text");
        assert!(check_request(&forged, 1).unwrap_err().contains("signature"));
    }

    #[test]
    fn receipts_only_go_to_public_wss_relays() {
        for ok in [
            "wss://relay.example",
            "wss://relay.example.",
            "wss://relay.example:444/path",
            "wss://abc.onion",
            "wss://8.8.8.8",
            "wss://[2001:db8::1]",
            "wss://[::ffff:8.8.8.8]",
        ] {
            assert!(public_relay(ok), "{ok}");
        }
        for bad in [
            "ws://relay.example",
            "wss://127.0.0.1",
            "wss://localhost:7447",
            "wss://localhost.",
            "wss://10.0.0.5",
            "wss://box.local",
            "wss://box.local.",
            "wss://0.0.0.0",
            "wss://255.255.255.255",
            "wss://224.0.0.1",
            "wss://[::]",
            "wss://[::1]",
            "wss://[ff02::1]",
            "wss://[::ffff:127.0.0.1]",
            "wss://[::ffff:10.0.0.1]",
            "wss://[::ffff:0.0.0.0]",
            "nonsense",
        ] {
            assert!(!public_relay(bad), "{bad}");
        }
    }

    #[test]
    fn a_receipt_carries_the_request_verbatim() {
        let sender = Keys::generate();
        let zap_key = Keys::generate();
        let r = recipient();
        let id = "ab".repeat(32);
        let json = request(
            &sender,
            vec![vec!["p", &r], vec!["e", &id], vec!["relays", "wss://relay.example"]],
        );
        let z = check_request(&json, 1000).unwrap();
        let e = receipt(&zap_key, &z, "lnbc1x", Some("00"), 1_700_000_000);
        e.verify().unwrap();
        assert_eq!(
            (e.kind, e.pubkey, e.created_at.as_secs()),
            (Kind::ZapReceipt, zap_key.public_key(), 1_700_000_000)
        );
        let tag = |n: &str| values(&e, n).first().map(|v| v[0].clone());
        assert_eq!(tag("p"), Some(r));
        assert_eq!(tag("e"), Some(id));
        assert_eq!(tag("a"), None);
        assert_eq!(tag("P"), Some(sender.public_key().to_hex()));
        assert_eq!(tag("bolt11").as_deref(), Some("lnbc1x"));
        assert_eq!(tag("preimage").as_deref(), Some("00"));
        // The description is the request as sent, so its hash is the invoice's.
        assert_eq!(tag("description"), Some(json));
        let without = receipt(&zap_key, &z, "lnbc1x", None, 1);
        assert!(values(&without, "preimage").is_empty());
    }
}
