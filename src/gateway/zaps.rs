//! Zap receipts (NIP-57), with `zaps` on. The gateway hands out an invoice
//! bound to a zap request, then asks its node (`verify_invoice`) whether it
//! was paid, more slowly as time goes on, until it is paid or has expired.
//! Once paid, it signs the receipt with `zap.key` and sends it to the relays
//! the request names, on the gateway key's default route, so the proxy and
//! the kill switch that hold for invoice requests hold for receipts too.
//!
//! What is watched lives in memory: a restart while a zap is still unpaid
//! loses its receipt, not the payment.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use contextvm_sdk::relay::RelayPoolTrait;
use nostr_sdk::prelude::Keys;
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::gateway::network::Network;
use crate::gateway::nodes::{Directory, Fail, Issued};
use crate::pool::Pool;
use crate::zap::{self, ZapRequest};

/// At most this many unpaid zaps are watched; more are refused.
pub const MAX_PENDING: usize = 1000;
/// The first check, and the longest wait between two.
const FIRST_CHECK: Duration = Duration::from_secs(2);
const LONGEST_WAIT: Duration = Duration::from_secs(30);
/// A payment can settle a little after the invoice's expiry was reached.
const GRACE_SECS: u64 = 60;
/// How long a receipt gets to reach a relay, and how long the others get after that.
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(20);
const LINGER: Duration = Duration::from_secs(3);

/// A zap invoice not yet paid.
#[derive(Debug, Clone)]
struct Pending {
    name: String,
    domain: String,
    payment_hash: String,
    expires_at: u64,
    request: ZapRequest,
    relays: Vec<String>,
    next: Instant,
    wait: Duration,
}

pub struct Zapper {
    keys: Keys,
    dir: Arc<Directory>,
    net: Arc<Network>,
    pending: Mutex<Vec<Pending>>,
    wake: Notify,
    /// Lets receipts go to relays on this machine: tests only.
    pub(crate) private_relays: AtomicBool,
    /// How long a receipt gets to reach a relay (shorter in tests).
    pub(crate) publish_timeout: Mutex<Duration>,
    pub published: AtomicU64,
    pub failed: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Zapper {
    pub fn new(keys: Keys, dir: Arc<Directory>, net: Arc<Network>) -> Self {
        Zapper {
            keys,
            dir,
            net,
            pending: Mutex::new(Vec::new()),
            wake: Notify::new(),
            private_relays: AtomicBool::new(false),
            publish_timeout: Mutex::new(PUBLISH_TIMEOUT),
            published: AtomicU64::new(0),
            failed: AtomicU64::new(0),
        }
    }

    /// The zap key, hex: LUD-06's `nostrPubkey`.
    pub fn pubkey(&self) -> String {
        self.keys.public_key().to_hex()
    }

    /// How many zaps are waiting to be paid.
    pub fn waiting(&self) -> usize {
        lock(&self.pending).len()
    }

    /// Check a zap request for `amount_msat` before any invoice is made, and
    /// the relays its receipt may go to.
    pub fn accept(&self, json: &str, amount_msat: u64) -> Result<(ZapRequest, Vec<String>), String> {
        let request = zap::check_request(json, amount_msat)?;
        let private = self.private_relays.load(Ordering::Relaxed);
        let relays: Vec<String> = request
            .relays
            .iter()
            .filter(|r| private || zap::public_relay(r))
            .cloned()
            .collect();
        if relays.is_empty() {
            return Err("the zap request names no public wss:// relay for the receipt".into());
        }
        if self.waiting() >= MAX_PENDING {
            return Err("too many zaps are waiting to be paid; try again later".into());
        }
        Ok((request, relays))
    }

    /// Watch the invoice `issued` for `name@domain` until it is paid.
    pub fn watch(&self, name: &str, domain: &str, issued: &Issued, request: ZapRequest, relays: Vec<String>) {
        lock(&self.pending).push(Pending {
            name: name.into(),
            domain: domain.into(),
            payment_hash: issued.payment_hash.clone(),
            expires_at: issued.expires_at,
            request,
            relays,
            next: Instant::now() + FIRST_CHECK,
            wait: FIRST_CHECK,
        });
        self.wake.notify_one();
    }

    /// Check what is due, until `stop`.
    pub async fn run(self: Arc<Self>, stop: CancellationToken) {
        loop {
            let next = lock(&self.pending).iter().map(|p| p.next).min();
            let sleep = next.map_or(LONGEST_WAIT, |n| n.saturating_duration_since(Instant::now()));
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = self.wake.notified() => continue,
                _ = tokio::time::sleep(sleep) => {}
            }
            let now = Instant::now();
            let due: Vec<Pending> = {
                let mut all = lock(&self.pending);
                let (due, later) = std::mem::take(&mut *all).into_iter().partition(|p| p.next <= now);
                *all = later;
                due
            };
            for p in due {
                if let Some(again) = self.check(p).await {
                    lock(&self.pending).push(again);
                }
            }
        }
    }

    /// Ask the node about one zap. Paid: its receipt goes out. Not yet, or
    /// the node is unreachable: checked again later, until it has expired.
    async fn check(self: &Arc<Self>, mut p: Pending) -> Option<Pending> {
        match self.dir.verify(&p.name, &p.domain, &p.payment_hash).await {
            Ok(v) if v.settled => {
                let me = self.clone();
                tokio::spawn(async move {
                    me.send(&p.request, &p.relays, &v.pr, v.preimage.as_deref()).await;
                });
                None
            }
            Ok(_) | Err(Fail::Unavailable | Fail::RateLimited) if crate::unix_now() <= p.expires_at + GRACE_SECS => {
                p.next = Instant::now() + p.wait;
                p.wait = (p.wait * 3 / 2).min(LONGEST_WAIT);
                Some(p)
            }
            _ => None,
        }
    }

    /// Sign the receipt and send it, counting how it went.
    async fn send(&self, request: &ZapRequest, relays: &[String], pr: &str, preimage: Option<&str>) {
        let event = zap::receipt(&self.keys, request, pr, preimage, crate::unix_now());
        match self.publish(&event, relays).await {
            Ok(()) => {
                self.published.fetch_add(1, Ordering::Relaxed);
                tracing::info!(id = %event.id, relays = relays.len(), "zap receipt published");
            }
            Err(e) => {
                self.failed.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(id = %event.id, error = %e, "could not publish a zap receipt");
            }
        }
    }

    async fn publish(&self, event: &nostr_sdk::Event, relays: &[String]) -> Result<(), String> {
        let route = self
            .net
            .zap_route()
            .ok_or("the gateway's relay route is off (kill switch, blocked, or its proxy is down)")?;
        let routes = relays.iter().map(|r| (r.clone(), route.clone())).collect();
        let pool = Pool::routed(self.keys.clone(), routes);
        let sent = async {
            pool.connect(relays).await.map_err(crate::why)?;
            pool.publish_event(event).await.map_err(crate::why)
        };
        let limit = *lock(&self.publish_timeout);
        let outcome = match tokio::time::timeout(limit, sent).await {
            Ok(r) => r,
            Err(_) => Err("no relay took it in time".to_string()),
        };
        // The other relays keep trying for a moment once one has it.
        if outcome.is_ok() {
            tokio::time::sleep(LINGER).await;
        }
        let _ = pool.disconnect().await;
        outcome.map(|_| ())
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::gateway::tests::{stack, stack_with, Stack};
    use crate::node::backend::Kind as Backend;
    use nostr_relay_builder::MockRelay;
    use nostr_sdk::prelude::{Client, Event, Filter, Kind};
    use serde_json::Value;

    fn zapper(s: &Stack) -> &Arc<Zapper> {
        s.gw().zapper.as_ref().unwrap()
    }

    async fn callback(s: &Stack, amount: u64, nostr: &str) -> (u16, Value) {
        let mut url = nostr_sdk::Url::parse(&format!("{}/.well-known/lnurlp/alice/callback", s.base())).unwrap();
        url.query_pairs_mut()
            .append_pair("amount", &amount.to_string())
            .append_pair("nostr", nostr);
        let r = s.http.get(url.as_str()).send().await.unwrap();
        (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
    }

    pub fn zap_request(relays: &[&str], amount: &str) -> String {
        let r = crate::zap::tests::recipient();
        let mut tag = vec!["relays"];
        tag.extend(relays);
        crate::zap::tests::request(&Keys::generate(), vec![vec!["p", &r], vec!["amount", amount], tag])
    }

    async fn receipts(relay: &str) -> Vec<Event> {
        let client = Client::default();
        client.add_relay(relay).await.unwrap();
        client.connect().await;
        let got = client
            .fetch_events(Filter::new().kind(Kind::ZapReceipt), Duration::from_secs(5))
            .await
            .unwrap();
        client.disconnect().await;
        got.into_iter().collect()
    }

    fn tag(e: &Event, name: &str) -> Option<String> {
        e.tags
            .iter()
            .map(|t| t.as_slice())
            .find(|t| t[0] == name)
            .map(|t| t[1].clone())
    }

    async fn until(what: impl Fn() -> bool) {
        let started = Instant::now();
        while !what() {
            assert!(started.elapsed() < Duration::from_secs(30), "waited 30 s in vain");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_paid_zap_gets_its_receipt_on_the_payers_relay() {
        let s = stack_with(Backend::Lnd, |c| c.zaps = true).await;
        let z = zapper(&s);
        let (status, params) = s.get("/.well-known/lnurlp/alice").await;
        assert_eq!(status, 200, "{params}");
        assert_eq!(params["allowsNostr"], true);
        assert_eq!(params["nostrPubkey"], z.pubkey());
        assert_ne!(z.pubkey(), s.gw().keys.public_key().to_hex(), "zap.key is its own key");

        let relay = MockRelay::run().await.unwrap();
        let url = relay.url().await.to_string();
        let json = zap_request(&[&url], "21000");
        // A relay on this machine is never written to.
        let (status, v) = callback(&s, 21_000, &json).await;
        assert_eq!(status, 400, "{v}");
        assert!(v["reason"].as_str().unwrap().contains("no public wss://"), "{v}");

        z.private_relays.store(true, Ordering::Relaxed);
        let (status, inv) = callback(&s, 21_000, &json).await;
        assert_eq!(status, 200, "{inv}");
        let pr = inv["pr"].as_str().unwrap();
        // What a wallet checks: the invoice commits to the zap request as sent.
        let want = crate::bolt11::Expect {
            amount_msat: 21_000,
            description_hash: crate::lnurl::description_hash(&json),
            network: None,
            payee: None,
            now: crate::unix_now(),
            min_expiry: Duration::from_secs(60),
        };
        crate::bolt11::check(pr, &want).unwrap();
        assert_eq!(z.waiting(), 1);
        // Not paid at the first check: still watched.
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(z.waiting(), 1);
        assert!(receipts(&url).await.is_empty());

        s.node_rig.fake.pay(&crate::bolt11::payment_hash(pr).unwrap());
        until(|| z.published.load(Ordering::Relaxed) == 1).await;
        assert_eq!(z.waiting(), 0);
        let got = receipts(&url).await;
        assert_eq!(got.len(), 1, "{got:?}");
        let e = &got[0];
        e.verify().unwrap();
        assert_eq!(e.pubkey.to_hex(), z.pubkey());
        assert_eq!(tag(e, "description"), Some(json.clone()));
        assert_eq!(tag(e, "bolt11").as_deref(), Some(pr));
        assert!(tag(e, "preimage").is_some());

        // A request that does not hold up makes no invoice.
        let (status, v) = callback(&s, 22_000, &json).await;
        assert_eq!(status, 400, "{v}");
        assert!(v["reason"].as_str().unwrap().contains("amount differs"), "{v}");
        s.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn zaps_that_expire_or_cannot_be_sent_are_dropped() {
        let s = stack_with(Backend::Lnd, |c| c.zaps = true).await;
        let z = zapper(&s);
        z.private_relays.store(true, Ordering::Relaxed);
        let relay = MockRelay::run().await.unwrap();
        let url = relay.url().await.to_string();
        let json = zap_request(&[&url], "1000");

        // A receipt no relay takes in time is counted as failed.
        *lock(&z.publish_timeout) = Duration::ZERO;
        let (status, inv) = callback(&s, 1000, &json).await;
        assert_eq!(status, 200, "{inv}");
        s.node_rig
            .fake
            .pay(&crate::bolt11::payment_hash(inv["pr"].as_str().unwrap()).unwrap());
        until(|| z.failed.load(Ordering::Relaxed) == 1).await;
        assert_eq!(z.published.load(Ordering::Relaxed), 0);

        // An invoice past its expiry is asked about no more.
        let (request, relays) = z.accept(&json, 1000).unwrap();
        let stale = Issued {
            pr: String::new(),
            payment_hash: "00".repeat(32),
            verifies: true,
            expires_at: 0,
        };
        z.watch("alice", "pay.example", &stale, request.clone(), relays.clone());
        until(|| z.waiting() == 0).await;

        // With the gateway's route off, nothing is sent at all.
        let mut cut = s.cfg.clone();
        cut.socks5 = Some("socks5://127.0.0.1:1".into());
        let off = Zapper::new(Keys::generate(), s.gw().dir.clone(), Arc::new(Network::new(cut)));
        off.send(&request, &relays, "lnbc1", None).await;
        assert_eq!(off.failed.load(Ordering::Relaxed), 1);

        // A full watch list refuses more zaps until some are paid or expire.
        for _ in 0..MAX_PENDING {
            off.watch("alice", "pay.example", &stale, request.clone(), relays.clone());
        }
        off.private_relays.store(true, Ordering::Relaxed);
        assert!(off.accept(&json, 1000).unwrap_err().contains("too many zaps"));
        s.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn without_zaps_a_zap_request_is_ignored() {
        let s = stack().await;
        assert!(s.gw().zapper.is_none());
        let (_, params) = s.get("/.well-known/lnurlp/alice").await;
        assert!(
            params.get("allowsNostr").is_none() && params.get("nostrPubkey").is_none(),
            "{params}"
        );
        let (status, inv) = callback(&s, 1000, &zap_request(&["wss://relay.example"], "1000")).await;
        assert_eq!(status, 200, "{inv}");
        let want = crate::bolt11::Expect {
            amount_msat: 1000,
            description_hash: crate::lnurl::description_hash(params["metadata"].as_str().unwrap()),
            network: None,
            payee: None,
            now: crate::unix_now(),
            min_expiry: Duration::from_secs(60),
        };
        crate::bolt11::check(inv["pr"].as_str().unwrap(), &want).unwrap();
        s.stop().await;
    }
}
