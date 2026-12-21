//! Zap receipts (NIP-57), with `zaps` on. The gateway hands out an invoice
//! bound to a zap request, then asks its node (`verify_invoice`) whether it
//! was paid, more slowly as time goes on, until it is paid or has expired.
//! Once paid, it signs the receipt with `zap.key` and sends it to the relays
//! the request names, on the gateway key's default route, so the proxy and
//! the kill switch that hold for invoice requests hold for receipts too.
//!
//! A node asks its backend at most `LOOKUPS_PER_MINUTE` times a minute, for
//! everyone, LUD-21 wallets included. So the gateway asks each node at most
//! [`CHECKS_PER_MINUTE`] times a minute about zaps, one zap at a time, and
//! watches at most [`MAX_PENDING_PER_NODE`] zaps per node. A check the node
//! answered without asking its backend is tried again soon, and a zap is
//! dropped after its expiry only once a real check found it unpaid.
//!
//! What is watched lives in memory: a restart while a zap is still unpaid
//! loses its receipt, not the payment.

use std::collections::{HashMap, VecDeque};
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
use crate::proto::Verified;
use crate::zap::{self, ZapRequest};

/// Zap checks a minute per node: two thirds of the node's own lookups a
/// minute, so LUD-21 wallets keep the rest.
pub const CHECKS_PER_MINUTE: usize = crate::node::service::LOOKUPS_PER_MINUTE as usize * 2 / 3;
/// At most this many unpaid zaps per node; more are refused. Full, each is
/// still checked about every two minutes.
pub const MAX_PENDING_PER_NODE: usize = 40;
/// Checks under way at once, over all nodes (one per node).
const CHECKS_AT_ONCE: usize = 4;
/// The first check, and the longest wait between two.
const FIRST_CHECK: Duration = Duration::from_secs(2);
const LONGEST_WAIT: Duration = Duration::from_secs(30);
/// After an answer the node gave without asking its backend.
const UNCHECKED_RETRY: Duration = Duration::from_secs(5);
/// A payment can settle a little after the invoice's expiry was reached.
const GRACE_SECS: u64 = 60;
/// Without a real answer, a zap is given up this long after its expiry: by
/// then the node answers from its own record (`LATE_SECS`).
const GIVE_UP_SECS: u64 = crate::node::invoices::LATE_SECS + GRACE_SECS;
/// The node a zap counts against when the cache does not know it.
const UNKNOWN_NODE: usize = usize::MAX;
/// How long a receipt gets to reach a relay, and how long the others get after that.
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(20);
const LINGER: Duration = Duration::from_secs(3);

/// A zap invoice not yet paid.
#[derive(Debug, Clone)]
struct Pending {
    name: String,
    domain: String,
    node: usize,
    payment_hash: String,
    expires_at: u64,
    request: ZapRequest,
    relays: Vec<String>,
    next: Instant,
    wait: Duration,
}

/// What to do after a check.
#[derive(Debug)]
enum Next {
    Send(Verified),
    Again(Box<Pending>),
    Drop,
}

/// The zaps watched, and what is asked of each node.
#[derive(Default)]
struct Watch {
    pending: Vec<Pending>,
    /// Checks under way, per node.
    busy: HashMap<usize, usize>,
    /// When each node was asked, over the last minute.
    asked: HashMap<usize, VecDeque<Instant>>,
}

impl Watch {
    fn checking(&self) -> usize {
        self.busy.values().sum()
    }

    fn waiting_on(&self, node: usize) -> usize {
        self.pending.iter().filter(|p| p.node == node).count() + self.busy.get(&node).copied().unwrap_or(0)
    }

    /// The zaps to check now: due, at most one per node and
    /// [`CHECKS_AT_ONCE`] in all, within each node's checks a minute, the
    /// longest due first. A zap whose node has used its minute keeps its
    /// place: it is not moved behind zaps checked since.
    fn take_due(&mut self, now: Instant) -> Vec<Pending> {
        self.pending.sort_by_key(|p| p.next);
        let mut taken = Vec::new();
        let mut kept = Vec::new();
        for p in std::mem::take(&mut self.pending) {
            let asked = self.asked.entry(p.node).or_default();
            while asked
                .front()
                .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
            {
                asked.pop_front();
            }
            let busy = self.busy.get(&p.node).copied().unwrap_or(0);
            let full = asked.len() >= CHECKS_PER_MINUTE;
            if p.next > now || busy > 0 || full || self.busy.values().sum::<usize>() >= CHECKS_AT_ONCE {
                kept.push(p);
            } else {
                asked.push_back(now);
                *self.busy.entry(p.node).or_default() += 1;
                taken.push(p);
            }
        }
        self.pending = kept;
        taken
    }

    /// When the next zap could be checked: the earliest due on a node not
    /// busy, once that node has a check left in its minute, or
    /// [`LONGEST_WAIT`] (a check that ends wakes the loop).
    fn next_wake(&self) -> Option<Instant> {
        if self.checking() >= CHECKS_AT_ONCE {
            return None;
        }
        self.pending
            .iter()
            .filter(|p| !self.busy.contains_key(&p.node))
            .map(|p| self.free_at(p.node).map_or(p.next, |free| p.next.max(free)))
            .min()
    }

    /// When `node`, its minute used up, has a check left again.
    fn free_at(&self, node: usize) -> Option<Instant> {
        let asked = self.asked.get(&node)?;
        let n = asked.len().checked_sub(CHECKS_PER_MINUTE)?;
        Some(asked[n] + Duration::from_secs(60))
    }

    fn done(&mut self, node: usize) {
        if let Some(n) = self.busy.get_mut(&node) {
            *n -= 1;
            if *n == 0 {
                self.busy.remove(&node);
            }
        }
    }
}

/// What a check's answer means for a zap, `now` in Unix seconds.
fn decide(mut p: Pending, answer: Result<Verified, Fail>, now: u64, at: Instant) -> Next {
    match answer {
        Ok(v) if v.settled => Next::Send(v),
        // A real "not paid": wait longer each time, until past the grace.
        Ok(v) if !v.unchecked => {
            if now > p.expires_at + GRACE_SECS {
                return Next::Drop;
            }
            p.next = at + p.wait;
            p.wait = (p.wait * 3 / 2).min(LONGEST_WAIT);
            Next::Again(Box::new(p))
        }
        // Not asked this time: soon again, past the expiry too.
        Ok(_) if now <= p.expires_at + GIVE_UP_SECS => {
            p.next = at + UNCHECKED_RETRY;
            Next::Again(Box::new(p))
        }
        // The node did not answer: later, as for an unpaid zap.
        Err(Fail::Unavailable | Fail::RateLimited) if now <= p.expires_at + GIVE_UP_SECS => {
            p.next = at + p.wait;
            p.wait = (p.wait * 3 / 2).min(LONGEST_WAIT);
            Next::Again(Box::new(p))
        }
        _ => Next::Drop,
    }
}

pub struct Zapper {
    keys: Keys,
    dir: Arc<Directory>,
    net: Arc<Network>,
    watch: Mutex<Watch>,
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
            watch: Mutex::new(Watch::default()),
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

    /// How many zaps are waiting to be paid, those being checked included.
    pub fn waiting(&self) -> usize {
        let w = lock(&self.watch);
        w.pending.len() + w.checking()
    }

    fn node(&self, name: &str, domain: &str) -> usize {
        self.dir.node_of(name, domain).unwrap_or(UNKNOWN_NODE)
    }

    /// Check a zap request to `name@domain` for `amount_msat` before any
    /// invoice is made, and the relays its receipt may go to.
    pub fn accept(
        &self,
        name: &str,
        domain: &str,
        json: &str,
        amount_msat: u64,
    ) -> Result<(ZapRequest, Vec<String>), String> {
        let request = zap::check_request(json, amount_msat)?;
        // NIP-57 appendix D: a P tag, if any, is the receipt's signer.
        if zap::tag_value(&request.event, "P").is_some_and(|k| k != self.pubkey()) {
            return Err("the zap request's P tag is not this server's zap key".into());
        }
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
        if lock(&self.watch).waiting_on(self.node(name, domain)) >= MAX_PENDING_PER_NODE {
            return Err("too many zaps are waiting to be paid; try again later".into());
        }
        Ok((request, relays))
    }

    /// Watch the invoice `issued` for `name@domain` until it is paid.
    pub fn watch(&self, name: &str, domain: &str, issued: &Issued, request: ZapRequest, relays: Vec<String>) {
        let node = self.node(name, domain);
        lock(&self.watch).pending.push(Pending {
            name: name.into(),
            domain: domain.into(),
            node,
            payment_hash: issued.payment_hash.clone(),
            expires_at: issued.expires_at,
            request,
            relays,
            next: Instant::now() + FIRST_CHECK,
            wait: FIRST_CHECK,
        });
        self.wake.notify_one();
    }

    /// Check what is due, until `stop`. Each check runs on its own, so a node
    /// that does not answer holds up only its own zaps.
    pub async fn run(self: Arc<Self>, stop: CancellationToken) {
        loop {
            let next = lock(&self.watch).next_wake();
            let sleep = next.map_or(LONGEST_WAIT, |n| n.saturating_duration_since(Instant::now()));
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = self.wake.notified() => {}
                _ = tokio::time::sleep(sleep) => {}
            }
            let due = lock(&self.watch).take_due(Instant::now());
            for p in due {
                tokio::spawn(self.clone().check(p));
            }
        }
    }

    /// Ask the node about one zap. Paid: its receipt goes out. Otherwise it
    /// is watched again, or dropped (see [`decide`]).
    async fn check(self: Arc<Self>, p: Pending) {
        let answer = self.dir.verify(&p.name, &p.domain, &p.payment_hash).await;
        let node = p.node;
        let (request, relays) = (p.request.clone(), p.relays.clone());
        let next = decide(p, answer, crate::unix_now(), Instant::now());
        {
            let mut w = lock(&self.watch);
            w.done(node);
            if let Next::Again(p) = &next {
                w.pending.push((**p).clone());
            }
        }
        self.wake.notify_one();
        if let Next::Send(v) = next {
            self.send(&request, &relays, &v.pr, v.preimage.as_deref()).await;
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
        // Tor and I2P names are never looked up without a proxy.
        let relays: Vec<String> = relays
            .iter()
            .filter(|r| route.is_some() || !deadhop_net::hosts::never_direct(r))
            .cloned()
            .collect();
        if relays.is_empty() {
            return Err("none of the zap request's relays can be reached without a proxy".into());
        }
        let routes = relays.iter().map(|r| (r.clone(), route.clone())).collect();
        let pool = Pool::routed(self.keys.clone(), routes);
        let sent = async {
            pool.connect(&relays).await.map_err(crate::why)?;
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
        // A relay URL the pool would refuse does not keep the receipt from the others.
        let json = zap_request(&[&url, "wss://a.example,wss://b.example"], "21000");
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
        let (request, relays) = z.accept("alice", "pay.example", &json, 1000).unwrap();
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

        // Tor names are never looked up without a proxy.
        z.send(&request, &["wss://abc.onion".to_string()], "lnbc1", None).await;
        assert_eq!(z.failed.load(Ordering::Relaxed), 2);

        // A full watch list refuses more zaps for that node until some are paid or expire.
        for _ in 0..MAX_PENDING_PER_NODE {
            off.watch("alice", "pay.example", &stale, request.clone(), relays.clone());
        }
        off.private_relays.store(true, Ordering::Relaxed);
        assert!(off
            .accept("alice", "pay.example", &json, 1000)
            .unwrap_err()
            .contains("too many zaps"));
        s.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_p_tag_must_name_the_zap_key() {
        let s = stack_with(Backend::Lnd, |c| c.zaps = true).await;
        let z = zapper(&s);
        z.private_relays.store(true, Ordering::Relaxed);
        let r = crate::zap::tests::recipient();
        let with_p = |p: &str| {
            crate::zap::tests::request(
                &Keys::generate(),
                vec![vec!["p", &r], vec!["P", p], vec!["relays", "wss://relay.example"]],
            )
        };
        let other = Keys::generate().public_key().to_hex();
        let e = z.accept("alice", "pay.example", &with_p(&other), 1000).unwrap_err();
        assert!(e.contains("P tag"), "{e}");
        assert!(z.accept("alice", "pay.example", &with_p(&z.pubkey()), 1000).is_ok());
        s.stop().await;
    }

    fn pending(node: usize, next: Instant) -> Pending {
        let json = zap_request(&["wss://relay.example"], "1000");
        Pending {
            name: "alice".into(),
            domain: "pay.example".into(),
            node,
            payment_hash: "00".repeat(32),
            expires_at: 1_000,
            request: crate::zap::check_request(&json, 1000).unwrap(),
            relays: vec!["wss://relay.example".into()],
            next,
            wait: FIRST_CHECK,
        }
    }

    #[test]
    fn checks_are_spread_over_nodes_and_within_each_nodes_minute() {
        let t0 = Instant::now();
        let mut w = Watch::default();
        assert_eq!(w.next_wake(), None);
        // One check per node at a time; a zap not yet due waits.
        w.pending = vec![
            pending(1, t0),
            pending(1, t0),
            pending(2, t0),
            pending(3, t0 + LONGEST_WAIT),
        ];
        let first = w.take_due(t0);
        assert_eq!(first.iter().map(|p| p.node).collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!((w.checking(), w.waiting_on(1), w.waiting_on(2)), (2, 2, 1));
        // Node 1 is busy: the next wake is node 3's zap.
        assert_eq!(w.next_wake(), Some(t0 + LONGEST_WAIT));
        assert!(w.take_due(t0).is_empty());
        w.done(1);
        w.done(1);
        w.done(2);
        assert_eq!(w.checking(), 0);
        assert_eq!(w.next_wake(), Some(t0));

        // At most CHECKS_AT_ONCE in all.
        let mut w = Watch {
            pending: (0..CHECKS_AT_ONCE + 2).map(|n| pending(n, t0)).collect(),
            ..Default::default()
        };
        assert_eq!(w.take_due(t0).len(), CHECKS_AT_ONCE);
        assert_eq!(w.next_wake(), None);

        // A node's minute used up: its zap waits until the oldest check is a minute old.
        let mut w = Watch::default();
        let mut at = t0;
        for _ in 0..CHECKS_PER_MINUTE {
            w.pending.push(pending(7, at));
            assert_eq!(w.take_due(at).len(), 1);
            w.done(7);
            at += Duration::from_secs(1);
        }
        w.pending.push(pending(7, at));
        assert!(w.take_due(at).is_empty());
        // It keeps its place, and the loop sleeps until the oldest check is a minute old.
        assert_eq!(w.pending[0].next, at);
        assert_eq!(w.next_wake(), Some(t0 + Duration::from_secs(60)));
        assert_eq!(w.take_due(t0 + Duration::from_secs(60)).len(), 1);
    }

    #[test]
    fn with_a_full_list_every_zap_gets_checked_in_turn() {
        // MAX_PENDING_PER_NODE unpaid zaps on one node, arriving 100 ms apart,
        // run for ten minutes on a simulated clock.
        let t0 = Instant::now();
        let mut w = Watch::default();
        for i in 0..MAX_PENDING_PER_NODE {
            let mut p = pending(1, t0 + Duration::from_millis(100 * i as u64) + FIRST_CHECK);
            p.payment_hash = format!("{i:064x}");
            w.pending.push(p);
        }
        let unpaid = || -> Result<Verified, Fail> {
            Ok(Verified {
                settled: false,
                preimage: None,
                pr: "lnbc1".into(),
                unchecked: false,
            })
        };
        let mut checked: HashMap<String, Vec<Instant>> = HashMap::new();
        let mut now = t0;
        let end = t0 + Duration::from_secs(600);
        while now < end {
            for p in w.take_due(now) {
                checked.entry(p.payment_hash.clone()).or_default().push(now);
                w.done(p.node);
                let Next::Again(p) = decide(p, unpaid(), 0, now) else { panic!("an unpaid zap is watched on") };
                w.pending.push(*p);
            }
            // The loop never spins: it always sleeps until something is due.
            let next = w.next_wake().unwrap();
            assert!(next > now);
            now = next;
        }
        assert_eq!(checked.len(), MAX_PENDING_PER_NODE, "every zap was checked");
        let total: usize = checked.values().map(Vec::len).sum();
        assert!(total <= CHECKS_PER_MINUTE * 10 + CHECKS_PER_MINUTE, "{total} checks");
        let longest = checked
            .values()
            .flat_map(|t| t.windows(2).map(|w| w[1] - w[0]))
            .max()
            .unwrap();
        assert!(longest <= Duration::from_secs(150), "longest gap {longest:?}");
    }

    #[test]
    fn what_each_answer_means() {
        let at = Instant::now();
        let answer = |settled: bool, unchecked: bool| -> Result<Verified, Fail> {
            Ok(Verified {
                settled,
                preimage: None,
                pr: "lnbc1".into(),
                unchecked,
            })
        };
        let again = |n: Next| if let Next::Again(p) = n { *p } else { panic!("{n:?}") };
        assert!(matches!(
            decide(pending(1, at), answer(true, false), 0, at),
            Next::Send(_)
        ));
        // Unpaid: backs off, until past the grace.
        let p = again(decide(pending(1, at), answer(false, false), 1_000, at));
        assert_eq!((p.next, p.wait), (at + FIRST_CHECK, FIRST_CHECK * 3 / 2));
        assert!(matches!(
            decide(pending(1, at), answer(false, false), 1_000 + GRACE_SECS + 1, at),
            Next::Drop
        ));
        // Not asked this time: soon again, past the grace too, and only then given up.
        let p = again(decide(pending(1, at), answer(false, true), 1_000 + GRACE_SECS + 1, at));
        assert_eq!((p.next, p.wait), (at + UNCHECKED_RETRY, FIRST_CHECK));
        assert!(matches!(
            decide(pending(1, at), answer(false, true), 1_000 + GIVE_UP_SECS + 1, at),
            Next::Drop
        ));
        // The node did not answer: as for an unpaid zap, until given up.
        let p = again(decide(
            pending(1, at),
            Err(Fail::Unavailable),
            1_000 + GRACE_SECS + 1,
            at,
        ));
        assert_eq!(p.wait, FIRST_CHECK * 3 / 2);
        assert!(matches!(
            decide(pending(1, at), Err(Fail::RateLimited), 1_000 + GIVE_UP_SECS + 1, at),
            Next::Drop
        ));
        assert!(matches!(
            decide(pending(1, at), Err(Fail::NoInvoice), 0, at),
            Next::Drop
        ));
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
