// Copyright (C) 2026 Mercury Li
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License version 3 as
// published by the Free Software Foundation.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

//! Answers of the encrypted upstream, kept for their lifetime so a
//! repeated lookup does not wake the radio and the TLS session again.
//! Only this upstream is cached: plain lookups go to the network's
//! resolver unchanged, and its cache is the system's. An answer is
//! kept for the app, network mark, destination and configuration it
//! was fetched for, exactly as its connection was, so one app's
//! resolver answer is never served to another. The rules still judge
//! every lookup before this is asked, and a kept answer is filtered
//! for CNAME cloaking again on its way out, so a new generation of
//! rules applies at once. Nothing is written to disk.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

use super::{DnsConfig, Origin};
use crate::dns;

const MAX_ENTRIES: usize = 2048;
/// Larger answers are relayed and forgotten: the bound is on memory,
/// not only on entries.
const MAX_ANSWER: usize = 4096;
/// A kept answer lives at least this long, however short the lifetime
/// the upstream gave it, and at most an hour. A lifetime of zero is
/// the upstream saying not to keep it at all, and is obeyed.
const MIN_TTL: Duration = Duration::from_secs(60);
const MAX_TTL: Duration = Duration::from_secs(3600);
/// Negative answers (NXDOMAIN, no data) are kept briefly: long enough
/// to quiet an SDK retrying a dead name, short enough that a name
/// appearing is noticed.
const MIN_NEGATIVE_TTL: Duration = Duration::from_secs(30);
const MAX_NEGATIVE_TTL: Duration = Duration::from_secs(120);
const DEFAULT_NEGATIVE_TTL: Duration = Duration::from_secs(60);

const RECURSION_DESIRED: u16 = 0x0100;
const CHECKING_DISABLED: u16 = 0x0010;
const RCODE_NXDOMAIN: u16 = 3;

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct Key {
    /// The configuration the answer was fetched under, by identity;
    /// the entry also holds it weakly and is served only while that
    /// very configuration is the one asked with.
    config: usize,
    origin: Origin,
    /// The question name on the wire, lower-cased: case is the
    /// resolver's randomization, not part of the question.
    name: Box<[u8]>,
    kind: u16,
    class: u16,
    flags: u16,
    /// Everything after the question, verbatim: an EDNS OPT record
    /// with its DNSSEC and client-subnet options is part of what was
    /// asked, and a different one is a different question.
    tail: Box<[u8]>,
}

impl Key {
    pub(super) fn of(config: &Arc<DnsConfig>, origin: Origin, request: &[u8]) -> Option<Self> {
        let question = dns::Question::parse(request, false)?;
        let mut name = question.name().to_vec();
        name.make_ascii_lowercase();
        Some(Self {
            config: Arc::as_ptr(config) as usize,
            origin,
            name: name.into_boxed_slice(),
            kind: question.kind(),
            class: question.class(),
            flags: question.flags() & (RECURSION_DESIRED | CHECKING_DISABLED),
            tail: request[question.end()..].to_vec().into_boxed_slice(),
        })
    }
}

struct Entry {
    config: Weak<DnsConfig>,
    answer: Box<[u8]>,
    stored: Instant,
    expires: Instant,
}

impl Entry {
    fn fresh(&self, config: &Arc<DnsConfig>, now: Instant) -> bool {
        now < self.expires
            && self
                .config
                .upgrade()
                .is_some_and(|held| Arc::ptr_eq(&held, config))
    }
}

/// The answer a leader fetched, shared with the lookups that waited
/// for the same question; none when the leader got no answer.
type Shared = Option<Arc<[u8]>>;

#[derive(Default)]
struct Inner {
    current: HashMap<Key, Entry>,
    previous: HashMap<Key, Entry>,
    inflight: HashMap<Key, watch::Receiver<Option<Shared>>>,
}

pub(super) enum Begin {
    /// A kept answer, already carrying this query's ID and name case.
    Hit(Vec<u8>),
    /// This lookup fetches upstream; the guard shares its answer with
    /// the waiters and frees the question when dropped.
    Lead(Lead),
    /// The same question is already being fetched; wait for it.
    Wait(watch::Receiver<Option<Shared>>),
}

pub(super) struct Lead {
    inner: Arc<Mutex<Inner>>,
    key: Key,
    done: watch::Sender<Option<Shared>>,
}

impl Lead {
    /// Shares the fetched answer with the waiters and keeps it for
    /// its lifetime. Call before the guard is dropped.
    pub(super) fn finish(self, config: &Arc<DnsConfig>, answer: Option<&[u8]>) {
        if let Some(answer) = answer {
            let mut inner = self.inner.lock().unwrap();
            if let Some(lifetime) = lifetime(answer) {
                if inner.current.len() >= MAX_ENTRIES / 2 && !inner.current.contains_key(&self.key)
                {
                    inner.previous = std::mem::take(&mut inner.current);
                }
                let now = Instant::now();
                inner.current.insert(
                    self.key.clone(),
                    Entry {
                        config: Arc::downgrade(config),
                        answer: answer.into(),
                        stored: now,
                        expires: now + lifetime,
                    },
                );
            }
        }
        let _ = self.done.send(Some(answer.map(Arc::from)));
    }
}

impl Drop for Lead {
    fn drop(&mut self) {
        let mut inner = self.inner.lock().unwrap();
        // Only the leader that registered the question frees it; a
        // waiter that took over after it has its own registration.
        if inner
            .inflight
            .get(&self.key)
            .is_some_and(|held| held.same_channel(&self.done.subscribe()))
        {
            inner.inflight.remove(&self.key);
        }
    }
}

#[derive(Default)]
pub(super) struct Cache {
    inner: Arc<Mutex<Inner>>,
}

impl Cache {
    pub(super) fn begin(&self, key: &Key, config: &Arc<DnsConfig>, request: &[u8]) -> Begin {
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        for generation in [&inner.current, &inner.previous] {
            if let Some(entry) = generation.get(key)
                && entry.fresh(config, now)
            {
                return Begin::Hit(adapt(&entry.answer, request, now - entry.stored));
            }
        }
        if let Some(waiting) = inner.inflight.get(key) {
            return Begin::Wait(waiting.clone());
        }
        let (done, waiting) = watch::channel(None);
        inner.inflight.insert(key.clone(), waiting);
        Begin::Lead(Lead {
            inner: self.inner.clone(),
            key: key.clone(),
            done,
        })
    }
}

/// The shared answer of a leader, carrying this query's ID and name
/// case. Its lifetimes are the upstream's own: it was fetched now.
pub(super) fn adapt_shared(answer: &[u8], request: &[u8]) -> Vec<u8> {
    adapt(answer, request, Duration::ZERO)
}

fn adapt(answer: &[u8], request: &[u8], age: Duration) -> Vec<u8> {
    let mut answer = answer.to_vec();
    answer[..2].copy_from_slice(&request[..2]);
    // The question name echoes the case this query used, not the case
    // of the query the answer was fetched for. The names differ only
    // in case: the key lower-cases them.
    if let (Some(asked), Some(answered)) = (
        dns::Question::parse(request, false),
        dns::Question::parse(&answer, true),
    ) && asked.name().len() == answered.name().len()
    {
        let start = dns::HEADER;
        answer[start..start + asked.name().len()].copy_from_slice(asked.name());
    }
    dns::age_reply(&mut answer, age.as_secs().min(u64::from(u32::MAX)) as u32);
    answer
}

/// How long `answer` may be kept, or none when it may not: a truncated
/// or failed reply, an oversized one, or a lifetime of zero.
fn lifetime(answer: &[u8]) -> Option<Duration> {
    if answer.len() > MAX_ANSWER {
        return None;
    }
    let info = dns::reply_info(answer)?;
    if info.truncated {
        return None;
    }
    match (info.rcode, info.answers) {
        (0, 1..) => {
            let ttl = info.min_answer_ttl?;
            (ttl > 0).then(|| Duration::from_secs(u64::from(ttl)).clamp(MIN_TTL, MAX_TTL))
        }
        (0, 0) | (RCODE_NXDOMAIN, _) => Some(
            info.soa_ttl
                .map(|ttl| Duration::from_secs(u64::from(ttl)))
                .unwrap_or(DEFAULT_NEGATIVE_TTL)
                .clamp(MIN_NEGATIVE_TTL, MAX_NEGATIVE_TTL),
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &[u8], kind: u16) -> Vec<u8> {
        let mut bytes = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0".to_vec();
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(&kind.to_be_bytes());
        bytes.extend_from_slice(&[0, 1]);
        bytes
    }

    fn answer(request: &[u8], ttl: u32) -> Vec<u8> {
        dns::Question::parse(request, false)
            .unwrap()
            .local_answer(ttl, false)
    }

    #[test]
    fn lifetimes_come_from_the_answer_and_are_clamped() {
        let request = query(b"\x03www\x07example\0", 1);
        assert_eq!(
            lifetime(&answer(&request, 300)),
            Some(Duration::from_secs(300))
        );
        assert_eq!(lifetime(&answer(&request, 5)), Some(MIN_TTL));
        assert_eq!(lifetime(&answer(&request, 86_400)), Some(MAX_TTL));
        // A lifetime of zero is the upstream saying: do not keep this.
        assert_eq!(lifetime(&answer(&request, 0)), None);
        // Truncated and failed replies are not kept.
        let truncated = dns::Question::parse(&request, false)
            .unwrap()
            .local_answer(300, true);
        assert_eq!(lifetime(&truncated), None);
        assert_eq!(lifetime(&dns::servfail(&request).unwrap()), None);
    }

    #[test]
    fn a_negative_answer_is_kept_briefly() {
        let request = query(b"\x03www\x07example\0", 1);
        let nxdomain = dns::Question::parse(&request, false)
            .unwrap()
            .local_answer_with(0, false, crate::dns_config::BlockResponse::Nxdomain);
        assert_eq!(lifetime(&nxdomain), Some(DEFAULT_NEGATIVE_TTL));
    }
}
