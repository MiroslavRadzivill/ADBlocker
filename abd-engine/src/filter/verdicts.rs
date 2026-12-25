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

use std::collections::HashMap;

/// Host verdicts already judged by this generation of the rules. The
/// cache lives and dies with its `Filters`, so a new generation can
/// never serve a verdict of the old one. Bounded: verdicts are kept in
/// two halves, the older dropped whole when the newer fills, so no
/// lookup or eviction scans the cache. A hit in the older half is
/// promoted, which keeps what repeats. Keys are borrowed on lookup:
/// a hit allocates nothing.
#[derive(Default)]
pub(crate) struct VerdictCache {
    current: Verdicts,
    previous: Verdicts,
}

pub(super) const MAX_VERDICTS: usize = 4096;
/// The verdict kinds `AppFilters::cached` distinguishes.
const VERDICT_KINDS: usize = 4;

type HostVerdicts = HashMap<Box<str>, [Option<bool>; VERDICT_KINDS]>;

#[derive(Default)]
struct Verdicts {
    shared: HostVerdicts,
    by_app: HashMap<Box<str>, HostVerdicts>,
    len: usize,
}

impl Verdicts {
    fn get(&self, app: Option<&str>, host: &str, kind: u8) -> Option<bool> {
        let kinds = match app {
            Some(app) => self.by_app.get(app)?.get(host)?,
            None => self.shared.get(host)?,
        };
        kinds[usize::from(kind)]
    }

    fn put(&mut self, app: Option<&str>, host: &str, kind: u8, verdict: bool) {
        let kinds = match app {
            Some(app) => self
                .by_app
                .entry(app.into())
                .or_default()
                .entry(host.into())
                .or_insert([None; VERDICT_KINDS]),
            None => self
                .shared
                .entry(host.into())
                .or_insert([None; VERDICT_KINDS]),
        };
        if kinds[usize::from(kind)].replace(verdict).is_none() {
            self.len += 1;
        }
    }
}

impl VerdictCache {
    pub(super) fn get(&mut self, app: Option<&str>, host: &str, kind: u8) -> Option<bool> {
        if let Some(verdict) = self.current.get(app, host, kind) {
            return Some(verdict);
        }
        let verdict = self.previous.get(app, host, kind)?;
        self.put(app, host, kind, verdict);
        Some(verdict)
    }

    pub(super) fn put(&mut self, app: Option<&str>, host: &str, kind: u8, verdict: bool) {
        if self.current.len >= MAX_VERDICTS / 2 && self.current.get(app, host, kind).is_none() {
            self.previous = std::mem::take(&mut self.current);
        }
        self.current.put(app, host, kind, verdict);
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.current.len + self.previous.len
    }
}
