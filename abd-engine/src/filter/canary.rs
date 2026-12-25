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

//! Immune Canary Diff: compares a newly compiled filter generation against
//! the previous generation over recently allowed `(app, host)` pairs from the
//! opt-in rolling RAM buffer in `crate::live`.

use std::collections::BTreeSet;

use super::Filters;

/// An `(app, host)` pair that was previously allowed and would be blocked by a
/// newly compiled filter generation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CanaryHit {
    pub app: String,
    pub host: String,
}

/// Returns a sorted, deduplicated list of `(app, host)` pairs that were allowed
/// under `old` and would become blocked under `new`.
pub fn newly_blocked_active_hosts(
    old: &Filters,
    new: &Filters,
    seen_allowed: &[(String, String)],
) -> Vec<CanaryHit> {
    if seen_allowed.is_empty() {
        return Vec::new();
    }
    let mut hits = BTreeSet::new();
    for (app, host) in seen_allowed {
        if host.is_empty() {
            continue;
        }
        let was_blocked = old.for_app(app).blocks_host(host);
        if !was_blocked && new.for_app(app).blocks_host(host) {
            hits.insert(CanaryHit {
                app: app.clone(),
                host: host.clone(),
            });
        }
    }
    hits.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(lines: &[&str]) -> Filters {
        crate::public_suffix::install();
        let joined = lines.join("\n");
        Filters::build(
            std::iter::once(Ok((std::path::Path::new("lists/test.txt"), joined))),
            None,
            false,
            16,
        )
        .expect("filters build")
    }

    #[test]
    fn reports_only_newly_blocked_active_hosts_sorted_and_deduplicated() {
        let old = build(&["||already.example^"]);
        let new = build(&["||already.example^", "||breaking.example^"]);
        let seen = vec![
            ("com.app.a".to_owned(), "safe.example".to_owned()),
            ("com.app.a".to_owned(), "already.example".to_owned()),
            ("com.app.b".to_owned(), "breaking.example".to_owned()),
            ("com.app.a".to_owned(), "breaking.example".to_owned()),
            ("com.app.a".to_owned(), "breaking.example".to_owned()),
        ];

        let hits = newly_blocked_active_hosts(&old, &new, &seen);
        assert_eq!(
            hits,
            vec![
                CanaryHit {
                    app: "com.app.a".to_owned(),
                    host: "breaking.example".to_owned(),
                },
                CanaryHit {
                    app: "com.app.b".to_owned(),
                    host: "breaking.example".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn empty_buffer_returns_no_hits() {
        let old = build(&[]);
        let new = build(&["||anything.example^"]);
        assert!(newly_blocked_active_hosts(&old, &new, &[]).is_empty());
    }
}
