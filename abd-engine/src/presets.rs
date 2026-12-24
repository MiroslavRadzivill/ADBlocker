// Copyright (C) 2026 Mercury Li
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License version 3 as
// published by the Free Software Foundation.

use serde::Serialize;

use crate::paths::Paths;
use crate::{catalog, protocol, sources};

/// Opt-in list presets. A preset only pre-fills the user's choice when
/// they explicitly apply it; nothing here enables anything by itself.
pub struct Preset {
    pub name: &'static str,
    pub summary: &'static str,
    pub ids: &'static [&'static str],
}

pub const PRESETS: &[Preset] = &[
    Preset {
        name: "light",
        summary: "Few lists, lowest memory and breakage risk",
        ids: &["hagezi_light", "adguard_mobile"],
    },
    Preset {
        name: "balanced",
        summary: "The default set: ads, tracking and mobile lists",
        ids: &[
            "easylist",
            "adguard_mobile",
            "hagezi_light",
            "ublock",
            "easyprivacy",
        ],
    },
    Preset {
        name: "strict",
        summary: "Balanced plus annoyances, cookies, social and URL tracking",
        ids: &[
            "easylist",
            "adguard_mobile",
            "hagezi_light",
            "ublock",
            "easyprivacy",
            "adguard_tracking",
            "ublock_privacy",
            "adguard_social",
            "adguard_url_tracking",
            "easylist_cookie",
            "fanboy_annoyance",
            "urlhaus",
        ],
    },
];

pub fn find(name: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.name == name)
}

#[derive(Serialize)]
pub struct Preview {
    pub name: &'static str,
    pub summary: &'static str,
    pub lists: usize,
    /// Rules in the copies already downloaded; unknown for the rest.
    pub known_rules: usize,
    pub unknown_lists: usize,
    pub ids: Vec<&'static str>,
}

pub fn preview(paths: &Paths, preset: &Preset) -> Preview {
    let urls: Vec<&str> = catalog::catalog_lists()
        .into_iter()
        .filter(|(id, _)| preset.ids.contains(id))
        .map(|(_, url)| url)
        .collect();
    let known: Vec<Option<usize>> = protocol::lists(paths, None)
        .unwrap_or_default()
        .into_iter()
        .filter(|l| urls.contains(&l.url.as_str()))
        .map(|l| l.rules)
        .collect();
    Preview {
        name: preset.name,
        summary: preset.summary,
        lists: preset.ids.len(),
        known_rules: known.iter().flatten().sum(),
        unknown_lists: preset.ids.len() - known.iter().filter(|r| r.is_some()).count(),
        ids: preset.ids.to_vec(),
    }
}

/// Applies a preset as the user's explicit choice: preset lists on,
/// other catalog lists off, the user's own subscriptions untouched.
pub fn apply(paths: &Paths, preset: &Preset) -> anyhow::Result<()> {
    let mut selection = String::new();
    for (id, url) in catalog::catalog_lists() {
        if preset.ids.contains(&id) {
            selection.push_str(url);
        } else {
            selection.push('#');
            selection.push_str(url);
        }
        selection.push('\n');
    }
    sources::configure(paths, &selection)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_preset_id_exists_in_the_catalog() {
        let ids: Vec<&str> = catalog::catalog_lists()
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        for preset in PRESETS {
            for id in preset.ids {
                assert!(ids.contains(id), "{}: unknown list {id}", preset.name);
            }
        }
    }

    #[test]
    fn presets_grow_from_light_to_strict() {
        assert!(PRESETS[0].ids.len() < PRESETS[1].ids.len());
        assert!(PRESETS[1].ids.len() < PRESETS[2].ids.len());
        for id in PRESETS[0].ids {
            assert!(PRESETS[1].ids.contains(id));
        }
        for id in PRESETS[1].ids {
            assert!(PRESETS[2].ids.contains(id));
        }
    }
}
