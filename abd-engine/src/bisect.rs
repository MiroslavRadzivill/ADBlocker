// Copyright (C) 2026 Mercury Li
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License version 3 as
// published by the Free Software Foundation.

//! Breakage assistant: find the one enabled list that breaks an app by
//! halving the suspects. Each step temporarily disables half of the
//! remaining candidates (everything else the user had on stays on) and
//! asks whether the app works now, so the culprit is found in log2 steps.
//! The original selection is saved first and restored on cancel, on
//! "keep", and when no single list is to blame. Nothing here runs by
//! itself: every step is the user's explicit answer.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::malformed::Malformed;
use crate::paths::Paths;
use crate::{apps, files, sources};

#[derive(Clone, Serialize, Deserialize)]
pub struct Bisect {
    /// The app that broke, if the user named one.
    pub app: Option<String>,
    /// Lists enabled before the search started.
    pub original: Vec<String>,
    /// Lists still suspected.
    pub candidates: Vec<String>,
    /// Lists disabled for the current test.
    pub disabled_now: Vec<String>,
    pub step: usize,
    /// "testing", "found" or "none".
    pub phase: String,
    pub culprit: Option<String>,
    /// The last candidate is disabled alone to confirm it.
    #[serde(default)]
    pub confirming: bool,
}

impl Bisect {
    pub fn active(&self) -> bool {
        self.phase == "testing" || self.phase == "found"
    }
}

fn save(paths: &Paths, state: &Bisect) -> Result<()> {
    files::replace(&paths.bisect(), serde_json::to_string(state)?.as_bytes())?;
    Ok(())
}

pub fn load(paths: &Paths) -> Option<Bisect> {
    let text = files::read_text(&paths.bisect(), 1 << 20).ok()?;
    serde_json::from_str(&text).ok()
}

fn clear(paths: &Paths) {
    let _ = std::fs::remove_file(paths.bisect());
}

/// Enables exactly `enabled` among the lists the search knows about;
/// subscriptions added meanwhile are left as they are.
fn apply(paths: &Paths, known: &[String], enabled: &[String]) -> Result<()> {
    let mut selection = String::new();
    for url in known {
        if !enabled.contains(url) {
            selection.push('#');
        }
        selection.push_str(url);
        selection.push('\n');
    }
    sources::configure(paths, &selection)
}

fn restore(paths: &Paths, state: &Bisect) -> Result<()> {
    apply(paths, &state.original, &state.original)
}

/// Disables the first half of the candidates for the next test.
fn next_test(paths: &Paths, state: &mut Bisect) -> Result<()> {
    let half = (state.candidates.len() / 2).max(1);
    state.disabled_now = state.candidates[..half].to_vec();
    state.confirming = state.candidates.len() == 1;
    state.step += 1;
    let enabled: Vec<String> = state
        .original
        .iter()
        .filter(|url| !state.disabled_now.contains(url))
        .cloned()
        .collect();
    apply(paths, &state.original, &enabled)?;
    save(paths, state)
}

pub fn start(paths: &Paths, app: Option<&str>) -> Result<Bisect> {
    if let Some(app) = app
        && apps::Identity::parse(app).is_none()
    {
        bail!(Malformed(format!("not an app identity: {app:?}")));
    }
    if load(paths).is_some_and(|s| s.active()) {
        bail!(Malformed(
            "a breakage search is already running: answer it or cancel it first".to_owned(),
        ));
    }
    let original: Vec<String> = sources::read(paths)
        .into_iter()
        .filter(|s| s.enabled)
        .map(|s| s.url)
        .collect();
    if original.is_empty() {
        bail!(Malformed(
            "no lists are enabled, so no list can be the culprit".to_owned(),
        ));
    }
    let mut state = Bisect {
        app: app.map(str::to_owned),
        candidates: original.clone(),
        original,
        disabled_now: Vec::new(),
        step: 0,
        phase: "testing".to_owned(),
        culprit: None,
        confirming: false,
    };
    next_test(paths, &mut state)?;
    Ok(state)
}

/// The user's answer to "does the app work now?".
pub fn answer(paths: &Paths, works: bool) -> Result<Bisect> {
    let mut state = load(paths)
        .filter(|s| s.phase == "testing")
        .ok_or_else(|| Malformed("no breakage search is waiting for an answer".to_owned()))?;
    if state.confirming {
        // The only candidate was disabled alone.
        if works {
            state.culprit = state.candidates.first().cloned();
            state.phase = "found".to_owned();
            save(paths, &state)?;
        } else {
            restore(paths, &state)?;
            clear(paths);
            state.phase = "none".to_owned();
            state.disabled_now.clear();
        }
        return Ok(state);
    }
    let disabled: Vec<String> = state
        .candidates
        .iter()
        .filter(|url| state.disabled_now.contains(url))
        .cloned()
        .collect();
    let enabled: Vec<String> = state
        .candidates
        .iter()
        .filter(|url| !state.disabled_now.contains(url))
        .cloned()
        .collect();
    if works && disabled.len() == 1 {
        // Only this list was off and the app recovered: confirmed.
        state.culprit = disabled.first().cloned();
        state.candidates = disabled;
        state.phase = "found".to_owned();
        save(paths, &state)?;
        return Ok(state);
    }
    state.candidates = if works { disabled } else { enabled };
    if state.candidates.is_empty() {
        restore(paths, &state)?;
        clear(paths);
        state.phase = "none".to_owned();
        state.disabled_now.clear();
        return Ok(state);
    }
    next_test(paths, &mut state)?;
    Ok(state)
}

/// Ends a found search the way the user chose: keep the culprit off,
/// exclude the app from filtering instead (lists restored), or restore
/// everything as it was.
pub fn resolve(paths: &Paths, choice: &str) -> Result<Bisect> {
    let mut state = load(paths)
        .filter(|s| s.phase == "found")
        .ok_or_else(|| Malformed("no culprit is waiting for a decision".to_owned()))?;
    match choice {
        // The culprit is already the only list off; keeping it off is final.
        "disable" => {}
        "exclude" => {
            let app = state.app.clone().ok_or_else(|| {
                Malformed("no app was named, so there is nothing to exclude".to_owned())
            })?;
            restore(paths, &state)?;
            apps::set_excluded(&paths.apps(), &app, true)?;
        }
        "keep" => restore(paths, &state)?,
        _ => bail!(Malformed(format!(
            "unknown choice {choice:?}: disable, exclude or keep"
        ))),
    }
    clear(paths);
    state.phase = "resolved".to_owned();
    Ok(state)
}

/// Cancels the search and restores the original selection.
pub fn cancel(paths: &Paths) -> Result<Bisect> {
    let mut state = load(paths)
        .filter(|s| s.active())
        .ok_or_else(|| Malformed("no breakage search is running".to_owned()))?;
    restore(paths, &state)?;
    clear(paths);
    state.phase = "cancelled".to_owned();
    state.disabled_now.clear();
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths_with(lists: usize) -> (tempfile::TempDir, Paths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        let mut selection: String = crate::catalog::catalog_lists()
            .into_iter()
            .map(|(_, url)| format!("#{url}\n"))
            .collect();
        selection.extend((0..lists).map(|i| format!("https://example.com/list{i}.txt\n")));
        sources::configure(&paths, &selection).unwrap();
        (dir, paths)
    }

    fn enabled(paths: &Paths) -> Vec<String> {
        sources::read(paths)
            .into_iter()
            .filter(|s| s.enabled)
            .map(|s| s.url)
            .collect()
    }

    #[test]
    fn finds_the_culprit_by_halving_and_cancel_restores() {
        let (_dir, paths) = paths_with(8);
        let culprit = "https://example.com/list5.txt";
        let mut state = start(&paths, Some("com.example.app")).unwrap();
        // The app works exactly when the culprit is disabled.
        while state.phase == "testing" {
            let works = state.disabled_now.iter().any(|u| u == culprit);
            state = answer(&paths, works).unwrap();
            assert!(state.step <= 4, "8 lists need at most 3 tests + confirm");
        }
        assert_eq!(state.phase, "found");
        assert_eq!(state.culprit.as_deref(), Some(culprit));
        // Only the culprit is off while the user decides.
        assert_eq!(enabled(&paths).len(), 7);
        let state = cancel(&paths).unwrap();
        assert_eq!(state.phase, "cancelled");
        assert_eq!(enabled(&paths).len(), 8);
    }

    #[test]
    fn resolve_disable_keeps_only_the_culprit_off() {
        let (_dir, paths) = paths_with(4);
        let culprit = "https://example.com/list0.txt";
        let mut state = start(&paths, None).unwrap();
        while state.phase == "testing" {
            let works = state.disabled_now.iter().any(|u| u == culprit);
            state = answer(&paths, works).unwrap();
        }
        assert_eq!(state.culprit.as_deref(), Some(culprit));
        resolve(&paths, "disable").unwrap();
        let on = enabled(&paths);
        assert_eq!(on.len(), 3);
        assert!(!on.iter().any(|u| u == culprit));
        assert!(load(&paths).is_none());
    }

    #[test]
    fn no_single_culprit_restores_everything() {
        let (_dir, paths) = paths_with(4);
        let mut state = start(&paths, None).unwrap();
        // Never works: the breakage is not one list.
        while state.phase == "testing" {
            state = answer(&paths, false).unwrap();
        }
        assert_eq!(state.phase, "none");
        assert_eq!(enabled(&paths).len(), 4);
        assert!(load(&paths).is_none());
    }

    #[test]
    fn a_second_search_is_refused_while_one_runs() {
        let (_dir, paths) = paths_with(2);
        start(&paths, None).unwrap();
        assert!(start(&paths, None).is_err());
        cancel(&paths).unwrap();
        assert!(start(&paths, None).is_ok());
    }
}
