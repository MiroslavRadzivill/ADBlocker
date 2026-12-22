// Copyright (C) 2026 Mercury Li
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License version 3 as
// published by the Free Software Foundation.

use std::io::{Read, Write};

use anyhow::Result;

use super::{Ctx, changed, print_json, unknown};
use crate::bisect::{self, Bisect};

fn show(out: &mut dyn Write, state: &Bisect, json: bool) -> Result<()> {
    if json {
        return print_json(out, state);
    }
    match state.phase.as_str() {
        "testing" => writeln!(
            out,
            "step {}: {} of {} suspects off; try the app, then `abd bisect answer works|broken`",
            state.step,
            state.disabled_now.len(),
            state.candidates.len()
        )?,
        "found" => writeln!(
            out,
            "culprit: {}\n`abd bisect resolve disable|exclude|keep`",
            state.culprit.as_deref().unwrap_or("?")
        )?,
        "none" => writeln!(out, "no single list is to blame; your lists are restored")?,
        phase => writeln!(out, "{phase}; your lists are as you chose")?,
    }
    Ok(())
}

pub(super) fn run(
    ctx: &Ctx<'_>,
    args: &[&str],
    _input: &mut dyn Read,
    out: &mut dyn Write,
) -> Result<()> {
    let Ctx { paths, host, .. } = *ctx;
    let (args, json) = match args.split_last() {
        Some((&"--json", rest)) => (rest, true),
        _ => (args, false),
    };
    let state = match args {
        ["bisect", "status"] => match bisect::load(paths) {
            Some(state) => state,
            None if json => {
                return print_json(out, &serde_json::json!({ "phase": "idle" }));
            }
            None => {
                writeln!(out, "no breakage search is running")?;
                return Ok(());
            }
        },
        ["bisect", "start"] => bisect::start(paths, None)?,
        ["bisect", "start", app] => bisect::start(paths, Some(app))?,
        ["bisect", "answer", "works"] => bisect::answer(paths, true)?,
        ["bisect", "answer", "broken"] => bisect::answer(paths, false)?,
        ["bisect", "resolve", choice] => bisect::resolve(paths, choice)?,
        ["bisect", "cancel"] => bisect::cancel(paths)?,
        _ => return unknown(args),
    };
    changed(host)?;
    show(out, &state, json)
}
