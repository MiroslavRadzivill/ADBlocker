// Copyright (C) 2026 Mercury Li
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License version 3 as
// published by the Free Software Foundation.

use std::io::{Read, Write};

use anyhow::Result;
use serde::Serialize;

use super::{Ctx, print_json, unknown};
use crate::{clock, pause::Pauses, protocol};

#[derive(Serialize)]
struct Check {
    name: &'static str,
    ok: bool,
    detail: String,
}

/// Local self-test: what can be checked without the network.
/// Private DNS / QUIC / pinning live in the host program, which reports
/// them through status; here we check daemon, lists and pauses.
pub(super) fn run(
    ctx: &Ctx<'_>,
    args: &[&str],
    _input: &mut dyn Read,
    out: &mut dyn Write,
) -> Result<()> {
    let Ctx { paths, host, .. } = *ctx;
    let json = match args {
        ["doctor"] => false,
        ["doctor", "--json"] => true,
        _ => return unknown(args),
    };
    let now = clock::now();
    let mut checks = Vec::new();
    let running = host.running();
    checks.push(Check {
        name: "daemon",
        ok: running.is_some(),
        detail: match running {
            Some(pid) => format!("running (pid {pid})"),
            None => "not running: traffic passes unfiltered".to_owned(),
        },
    });
    let lists = protocol::lists(paths, running);
    let enabled: Vec<_> = lists.iter().filter(|l| l.enabled).collect();
    let errors: Vec<_> = enabled.iter().filter(|l| l.error.is_some()).collect();
    checks.push(Check {
        name: "lists",
        ok: !enabled.is_empty() && errors.is_empty(),
        detail: format!("{} enabled, {} with errors", enabled.len(), errors.len()),
    });
    let stale = enabled
        .iter()
        .filter(|l| l.updated.is_none_or(|u| now.saturating_sub(u) > 7 * 86_400))
        .count();
    checks.push(Check {
        name: "lists-fresh",
        ok: stale == 0,
        detail: format!("{stale} enabled lists not updated in 7 days"),
    });
    let pauses = Pauses::read(&paths.pauses(), now);
    let paused_all = pauses.all().is_some();
    checks.push(Check {
        name: "pauses",
        ok: !paused_all,
        detail: if paused_all {
            "filtering is paused for every app".to_owned()
        } else {
            "no global pause".to_owned()
        },
    });
    if json {
        print_json(out, &checks)
    } else {
        for check in &checks {
            writeln!(
                out,
                "{} {}: {}",
                if check.ok { "ok  " } else { "FAIL" },
                check.name,
                check.detail
            )?;
        }
        Ok(())
    }
}
