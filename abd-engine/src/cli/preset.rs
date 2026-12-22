// Copyright (C) 2026 Mercury Li
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License version 3 as
// published by the Free Software Foundation.

use std::io::{Read, Write};

use anyhow::Result;

use super::{Ctx, changed, print_json, unknown};
use crate::malformed::Malformed;
use crate::presets;

pub(super) fn run(
    ctx: &Ctx<'_>,
    args: &[&str],
    _input: &mut dyn Read,
    out: &mut dyn Write,
) -> Result<()> {
    let Ctx { paths, host, .. } = *ctx;
    match args {
        ["preset", "list"] => {
            for preset in presets::PRESETS {
                let p = presets::preview(paths, preset);
                writeln!(
                    out,
                    "{}: {} lists, {} known rules{} — {}",
                    p.name,
                    p.lists,
                    p.known_rules,
                    if p.unknown_lists > 0 {
                        format!(" (+{} not downloaded)", p.unknown_lists)
                    } else {
                        String::new()
                    },
                    p.summary
                )?;
            }
            Ok(())
        }
        ["preset", "list", "--json"] => {
            let previews: Vec<_> = presets::PRESETS
                .iter()
                .map(|p| presets::preview(paths, p))
                .collect();
            print_json(out, &previews)
        }
        ["preset", "apply", name] => {
            let preset = presets::find(name).ok_or_else(|| {
                Malformed(format!(
                    "unknown preset {name:?}: light, balanced or strict"
                ))
            })?;
            presets::apply(paths, preset)?;
            changed(host)
        }
        _ => unknown(args),
    }
}
