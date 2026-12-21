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

use std::io::{Read, Write};

use anyhow::{Result, bail};

use super::{Ctx, changed, unknown};
use crate::malformed::Malformed;
use crate::presets::{self, Preset};

pub(super) fn run(
    ctx: &Ctx<'_>,
    args: &[&str],
    _input: &mut dyn Read,
    out: &mut dyn Write,
) -> Result<()> {
    let Ctx { paths, host, .. } = *ctx;
    let (action, name) = match args {
        ["preset", action @ ("apply" | "revert" | "show"), name] => (*action, *name),
        ["preset", ..] => bail!(Malformed(
            "preset takes apply, revert or show and a preset name".to_owned()
        )),
        _ => return unknown(args),
    };
    let Some(preset) = presets::by_name(name) else {
        bail!(Malformed(format!("unknown preset: {name}")));
    };
    match action {
        "show" => show(preset, out),
        "apply" => {
            let done = preset.apply(paths)?;
            writeln!(
                out,
                "preset {} applied: {} packages, {} hosts changed",
                preset.name, done.packages, done.hosts
            )?;
            changed(host)
        }
        _ => {
            let done = preset.revert(paths)?;
            writeln!(
                out,
                "preset {} reverted: {} packages, {} hosts changed",
                preset.name, done.packages, done.hosts
            )?;
            changed(host)
        }
    }
}

fn show(preset: &Preset, out: &mut dyn Write) -> Result<()> {
    writeln!(out, "preset {}", preset.name)?;
    for package in preset.https_off_packages {
        writeln!(out, "https=off {package}")?;
    }
    for host in preset.https_excluded_hosts {
        writeln!(out, "https-exclusion {host}")?;
    }
    for package in preset.ad_packages {
        writeln!(out, "ad package, choose it to filter: {package}")?;
    }
    Ok(())
}
