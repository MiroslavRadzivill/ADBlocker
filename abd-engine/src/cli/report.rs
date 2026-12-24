// Copyright (C) 2026 Mercury Li
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License version 3 as
// published by the Free Software Foundation.

use std::io::{Read, Write};

use anyhow::Result;

use super::{Ctx, print_json, unknown};
use crate::protocol;

/// A bug report the user can preview before sharing: status and list
/// health with subscription URLs reduced to their host, so private
/// list addresses and tokens in paths never leave the device.
pub(super) fn run(
    ctx: &Ctx<'_>,
    args: &[&str],
    _input: &mut dyn Read,
    out: &mut dyn Write,
) -> Result<()> {
    let Ctx { paths, host, .. } = *ctx;
    match args {
        ["report"] | ["report", "--json"] => {}
        _ => return unknown(args),
    }
    let lists: Vec<_> = protocol::lists(paths, host.running())
        .unwrap_or_default()
        .into_iter()
        .map(|l| {
            serde_json::json!({
                "host": host_of(&l.url),
                "enabled": l.enabled,
                "title": l.title,
                "rules": l.rules,
                "updated": l.updated,
                "error": l.error.is_some(),
            })
        })
        .collect();
    print_json(
        out,
        &serde_json::json!({
            "version": host.version(),
            "daemon_running": host.running().is_some(),
            "lists": lists,
        }),
    )
}

fn host_of(url: &str) -> &str {
    let rest = url.split("://").nth(1).unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    // Basic-auth credentials are part of the authority, not the host.
    authority.rsplit('@').next().unwrap_or(authority)
}

#[cfg(test)]
mod tests {
    use super::host_of;

    #[test]
    fn report_keeps_only_the_host_of_a_subscription() {
        assert_eq!(
            host_of("https://example.com/private/list.txt?token=secret"),
            "example.com"
        );
        assert_eq!(host_of("local:my-list"), "local:my-list");
        assert_eq!(
            host_of("https://user:pass@example.com:8443/list.txt"),
            "example.com:8443"
        );
    }
}
