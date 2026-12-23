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

//! Filter-table chain builders for QUIC refusal and DoT blocking.

use std::fmt::Write as _;

use super::{DOT, Family, MARK_BYPASS, QUIC, mark, xtbpf};

pub(super) fn append(
    text: &mut String,
    family: Family,
    ranges: &[(u32, u32)],
    quic_exempt: &[(u32, u32)],
    block_dot_853: bool,
    use_bpf: bool,
    gate: &str,
) {
    writeln!(text, "*filter\n:{QUIC} - [0:0]\n:{DOT} - [0:0]").unwrap();
    let bypass = mark(MARK_BYPASS);
    writeln!(text, "-A {QUIC} -m mark --mark {bypass} -j RETURN").unwrap();
    for net in family.local() {
        writeln!(text, "-A {QUIC} -d {net} -j RETURN").unwrap();
    }
    // Apps the user let use QUIC leave the chain before the refusal,
    // whichever matcher refuses the rest.
    for &(start, end) in quic_exempt {
        writeln!(
            text,
            "-A {QUIC} -m owner --uid-owner {start}-{end} -j RETURN"
        )
        .unwrap();
    }
    let unreachable = match family {
        Family::V4 => "icmp-port-unreachable",
        Family::V6 => "icmp6-port-unreachable",
    };
    if use_bpf {
        writeln!(
            text,
            "-A {QUIC} -m bpf --object-pinned {} {gate} -j REJECT --reject-with {unreachable}",
            xtbpf::PIN_UID
        )
        .unwrap();
    } else {
        for &(start, end) in ranges {
            writeln!(
                text,
                "-A {QUIC} -m owner --uid-owner {start}-{end} {gate} -j REJECT --reject-with {unreachable}"
            )
            .unwrap();
        }
    }
    writeln!(text, "-A {DOT} -m mark --mark {bypass} -j RETURN").unwrap();
    for net in family.local() {
        writeln!(text, "-A {DOT} -d {net} -j RETURN").unwrap();
    }
    if use_bpf {
        // The pinned program gates itself on cfg_map so toggling DoT needs no restore.
        writeln!(
            text,
            "-A {DOT} -p tcp -m bpf --object-pinned {} {gate} -j REJECT --reject-with tcp-reset",
            family.dot_pin()
        )
        .unwrap();
    } else if block_dot_853 {
        // xt_REJECT's tcp-reset check requires -p tcp on the rule itself.
        for &(start, end) in ranges {
            writeln!(
                text,
                "-A {DOT} -p tcp -m owner --uid-owner {start}-{end} {gate} -j REJECT --reject-with tcp-reset"
            )
            .unwrap();
        }
    }
    text.push_str("COMMIT\n");
}
