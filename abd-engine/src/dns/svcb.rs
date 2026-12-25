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

//! RFC 9460 SVCB/HTTPS wire-format rewriting to keep non-QUIC apps on HTTP/2
//! instead of advertising `h3` and IP hints that race into dropped UDP 443.

use super::{HEADER, skip_name};

const TYPE_SVCB: u16 = 64;
const TYPE_HTTPS: u16 = 65;

const PARAM_MANDATORY: u16 = 0;
const PARAM_ALPN: u16 = 1;
const PARAM_IPV4HINT: u16 = 4;
const PARAM_IPV6HINT: u16 = 6;

/// Strips optional `h3` / `h3-*` ALPN tokens and `ipv4hint`/`ipv6hint` parameters
/// from ServiceMode (`priority >= 1`) SVCB/HTTPS DNS resource records.
///
/// Returns `None` with zero allocation when no record needs modification or when
/// the packet cannot be safely parsed. Parameters listed in `mandatory` (key 0)
/// are never dropped to stay strictly compliant with RFC 9460.
pub fn strip_quic_hints(reply: &[u8]) -> Option<Vec<u8>> {
    let header = reply.get(..HEADER)?;
    // Only rewrite DNS responses (QR = 1).
    if header[2] & 0x80 == 0 {
        return None;
    }
    let qd = usize::from(u16::from_be_bytes([header[4], header[5]]));
    let an = usize::from(u16::from_be_bytes([header[6], header[7]]));
    let ns = usize::from(u16::from_be_bytes([header[8], header[9]]));
    let ar = usize::from(u16::from_be_bytes([header[10], header[11]]));
    let rr_total = an.checked_add(ns)?.checked_add(ar)?;
    if rr_total == 0 {
        return None;
    }

    let mut pos = HEADER;
    for _ in 0..qd {
        let next = skip_name(reply, pos)?;
        pos = next.checked_add(4)?;
        if pos > reply.len() {
            return None;
        }
    }

    let mut out: Option<Vec<u8>> = None;
    let mut cursor = 0usize;

    for _ in 0..rr_total {
        let name_end = skip_name(reply, pos)?;
        let rr_head_end = name_end.checked_add(10)?;
        if rr_head_end > reply.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([reply[name_end], reply[name_end + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([
            reply[name_end + 8],
            reply[name_end + 9],
        ]));
        let rd_end = rr_head_end.checked_add(rdlen)?;
        if rd_end > reply.len() {
            return None;
        }

        if (rtype == TYPE_SVCB || rtype == TYPE_HTTPS)
            && let Some(new_rdata) = rewrite_svcb_rdata(&reply[rr_head_end..rd_end])
        {
            let Ok(new_rdlen) = u16::try_from(new_rdata.len()) else {
                return None;
            };
            let buf = out.get_or_insert_with(|| Vec::with_capacity(reply.len()));
            buf.extend_from_slice(&reply[cursor..name_end + 8]);
            buf.extend_from_slice(&new_rdlen.to_be_bytes());
            buf.extend_from_slice(&new_rdata);
            cursor = rd_end;
        }
        pos = rd_end;
    }

    if let Some(mut buf) = out {
        buf.extend_from_slice(&reply[cursor..]);
        Some(buf)
    } else {
        None
    }
}

fn rewrite_svcb_rdata(rdata: &[u8]) -> Option<Vec<u8>> {
    // ServiceMode requires at least 2 bytes SvcPriority + 1 byte root target label (0).
    if rdata.len() < 3 {
        return None;
    }
    let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
    if priority == 0 {
        // AliasMode carries no SvcParams.
        return None;
    }
    // RFC 9460 §2.2: TargetName in SVCB/HTTPS RDATA is uncompressed wire format.
    let params_start = skip_uncompressed_name(rdata, 2)?;
    let params = &rdata[params_start..];
    if params.is_empty() {
        return None;
    }

    // Pass 1: collect mandatory keys and check if any rewrite applies.
    let mut mandatory = Vec::new();
    let mut p = 0usize;
    let mut any_change = false;
    while p < params.len() {
        let head_end = p.checked_add(4)?;
        if head_end > params.len() {
            return None;
        }
        let key = u16::from_be_bytes([params[p], params[p + 1]]);
        let vlen = usize::from(u16::from_be_bytes([params[p + 2], params[p + 3]]));
        let v_end = head_end.checked_add(vlen)?;
        if v_end > params.len() {
            return None;
        }
        let val = &params[head_end..v_end];
        if key == PARAM_MANDATORY {
            if vlen % 2 != 0 {
                return None;
            }
            for chunk in val.chunks_exact(2) {
                mandatory.push(u16::from_be_bytes([chunk[0], chunk[1]]));
            }
        }
        p = v_end;
    }

    // Pass 2: build rewritten RDATA only if something actually changes.
    let mut new_params = Vec::with_capacity(params.len());
    p = 0;
    while p < params.len() {
        let key = u16::from_be_bytes([params[p], params[p + 1]]);
        let vlen = usize::from(u16::from_be_bytes([params[p + 2], params[p + 3]]));
        let v_end = p + 4 + vlen;
        let val = &params[p + 4..v_end];

        match key {
            PARAM_IPV4HINT | PARAM_IPV6HINT if !mandatory.contains(&key) => {
                any_change = true;
            }
            PARAM_ALPN => {
                if let Some(filtered) = filter_h3_alpn(val) {
                    if filtered.is_empty() && mandatory.contains(&PARAM_ALPN) {
                        // Keep original parameter if dropping it violates mandatory.
                        new_params.extend_from_slice(&params[p..v_end]);
                    } else if filtered.is_empty() {
                        any_change = true;
                    } else {
                        let Ok(flen) = u16::try_from(filtered.len()) else {
                            return None;
                        };
                        new_params.extend_from_slice(&key.to_be_bytes());
                        new_params.extend_from_slice(&flen.to_be_bytes());
                        new_params.extend_from_slice(&filtered);
                        any_change = true;
                    }
                } else {
                    new_params.extend_from_slice(&params[p..v_end]);
                }
            }
            _ => {
                new_params.extend_from_slice(&params[p..v_end]);
            }
        }
        p = v_end;
    }

    if !any_change {
        return None;
    }

    let mut new_rdata = Vec::with_capacity(params_start + new_params.len());
    new_rdata.extend_from_slice(&rdata[..params_start]);
    new_rdata.extend_from_slice(&new_params);
    Some(new_rdata)
}

fn skip_uncompressed_name(data: &[u8], mut pos: usize) -> Option<usize> {
    let mut seen = 0usize;
    loop {
        let len = usize::from(*data.get(pos)?);
        if len == 0 {
            return Some(pos + 1);
        }
        if len >= 64 {
            return None;
        }
        seen = seen.checked_add(len + 1)?;
        if seen > 255 {
            return None;
        }
        pos = pos.checked_add(len + 1)?;
        if pos > data.len() {
            return None;
        }
    }
}

/// Filters `h3` and `h3-*` entries from RFC 9460 `alpn` wire value.
/// Returns `Some(filtered)` if at least one entry was removed, else `None`.
fn filter_h3_alpn(val: &[u8]) -> Option<Vec<u8>> {
    let mut p = 0usize;
    let mut removed = false;
    let mut kept: Vec<&[u8]> = Vec::new();
    while p < val.len() {
        let len = usize::from(val[p]);
        if len == 0 {
            return None;
        }
        let end = p.checked_add(1)?.checked_add(len)?;
        if end > val.len() {
            return None;
        }
        let proto = &val[p + 1..end];
        if is_h3_alpn(proto) {
            removed = true;
        } else {
            kept.push(proto);
        }
        p = end;
    }
    if !removed {
        return None;
    }
    let mut out = Vec::new();
    for proto in kept {
        out.push(u8::try_from(proto.len()).ok()?);
        out.extend_from_slice(proto);
    }
    Some(out)
}

fn is_h3_alpn(proto: &[u8]) -> bool {
    proto == b"h3" || proto.starts_with(b"h3-")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_param(key: u16, val: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&key.to_be_bytes());
        p.extend_from_slice(&(val.len() as u16).to_be_bytes());
        p.extend_from_slice(val);
        p
    }

    fn build_alpn(items: &[&[u8]]) -> Vec<u8> {
        let mut v = Vec::new();
        for item in items {
            v.push(item.len() as u8);
            v.extend_from_slice(item);
        }
        build_param(PARAM_ALPN, &v)
    }

    fn build_https_reply(priority: u16, params: &[u8]) -> Vec<u8> {
        let mut pkt = vec![
            0x12, 0x34, 0x81, 0x80, // id, QR=1
            0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, // 1 Q, 1 A
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 65,
            0x00, 0x01, // QTYPE=HTTPS, IN
        ];
        pkt.extend_from_slice(&[0xc0, 0x0c]); // pointer to example.com
        pkt.extend_from_slice(&65u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&300u32.to_be_bytes());

        let mut rdata = Vec::new();
        rdata.extend_from_slice(&priority.to_be_bytes());
        rdata.push(0); // "." target
        rdata.extend_from_slice(params);

        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rdata);
        pkt
    }

    #[test]
    fn strips_h3_and_ip_hints_while_preserving_h2_and_ech() {
        let mut params = Vec::new();
        params.extend_from_slice(&build_alpn(&[b"h3", b"h3-29", b"h2"]));
        params.extend_from_slice(&build_param(PARAM_IPV4HINT, &[1, 1, 1, 1]));
        params.extend_from_slice(&build_param(5, b"\xaa\xbb\xcc")); // ech
        params.extend_from_slice(&build_param(PARAM_IPV6HINT, &[0; 16]));

        let reply = build_https_reply(1, &params);
        let rewritten = strip_quic_hints(&reply).expect("should rewrite h3 and hints");

        let mut expected_params = Vec::new();
        expected_params.extend_from_slice(&build_alpn(&[b"h2"]));
        expected_params.extend_from_slice(&build_param(5, b"\xaa\xbb\xcc"));
        let expected = build_https_reply(1, &expected_params);

        assert_eq!(rewritten, expected);
    }

    #[test]
    fn drops_alpn_key_when_only_h3_present() {
        let mut params = Vec::new();
        params.extend_from_slice(&build_alpn(&[b"h3"]));
        params.extend_from_slice(&build_param(3, &8443u16.to_be_bytes())); // port

        let reply = build_https_reply(1, &params);
        let rewritten = strip_quic_hints(&reply).expect("should drop h3-only alpn");

        let expected = build_https_reply(1, &build_param(3, &8443u16.to_be_bytes()));
        assert_eq!(rewritten, expected);
    }

    #[test]
    fn leaves_alias_mode_h2_only_and_mandatory_keys_intact() {
        let alias = build_https_reply(0, &[]);
        assert!(strip_quic_hints(&alias).is_none());

        let h2_only = build_https_reply(1, &build_alpn(&[b"h2"]));
        assert!(strip_quic_hints(&h2_only).is_none());

        // mandatory = [ipv4hint(4)] must prevent dropping ipv4hint
        let mut params = Vec::new();
        params.extend_from_slice(&build_param(PARAM_MANDATORY, &PARAM_IPV4HINT.to_be_bytes()));
        params.extend_from_slice(&build_param(PARAM_IPV4HINT, &[1, 1, 1, 1]));
        let reply = build_https_reply(1, &params);
        assert!(strip_quic_hints(&reply).is_none());
    }

    #[test]
    fn ignores_malformed_or_truncated_packets() {
        let mut params = build_alpn(&[b"h3", b"h2"]);
        let reply = build_https_reply(1, &params);
        assert!(strip_quic_hints(&reply[..reply.len() - 1]).is_none());
        assert!(strip_quic_hints(&[]).is_none());
        params.push(0x01); // dangling byte
        assert!(rewrite_svcb_rdata(&[0, 1, 0, params[0]]).is_none());
    }
}
