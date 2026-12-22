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

use std::collections::HashSet;
use std::fs::File;
use std::future::{Future, poll_fn};
use std::io::{self, BufWriter, Seek as _, Write as _};
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::Request;
use hyper::header::{
    ACCEPT_ENCODING, ETAG, HOST, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED, LOCATION,
    USER_AGENT,
};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::encoding::{Coding, ContentEncoding, parse_content_encoding};
use crate::list_url::{same_origin, split, trusted_download, valid};
use crate::sources::Validator;

const MAX_REDIRECTS: usize = 3;
/// Fails blackholed or stalled connections quickly while still giving large
/// list bodies the full transfer timeout in `super::TIMEOUT`.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Bounds each individual address attempt so stalled slots free up and later
/// resolved candidates can still be dialed before `CONNECT_TIMEOUT`.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
const MAX_CONNECT_ADDRS: usize = 8;
const MAX_PARALLEL_CONNECTS: usize = 4;

pub(super) enum Download {
    Body(Body),
    Unchanged,
}

pub(super) struct Body {
    pub(super) file: File,
    pub(super) validator: Option<Validator>,
    redirected_to: Option<String>,
}

impl Body {
    #[cfg(test)]
    pub(super) fn new(bytes: Bytes, validator: Option<Validator>) -> Self {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&bytes).unwrap();
        file.rewind().unwrap();
        Self {
            file,
            validator,
            redirected_to: None,
        }
    }

    pub(super) fn resource<'a>(&'a self, requested: &'a str) -> &'a str {
        self.redirected_to.as_deref().unwrap_or(requested)
    }
}

#[derive(Clone, Copy)]
pub(super) enum Redirects {
    List,
    Include { trusted: bool },
}

pub(super) fn conditional(
    url: &str,
    saved: Option<&Validator>,
) -> Option<(hyper::header::HeaderName, hyper::header::HeaderValue)> {
    let saved = saved.filter(|v| v.resource == url)?;
    let (name, value) = match (&saved.tag, &saved.modified) {
        (Some(tag), _) => (IF_NONE_MATCH, tag),
        (None, Some(date)) => (IF_MODIFIED_SINCE, date),
        _ => return None,
    };
    Some((name, hyper::header::HeaderValue::from_str(value).ok()?))
}

pub(super) fn validator(url: &str, headers: &hyper::HeaderMap) -> Option<Validator> {
    let value = |name| {
        let s = headers
            .get::<hyper::header::HeaderName>(name)?
            .to_str()
            .ok()?;
        (!s.is_empty() && s.len() <= 512).then(|| s.to_owned())
    };
    let tag = value(ETAG).filter(|s| {
        let tag = s.strip_prefix("W/").unwrap_or(s);
        tag.len() >= 2
            && tag.starts_with('"')
            && tag.ends_with('"')
            && tag[1..tag.len() - 1]
                .bytes()
                .all(|b| b >= 0x21 && b != b'"')
    });
    let modified = value(LAST_MODIFIED);
    ((tag.is_some() || modified.is_some()) && url.len() <= 4096).then(|| Validator {
        resource: url.to_owned(),
        tag,
        modified,
        file: [0; 5],
    })
}

/// Interleaves address families starting with the resolver's preferred family
/// so a blackholed family does not starve the other behind OS SYN timeouts.
pub(super) fn interleave_addrs(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
    let mut first_is_v6 = None;
    for addr in addrs {
        if !seen.insert(addr) {
            continue;
        }
        let prefer_v6 = *first_is_v6.get_or_insert(addr.is_ipv6());
        if addr.is_ipv6() == prefer_v6 {
            primary.push(addr);
        } else {
            secondary.push(addr);
        }
    }
    let mut ordered = Vec::with_capacity((primary.len() + secondary.len()).min(MAX_CONNECT_ADDRS));
    let (mut first, mut other) = (primary.into_iter(), secondary.into_iter());
    while ordered.len() < MAX_CONNECT_ADDRS {
        let before = ordered.len();
        if let Some(a) = first.next() {
            ordered.push(a);
        }
        if ordered.len() < MAX_CONNECT_ADDRS
            && let Some(a) = other.next()
        {
            ordered.push(a);
        }
        if ordered.len() == before {
            break;
        }
    }
    ordered
}

pub(super) async fn connect_happy_eyeballs<T, C, F>(
    addrs: &[SocketAddr],
    stagger: Duration,
    attempt_timeout: Duration,
    dial: C,
) -> io::Result<T>
where
    C: Fn(SocketAddr) -> F,
    F: Future<Output = io::Result<T>>,
{
    type DialFuture<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + 'a>>;
    let start_attempt = |addr| -> DialFuture<'_, T> {
        let fut = dial(addr);
        Box::pin(async move {
            match tokio::time::timeout(attempt_timeout, fut).await {
                Ok(result) => result,
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "connect attempt timed out",
                )),
            }
        })
    };
    let mut next = 0;
    let mut active: Vec<DialFuture<'_, T>> = Vec::new();
    let mut last_err = None;
    let mut timer: Option<Pin<Box<tokio::time::Sleep>>> = None;

    while next < addrs.len() || !active.is_empty() {
        if active.is_empty() && next < addrs.len() {
            active.push(start_attempt(addrs[next]));
            next += 1;
            timer = (next < addrs.len()).then(|| Box::pin(tokio::time::sleep(stagger)));
        }
        let step = poll_fn(|cx| {
            for (index, fut) in active.iter_mut().enumerate() {
                if let Poll::Ready(result) = fut.as_mut().poll(cx) {
                    return Poll::Ready(Some((index, result)));
                }
            }
            if active.len() < MAX_PARALLEL_CONNECTS
                && next < addrs.len()
                && let Some(sleep) = timer.as_mut()
                && sleep.as_mut().poll(cx).is_ready()
            {
                return Poll::Ready(None);
            }
            Poll::Pending
        })
        .await;
        match step {
            Some((_, Ok(stream))) => return Ok(stream),
            Some((index, Err(err))) => {
                drop(active.swap_remove(index));
                last_err = Some(err);
                if next < addrs.len() && active.len() < MAX_PARALLEL_CONNECTS {
                    active.push(start_attempt(addrs[next]));
                    next += 1;
                    timer = (next < addrs.len()).then(|| Box::pin(tokio::time::sleep(stagger)));
                }
            }
            None => {
                active.push(start_attempt(addrs[next]));
                next += 1;
                timer = (next < addrs.len()).then(|| Box::pin(tokio::time::sleep(stagger)));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no addresses")))
}

async fn connect_tls(host: &str, port: u16, tls: &TlsConnector) -> Result<TlsStream<TcpStream>> {
    let connect = async {
        let resolved = tokio::net::lookup_host((host, port)).await?;
        let addrs = interleave_addrs(resolved);
        let tcp = connect_happy_eyeballs(
            &addrs,
            HAPPY_EYEBALLS_DELAY,
            ATTEMPT_TIMEOUT,
            TcpStream::connect,
        )
        .await?;
        let stream = tls
            .connect(ServerName::try_from(host.to_owned())?, tcp)
            .await?;
        Ok::<_, anyhow::Error>(stream)
    };
    match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
        Ok(result) => result,
        Err(_) => bail!("connection timed out"),
    }
}

async fn get_once(
    url: &str,
    tls: &TlsConnector,
    saved: Option<&Validator>,
    dir: &Path,
    limit: usize,
    compressed: bool,
) -> Result<Result<Download, String>> {
    let (host, port, path) = split(url)?;
    let stream = connect_tls(host, port, tls).await?;
    let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(conn);
    let condition = conditional(url, saved);
    let mut req = Request::get(path)
        .header(HOST, host)
        .header(USER_AGENT, "abd")
        .header(
            ACCEPT_ENCODING,
            if compressed { "gzip, br" } else { "identity" },
        );
    if let Some((name, value)) = &condition {
        req = req.header(name, value);
    }
    let req = req.body(Empty::<Bytes>::new())?;
    let resp = tx.send_request(req).await?;
    if resp.status() == hyper::StatusCode::NOT_MODIFIED {
        ensure!(
            condition.is_some(),
            "unexpected 304 without a conditional request"
        );
        return Ok(Ok(Download::Unchanged));
    }
    if resp.status().is_redirection() {
        let to = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok());
        return Ok(Err(to.context("redirect without a location")?.to_owned()));
    }
    ensure!(
        resp.status().is_success(),
        "{} answered {}",
        host,
        resp.status()
    );
    let saved = validator(url, resp.headers());
    let encoding = if compressed {
        parse_content_encoding(resp.headers())
    } else {
        ContentEncoding::Identity
    };
    // Do not retain the body of a parent while fetching a fragment. Anonymous
    // private files also disappear on timeout, cancellation and process exit.
    let file = stage(resp.into_body(), dir, limit, &encoding)
        .await
        .context("reading the list")?;
    Ok(Ok(Download::Body(Body {
        file,
        validator: saved,
        redirected_to: None,
    })))
}

/// A writer that refuses to grow past the list limit, so a compressed
/// body cannot expand without bound on its way to the file.
struct LimitedWriter {
    inner: BufWriter<File>,
    written: usize,
    limit: usize,
}

impl io::Write for LimitedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self
            .written
            .checked_add(buf.len())
            .filter(|&total| total <= self.limit)
            .ok_or_else(|| io::Error::other("list exceeds the size limit"))?;
        self.inner.write_all(buf)?;
        self.written = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

enum ListDecoder {
    Plain(LimitedWriter),
    Gzip(Box<flate2::write::MultiGzDecoder<LimitedWriter>>),
    Brotli(Box<brotli_decompressor::DecompressorWriter<LimitedWriter>>),
}

impl ListDecoder {
    fn new(encoding: &ContentEncoding, writer: LimitedWriter) -> Result<Self> {
        Ok(match encoding {
            ContentEncoding::Identity => Self::Plain(writer),
            ContentEncoding::Supported(codings) if codings.len() == 1 => match codings[0] {
                Coding::Gzip => Self::Gzip(Box::new(flate2::write::MultiGzDecoder::new(writer))),
                Coding::Brotli => Self::Brotli(Box::new(
                    brotli_decompressor::DecompressorWriter::new(writer, 4096),
                )),
                Coding::Deflate => bail!("unsupported list encoding"),
            },
            _ => bail!("unsupported list encoding"),
        })
    }

    fn write_all(&mut self, chunk: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain(w) => w.write_all(chunk),
            Self::Gzip(d) => d.write_all(chunk),
            Self::Brotli(d) => d.write_all(chunk),
        }
    }

    fn finish(self) -> io::Result<File> {
        let mut writer = match self {
            Self::Plain(w) => w,
            Self::Gzip(d) => d.finish()?,
            Self::Brotli(d) => d
                .into_inner()
                .map_err(|_| io::Error::other("truncated brotli list"))?,
        };
        writer.inner.rewind()?;
        writer.inner.into_inner().map_err(|e| e.into_error())
    }
}

async fn stage(
    incoming: hyper::body::Incoming,
    dir: &Path,
    limit: usize,
    encoding: &ContentEncoding,
) -> Result<File> {
    use hyper::body::Body as _;
    let error = || anyhow!("list exceeds the {} MiB limit", limit >> 20);
    if matches!(encoding, ContentEncoding::Identity) && incoming.size_hint().lower() > limit as u64
    {
        return Err(error());
    }
    // The wire body is bounded by the same limit as the list itself: a
    // compressed list larger than that is not worth decoding.
    let mut body = Limited::new(incoming, limit);
    let writer = LimitedWriter {
        inner: BufWriter::new(tempfile::tempfile_in(dir)?),
        written: 0,
        limit,
    };
    let mut decoder = ListDecoder::new(encoding, writer)?;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| {
            if e.is::<http_body_util::LengthLimitError>() {
                error()
            } else {
                anyhow!("{e}")
            }
        })?;
        if let Ok(chunk) = frame.into_data() {
            decoder.write_all(&chunk).map_err(|e| {
                if e.to_string().contains("size limit") {
                    error()
                } else {
                    // Marked so the caller can retry without compression:
                    // some publishers label a plain body as gzip.
                    anyhow!(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "list decoding failed",
                    ))
                }
            })?;
        }
    }
    decoder.finish().map_err(|e| {
        if e.to_string().contains("size limit") {
            error()
        } else {
            anyhow!(io::Error::new(
                io::ErrorKind::InvalidData,
                "list decoding failed",
            ))
        }
    })
}

pub(super) async fn get(
    url: &str,
    tls: &TlsConnector,
    saved: Option<&Validator>,
    redirects: Redirects,
    dir: &Path,
    limit: usize,
) -> Result<Download> {
    let mut resource = url.to_owned();
    let mut compressed = true;
    for _ in 0..=MAX_REDIRECTS {
        let attempt = get_once(&resource, tls, saved, dir, limit, compressed).await;
        let attempt = match attempt {
            Err(error)
                if compressed
                    && error
                        .downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() == io::ErrorKind::InvalidData) =>
            {
                // The publisher's compression is broken; ask again plainly
                // rather than failing the whole update.
                compressed = false;
                get_once(&resource, tls, saved, dir, limit, compressed).await
            }
            other => other,
        };
        match attempt? {
            Ok(Download::Body(mut body)) => {
                body.redirected_to = (resource != url).then_some(resource);
                return Ok(Download::Body(body));
            }
            Ok(Download::Unchanged) => return Ok(Download::Unchanged),
            Err(_) if matches!(redirects, Redirects::List) && trusted_download(url) => {
                bail!("a trusted list URL cannot redirect");
            }
            Err(_) if matches!(redirects, Redirects::Include { trusted: true }) => {
                bail!("an include of a trusted list cannot redirect");
            }
            Err(to) => {
                if matches!(redirects, Redirects::Include { .. }) {
                    ensure!(
                        valid(&to) && same_origin(url, &to),
                        "an include cannot redirect outside its HTTPS origin"
                    );
                }
                resource = to;
            }
        }
    }
    bail!("too many redirects")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;

    fn decode(encoding: &ContentEncoding, body: &[u8], limit: usize) -> Result<String> {
        let writer = LimitedWriter {
            inner: BufWriter::new(tempfile::tempfile().unwrap()),
            written: 0,
            limit,
        };
        let mut decoder = ListDecoder::new(encoding, writer)?;
        decoder.write_all(body)?;
        let mut file = decoder.finish()?;
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        Ok(text)
    }

    #[test]
    fn a_gzipped_list_is_decoded_within_the_limit() {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(b"||ads.example^\n").unwrap();
        let body = encoder.finish().unwrap();
        let encoding = ContentEncoding::Supported(vec![Coding::Gzip]);
        assert_eq!(decode(&encoding, &body, 1024).unwrap(), "||ads.example^\n");
        // The limit is on the decoded list, not the wire body.
        assert!(decode(&encoding, &body, 4).is_err());
    }

    #[test]
    fn a_plain_body_labelled_gzip_is_an_error() {
        let encoding = ContentEncoding::Supported(vec![Coding::Gzip]);
        assert!(decode(&encoding, b"||ads.example^\n", 1024).is_err());
    }
}
