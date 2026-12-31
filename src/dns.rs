use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::{Duration, Instant};

use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolveHosts, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::{Edns, Message, Query, ResponseCode};
use hickory_resolver::proto::rr::rdata::opt::{EdnsCode, EdnsOption, NSIDPayload};
use hickory_resolver::proto::rr::{DNSClass, Name, RData, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub use hickory_resolver::proto::rr::rdata::opt::ClientSubnet;

const QUERY_TIMEOUT: Duration = Duration::from_secs(3);

/// EDNS UDP payload size advertised on the raw ECS path — the post-flag-day
/// value (RFC 9715) hickory's resolver path also defaults to.
const EDNS_PAYLOAD: u16 = 1232;

/// EDNS option code for Extended DNS Errors (RFC 8914). hickory has no named
/// variant for it, so it arrives as `EdnsOption::Unknown`.
const EDE_OPTION: u16 = 15;

/// Cap on the follow-up query that asks why a resolver said SERVFAIL. The
/// verdict is already known by then, so a slow explanation isn't worth
/// holding the row for as long as a real query.
const EDE_TIMEOUT: Duration = Duration::from_secs(2);

/// Shown for a SERVFAIL the resolver didn't explain.
const SERVFAIL_UNEXPLAINED: &str = "can't resolve — broken delegation or DNSSEC?";

#[derive(Debug, Clone)]
pub enum QueryResult {
    /// Record values (rdata strings) and the minimum TTL seen.
    Records { values: Vec<String>, min_ttl: u32 },
    /// The server answered that the record does not exist (NXDOMAIN or
    /// NOERROR with an empty answer section). This is a real propagation
    /// signal — the server's view is "nothing there" — so it counts toward
    /// the responding total.
    NoRecords(String),
    /// SERVFAIL: the resolver tried to resolve this name and could not —
    /// typically a delegation pointing at dead nameservers (mid-NS-migration
    /// with the old servers gone) or a DNSSEC validation failure. Unlike
    /// REFUSED or a timeout this is a statement about the *domain*, so it
    /// counts toward the responding total and blocks 100% propagation.
    /// Carries the resolver's own explanation (RFC 8914 Extended DNS Error)
    /// when it gave one.
    ServFail(Option<String>),
    /// No usable answer: timeout, network error, or the server refused to
    /// serve us (REFUSED). Says nothing about propagation, so these are
    /// excluded from the percentage.
    Error(String),
}

#[derive(Debug)]
pub struct QueryOutcome {
    pub resolver_index: usize,
    pub generation: u64,
    pub result: QueryResult,
    pub elapsed: Duration,
    /// Some(_) only when the round carried an ECS option and the resolver
    /// gave a real answer: whether the response echoed the option back
    /// (RFC 7871 §7.2.2). No echo means the resolver ignored ECS — its
    /// answer describes its own vantage point, not the probed subnet.
    pub ecs_honored: Option<bool>,
}

/// Parse user input into a queryable name.
///
/// Underscores are legal in a DNS label wherever they appear, not only at
/// the start: letter-digit-hyphen is a *hostname* rule (RFC 952, RFC 1123
/// §2.1), while the wire format (RFC 1035 §3.1) treats a label as opaque
/// octets. Real zones lean on that — the delegated SPF/DMARC hosts that
/// EasyDMARC and friends hand out look like `_spf.514_ax._d.example.com`.
/// hickory's `IntoName for &str` goes through the strict `Name::from_str`,
/// which enforces the hostname rule, so every query path parses relaxed
/// here instead and hands the resulting `Name` to the resolver.
pub fn parse_name(domain: &str) -> Result<Name, String> {
    Name::from_str_relaxed(domain).map_err(|err| err.to_string())
}

/// One-server resolver going straight at `server` (no cache, single attempt)
/// so that server's own view of a record is what we measure.
fn build_resolver(server: IpAddr) -> Result<TokioResolver, NetError> {
    let mut config = ResolverConfig::default();
    // One server entry with both UDP and TCP connections: hickory retries
    // over TCP when a UDP answer comes back truncated (large TXT sets, long
    // MX lists, …).
    config
        .name_servers
        .push(NameServerConfig::udp_and_tcp(server));

    let mut builder = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
    let opts = builder.options_mut();
    opts.timeout = QUERY_TIMEOUT;
    opts.attempts = 1;
    opts.cache_size = 0;
    opts.use_hosts_file = ResolveHosts::Never;
    opts.edns0 = true; // allow >512-byte UDP answers
    builder.build()
}

/// Query a single upstream resolver directly (no cache, single attempt) so
/// each server's own view of the record is what we measure. With `ecs` set
/// the query carries that client subnet and the third return value reports
/// whether the resolver honored it (see `QueryOutcome::ecs_honored`).
pub async fn query(
    server: IpAddr,
    domain: String,
    rtype: RecordType,
    ecs: Option<ClientSubnet>,
) -> (QueryResult, Duration, Option<bool>) {
    // Parsed once here so both paths agree on what is queryable. Callers
    // validate the name up front (a malformed one is a user error worth
    // reporting once, not 34 identical row failures), so this arm is a
    // backstop.
    let name = match parse_name(&domain) {
        Ok(name) => name,
        Err(err) => return (QueryResult::Error(short_error(err)), Duration::ZERO, None),
    };

    // ECS can't ride the high-level resolver (it has no per-query EDNS
    // hook), so those queries take the raw-message path instead.
    if let Some(subnet) = ecs {
        let start = Instant::now();
        let outcome = tokio::time::timeout(
            QUERY_TIMEOUT + Duration::from_secs(1),
            ecs_query(server, name, rtype, subnet),
        )
        .await
        .unwrap_or((QueryResult::Error("timeout".into()), None));
        return (outcome.0, start.elapsed(), outcome.1);
    }

    let resolver = match build_resolver(server) {
        Ok(resolver) => resolver,
        Err(err) => {
            return (
                QueryResult::Error(short_error(err.to_string())),
                Duration::ZERO,
                None,
            );
        }
    };

    let start = Instant::now();
    let lookup = tokio::time::timeout(
        QUERY_TIMEOUT + Duration::from_secs(1),
        resolver.lookup(name.clone(), rtype),
    )
    .await;
    let elapsed = start.elapsed();

    let result = match lookup {
        Err(_) => QueryResult::Error("timeout".into()),
        Ok(Err(err)) => match err {
            NetError::Timeout => QueryResult::Error("timeout".into()),
            // "Won't serve you" — a policy about us as a client, not a
            // statement about whether the record exists.
            NetError::Dns(DnsError::ResponseCode(ResponseCode::Refused)) => {
                QueryResult::Error("refused".into())
            }
            // hickory's error drops the response, and the EDE options with
            // it, so the explanation takes a second, raw query. `elapsed` is
            // already fixed: the detour doesn't count as resolver latency.
            NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail)) => {
                QueryResult::ServFail(servfail_reason(server, name, rtype).await)
            }
            NetError::Dns(DnsError::ResponseCode(code)) => QueryResult::Error(code.to_string()),
            NetError::Dns(DnsError::NoRecordsFound(no_records)) => {
                QueryResult::NoRecords(no_records.response_code.to_string())
            }
            other => QueryResult::Error(short_error(other.to_string())),
        },
        Ok(Ok(lookup)) => collect_answers(lookup.answers(), rtype),
    };

    (result, elapsed, None)
}

/// Fold an answer section into `Records`/`NoRecords`, shared by the resolver
/// path and the raw ECS path so both classify identically.
fn collect_answers(
    answers: &[hickory_resolver::proto::rr::Record],
    rtype: RecordType,
) -> QueryResult {
    let mut values: Vec<String> = Vec::new();
    let mut min_ttl = u32::MAX;
    for record in answers {
        min_ttl = min_ttl.min(record.ttl);
        // A lookup can carry other types too (e.g. the CNAME hops on
        // the way to an A record); label those so answers stay
        // comparable across resolvers.
        if record.record_type() == rtype {
            values.push(record.data.to_string());
        } else {
            values.push(format!("{} {}", record.record_type(), record.data));
        }
    }
    values.sort();
    values.dedup();
    if values.is_empty() {
        QueryResult::NoRecords("empty answer".into())
    } else {
        QueryResult::Records { values, min_ttl }
    }
}

/// Parse `--ecs`/config subnet syntax: `203.0.113.0/24`, `2001:db8::/56`, or
/// a bare address (full-length prefix, like dig's +subnet). Host bits beyond
/// the prefix are zeroed — RFC 7871 requires zero padding and some servers
/// FORMERR on violations. Scope is always sent as 0 (§7.1.2).
pub fn parse_ecs(s: &str) -> Result<ClientSubnet, String> {
    let (addr, prefix) = match s.split_once('/') {
        Some((addr, prefix)) => (
            addr,
            Some(
                prefix
                    .parse::<u8>()
                    .map_err(|_| format!("invalid prefix length {prefix:?}"))?,
            ),
        ),
        None => (s, None),
    };
    let addr: IpAddr = addr
        .parse()
        .map_err(|_| format!("invalid IP address {addr:?}"))?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = prefix.unwrap_or(max);
    if prefix > max {
        return Err(format!("prefix /{prefix} too long for {addr} (max /{max})"));
    }
    let addr = match addr {
        IpAddr::V4(v4) => {
            let mask = (u64::MAX << (32 - u64::from(prefix))) as u32;
            IpAddr::V4((u32::from(v4) & mask).into())
        }
        IpAddr::V6(v6) => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            IpAddr::V6((u128::from(v6) & mask).into())
        }
    };
    Ok(ClientSubnet::new(addr, prefix, 0))
}

/// `addr/prefix` display form (`ClientSubnet` has no `Display` of its own).
pub fn fmt_ecs(subnet: &ClientSubnet) -> String {
    format!("{}/{}", subnet.addr(), subnet.source_prefix())
}

/// Recursive query with an EDNS OPT record. The OPT alone is what invites
/// Extended DNS Errors: RFC 8914 has no request option of its own.
fn edns_message(name: Name, rtype: RecordType) -> Message {
    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(name, rtype));
    let mut edns = Edns::new();
    edns.set_max_payload(EDNS_PAYLOAD);
    message.edns = Some(edns);
    message
}

/// Recursive query carrying the client subnet in an EDNS OPT record.
fn ecs_message(name: Name, rtype: RecordType, subnet: ClientSubnet) -> Message {
    let mut message = edns_message(name, rtype);
    message
        .edns
        .get_or_insert_default()
        .options_mut()
        .insert(EdnsOption::Subnet(subnet));
    message
}

/// Repeat a query that just came back SERVFAIL to read the Extended DNS
/// Errors off the raw response. Best effort: None when the resolver gives no
/// reason, or when the repeat lands on a backend that doesn't fail.
async fn servfail_reason(server: IpAddr, name: Name, rtype: RecordType) -> Option<String> {
    let message = edns_message(name, rtype);
    let response = tokio::time::timeout(EDE_TIMEOUT, exchange(server, &message))
        .await
        .ok()?
        .ok()?;
    if response.metadata.response_code != ResponseCode::ServFail {
        return None;
    }
    extended_errors(&response)
}

/// Every Extended DNS Error in a response as `Name: extra text`, joined with
/// `; ` — resolvers may send several (Cloudflare pairs "No Reachable
/// Authority" with the network error behind it).
fn extended_errors(response: &Message) -> Option<String> {
    let errors: Vec<String> = response
        .edns
        .as_ref()?
        .options()
        .as_ref()
        .iter()
        .filter_map(|(_, option)| match option {
            EdnsOption::Unknown(EDE_OPTION, data) => decode_ede(data),
            _ => None,
        })
        .collect();
    (!errors.is_empty()).then(|| errors.join("; "))
}

/// Decode one option body: a 16-bit INFO-CODE, then optional UTF-8 text.
/// The text comes off the network and `--once` prints it straight to the
/// terminal, so control characters (escape sequences) are dropped.
fn decode_ede(data: &[u8]) -> Option<String> {
    let (code, text) = data.split_first_chunk::<2>()?;
    let code = u16::from_be_bytes(*code);
    let text: String = String::from_utf8_lossy(text)
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let text = text.trim();
    let name = match ede_name(code) {
        Some(name) => name.to_string(),
        None => format!("EDE {code}"),
    };
    match (code, text) {
        // "Other" with no text explains nothing.
        (0, "") => None,
        (0, text) => Some(text.to_string()),
        (_, "") => Some(name),
        (_, text) => Some(format!("{name}: {text}")),
    }
}

/// INFO-CODE names from the RFC 8914 §4 registry. Later additions show up as
/// their number.
fn ede_name(code: u16) -> Option<&'static str> {
    Some(match code {
        0 => "Other",
        1 => "Unsupported DNSKEY Algorithm",
        2 => "Unsupported DS Digest Type",
        3 => "Stale Answer",
        4 => "Forged Answer",
        5 => "DNSSEC Indeterminate",
        6 => "DNSSEC Bogus",
        7 => "Signature Expired",
        8 => "Signature Not Yet Valid",
        9 => "DNSKEY Missing",
        10 => "RRSIGs Missing",
        11 => "No Zone Key Bit Set",
        12 => "NSEC Missing",
        13 => "Cached Error",
        14 => "Not Ready",
        15 => "Blocked",
        16 => "Censored",
        17 => "Filtered",
        18 => "Prohibited",
        19 => "Stale NXDOMAIN Answer",
        20 => "Not Authoritative",
        21 => "Not Supported",
        22 => "No Reachable Authority",
        23 => "Network Error",
        24 => "Invalid Data",
        _ => return None,
    })
}

/// What to show next to a SERVFAIL: the resolver's reason, or our best guess.
pub fn servfail_text(reason: Option<&str>) -> &str {
    reason.unwrap_or(SERVFAIL_UNEXPLAINED)
}

/// Map a raw response to the same `QueryResult` the resolver path yields,
/// plus whether it echoed our ECS option (RFC 7871 §7.2.2 — the echo means
/// the resolver used the subnet; resolvers that deliberately ignore ECS,
/// like Cloudflare or Quad9, omit it). Only real answers get an echo
/// verdict: an error says nothing either way.
fn classify_ecs_response(response: &Message, rtype: RecordType) -> (QueryResult, Option<bool>) {
    let honored = response
        .edns
        .as_ref()
        .is_some_and(|edns| edns.option(EdnsCode::Subnet).is_some());
    match response.metadata.response_code {
        ResponseCode::NoError => (collect_answers(&response.answers, rtype), Some(honored)),
        ResponseCode::NXDomain => (
            QueryResult::NoRecords(ResponseCode::NXDomain.to_string()),
            Some(honored),
        ),
        ResponseCode::Refused => (QueryResult::Error("refused".into()), None),
        ResponseCode::ServFail => (QueryResult::ServFail(extended_errors(response)), None),
        code => (QueryResult::Error(code.to_string()), None),
    }
}

async fn ecs_query(
    server: IpAddr,
    name: Name,
    rtype: RecordType,
    subnet: ClientSubnet,
) -> (QueryResult, Option<bool>) {
    let message = ecs_message(name, rtype, subnet);
    match exchange(server, &message).await {
        Ok(response) => classify_ecs_response(&response, rtype),
        Err(err) => (err, None),
    }
}

/// One request/response exchange: UDP first, falling back to TCP when the
/// answer comes back truncated — mirroring what the resolver path's
/// udp_and_tcp connection pair does.
async fn exchange(server: IpAddr, message: &Message) -> Result<Message, QueryResult> {
    let io_err = |err: std::io::Error| QueryResult::Error(short_error(err.to_string()));
    let request = message
        .to_vec()
        .map_err(|err| QueryResult::Error(short_error(err.to_string())))?;

    let bind: SocketAddr = match server {
        IpAddr::V4(_) => ([0, 0, 0, 0], 0).into(),
        IpAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = tokio::net::UdpSocket::bind(bind).await.map_err(io_err)?;
    // Connecting filters responses to this server's address.
    socket.connect((server, 53)).await.map_err(io_err)?;
    socket.send(&request).await.map_err(io_err)?;

    let deadline = Instant::now() + QUERY_TIMEOUT;
    let response = loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| QueryResult::Error("timeout".into()))?;
        let mut buf = [0u8; 4096];
        let len = tokio::time::timeout(remaining, socket.recv(&mut buf))
            .await
            .map_err(|_| QueryResult::Error("timeout".into()))?
            .map_err(io_err)?;
        // A stray or spoofed datagram with the wrong id: keep listening
        // until the deadline rather than failing the query on it.
        if let Ok(response) = Message::from_vec(&buf[..len])
            && response.metadata.id == message.metadata.id
        {
            break response;
        }
    };
    if !response.metadata.truncation {
        return Ok(response);
    }
    // Truncated: the full answer only fits over TCP. If TCP fails too, the
    // truncated UDP answer is still better than nothing.
    Ok(exchange_tcp(server, &request, message.metadata.id)
        .await
        .unwrap_or(response))
}

async fn exchange_tcp(server: IpAddr, request: &[u8], id: u16) -> Option<Message> {
    let mut stream =
        tokio::time::timeout(QUERY_TIMEOUT, tokio::net::TcpStream::connect((server, 53)))
            .await
            .ok()?
            .ok()?;
    // DNS-over-TCP frames every message with a 2-byte length prefix.
    let mut framed = Vec::with_capacity(request.len() + 2);
    framed.extend_from_slice(&u16::try_from(request.len()).ok()?.to_be_bytes());
    framed.extend_from_slice(request);
    tokio::time::timeout(QUERY_TIMEOUT, stream.write_all(&framed))
        .await
        .ok()?
        .ok()?;
    let mut len_buf = [0u8; 2];
    tokio::time::timeout(QUERY_TIMEOUT, stream.read_exact(&mut len_buf))
        .await
        .ok()?
        .ok()?;
    let mut buf = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
    tokio::time::timeout(QUERY_TIMEOUT, stream.read_exact(&mut buf))
        .await
        .ok()?
        .ok()?;
    let response = Message::from_vec(&buf).ok()?;
    (response.metadata.id == id).then_some(response)
}

/// NSID request (RFC 5001): an EDNS option we send *empty* — that empty form
/// is the request — which the server answers by echoing the option filled
/// with its own identity string. It rides an ordinary query, so any server
/// that implements it identifies itself without needing `id.server` support.
///
/// The carrier query is `. NS`: every recursive resolver has the root NS set
/// cached, so it is the cheapest thing to ask, and it keeps the probe from
/// leaking the domain the user is watching.
fn nsid_message() -> Message {
    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::root(), RecordType::NS));
    let mut edns = Edns::new();
    edns.set_max_payload(EDNS_PAYLOAD);
    edns.options_mut().insert(EdnsOption::NSID(
        NSIDPayload::new(Vec::new()).expect("an empty NSID payload always fits"),
    ));
    message.edns = Some(edns);
    message
}

/// RFC 5001 leaves the payload opaque, but operators put a printable ASCII
/// host/site name in it. Anything else is hex-encoded (what `dig +nsid`
/// shows) rather than dropped or mangled through lossy UTF-8, which could
/// invent letters that never crossed the wire. An empty payload — some
/// servers echo the option back unfilled — identifies nothing, so it is None.
fn decode_nsid(payload: &[u8]) -> Option<String> {
    let text = if payload.iter().all(|b| (0x20..=0x7e).contains(b)) {
        String::from_utf8(payload.to_vec()).ok()?.trim().to_string()
    } else {
        payload.iter().map(|b| format!("{b:02x}")).collect()
    };
    (!text.is_empty()).then_some(text)
}

/// Ask a server to identify itself via NSID. None means it does not support
/// the option (or did not answer) — the caller falls back to an `id.server`
/// probe, and failing that the resolver keeps its configured location.
pub async fn nsid(server: IpAddr) -> Option<String> {
    let message = nsid_message();
    let response = exchange(server, &message).await.ok()?;
    match response.edns.as_ref()?.option(EdnsCode::NSID)? {
        EdnsOption::NSID(payload) => decode_nsid(payload.as_ref()),
        // A server that echoes code 3 with something hickory could not parse
        // as an NSID payload is not identifying itself in any usable way.
        _ => None,
    }
}

/// IN TXT query returning each TXT character-string separately (a record's
/// strings are answers like `"prefix code"` entries — joining them would
/// destroy the structure). Used by the anycast site probes; None on any
/// failure, since a failed probe just means "site unknown".
pub async fn txt_strings(server: IpAddr, name: &str) -> Option<Vec<String>> {
    let resolver = build_resolver(server).ok()?;
    let lookup = tokio::time::timeout(
        QUERY_TIMEOUT + Duration::from_secs(1),
        resolver.lookup(name, RecordType::TXT),
    )
    .await
    .ok()?
    .ok()?;
    let strings: Vec<String> = lookup
        .answers()
        .iter()
        .filter_map(|record| match &record.data {
            RData::TXT(txt) => Some(&txt.txt_data),
            _ => None,
        })
        .flat_map(|data| data.iter())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    (!strings.is_empty()).then_some(strings)
}

/// CHAOS-class TXT query (`id.server` etc.), which the high-level resolver
/// can't express — hand-rolled over UDP. Answers are tiny, so no truncation
/// handling. None on any failure.
pub async fn chaos_txt(server: IpAddr, name: &str) -> Option<Vec<String>> {
    let mut query = Query::query(Name::from_str(name).ok()?, RecordType::TXT);
    query.set_query_class(DNSClass::CH);
    let mut message = Message::query();
    message.metadata.recursion_desired = false;
    message.add_query(query);
    let request = message.to_vec().ok()?;

    let bind: std::net::SocketAddr = match server {
        IpAddr::V4(_) => ([0, 0, 0, 0], 0).into(),
        IpAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = tokio::net::UdpSocket::bind(bind).await.ok()?;
    // Connecting filters responses to this server's address.
    socket.connect((server, 53)).await.ok()?;
    socket.send(&request).await.ok()?;

    let mut buf = [0u8; 4096];
    let len = tokio::time::timeout(QUERY_TIMEOUT, socket.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    let response = Message::from_vec(&buf[..len]).ok()?;
    if response.metadata.id != message.metadata.id {
        return None;
    }
    let strings: Vec<String> = response
        .answers
        .iter()
        .filter_map(|record| match &record.data {
            RData::TXT(txt) => Some(&txt.txt_data),
            _ => None,
        })
        .flat_map(|data| data.iter())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    (!strings.is_empty()).then_some(strings)
}

fn short_error(message: String) -> String {
    let lower = message.to_ascii_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") {
        return "timeout".into();
    }
    if lower.contains("refused") {
        return "refused".into();
    }
    // Truncate in place, backing off to a char boundary at or below 48 bytes
    // (String::truncate panics mid-codepoint).
    let mut message = message;
    let mut end = message.len().min(48);
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    message.truncate(end);
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_timeout_and_refused_messages() {
        assert_eq!(short_error("request timed out".into()), "timeout");
        assert_eq!(short_error("Connection REFUSED by peer".into()), "refused");
    }

    #[test]
    fn short_messages_pass_through() {
        assert_eq!(short_error("proto error".into()), "proto error");
    }

    #[test]
    fn parse_ecs_accepts_cidrs_and_bare_addresses() {
        let subnet = parse_ecs("203.0.113.0/24").unwrap();
        assert_eq!(fmt_ecs(&subnet), "203.0.113.0/24");
        assert_eq!(subnet.scope_prefix(), 0);
        // Bare address: full-length prefix, like dig's +subnet.
        assert_eq!(
            fmt_ecs(&parse_ecs("198.51.100.7").unwrap()),
            "198.51.100.7/32"
        );
        assert_eq!(
            fmt_ecs(&parse_ecs("2001:db8::1").unwrap()),
            "2001:db8::1/128"
        );
        assert_eq!(
            fmt_ecs(&parse_ecs("2001:db8::/56").unwrap()),
            "2001:db8::/56"
        );
    }

    #[test]
    fn parse_ecs_zeroes_host_bits() {
        // RFC 7871 §6: bits beyond the source prefix must be zero.
        assert_eq!(
            fmt_ecs(&parse_ecs("203.0.113.77/24").unwrap()),
            "203.0.113.0/24"
        );
        assert_eq!(
            fmt_ecs(&parse_ecs("10.255.255.255/20").unwrap()),
            "10.255.240.0/20"
        );
        assert_eq!(fmt_ecs(&parse_ecs("192.0.2.1/0").unwrap()), "0.0.0.0/0");
        assert_eq!(
            fmt_ecs(&parse_ecs("2001:db8:ffff:ffff::1/56").unwrap()),
            "2001:db8:ffff:ff00::/56"
        );
    }

    #[test]
    fn parse_ecs_rejects_garbage() {
        assert!(parse_ecs("not-an-ip").unwrap_err().contains("IP address"));
        assert!(parse_ecs("10.0.0.0/33").unwrap_err().contains("too long"));
        assert!(
            parse_ecs("2001:db8::/129")
                .unwrap_err()
                .contains("too long")
        );
        assert!(
            parse_ecs("10.0.0.0/x")
                .unwrap_err()
                .contains("prefix length")
        );
        assert!(parse_ecs("").unwrap_err().contains("IP address"));
    }

    #[test]
    fn parse_name_accepts_underscores_anywhere() {
        // Underscores are a wire-format non-issue (RFC 1035 §3.1); only the
        // *hostname* rules forbid them. Leading ones (`_dmarc`) always
        // worked; mid-label ones are what issue #34 was about.
        assert_eq!(
            parse_name("_dmarc.514.ax").unwrap().to_string(),
            "_dmarc.514.ax"
        );
        assert_eq!(
            parse_name("foo_bar.example.com").unwrap().to_string(),
            "foo_bar.example.com"
        );
        // A delegated SPF host, the shape that motivated the fix.
        assert_eq!(
            parse_name("_spf.514_ax._d.easydmarc.pro")
                .unwrap()
                .to_string(),
            "_spf.514_ax._d.easydmarc.pro"
        );
        // Ordinary names and a trailing root dot still parse.
        assert_eq!(
            parse_name("foo-bar.example.com.").unwrap().to_string(),
            "foo-bar.example.com."
        );
    }

    #[test]
    fn parse_name_rejects_malformed_names() {
        // An empty label and a label over the 63-octet limit are wire-format
        // violations, so relaxed parsing still turns them down.
        assert!(parse_name("a..b.example.com").is_err());
        assert!(parse_name(&format!("{}.com", "a".repeat(64))).is_err());
        assert!(parse_name("ex@mple.com").is_err());
    }

    #[test]
    fn ecs_message_carries_the_subnet_option() {
        let subnet = parse_ecs("203.0.113.0/24").unwrap();
        let message = ecs_message(parse_name("example.com").unwrap(), RecordType::A, subnet);
        assert!(message.metadata.recursion_desired);
        let edns = message.edns.as_ref().unwrap();
        assert_eq!(
            edns.option(EdnsCode::Subnet),
            Some(&EdnsOption::Subnet(subnet))
        );
    }

    #[test]
    fn nsid_message_requests_an_empty_option() {
        let message = nsid_message();
        // RFC 5001 §2.1: the requester sends the option with zero-length data.
        let edns = message.edns.as_ref().unwrap();
        match edns.option(EdnsCode::NSID).unwrap() {
            EdnsOption::NSID(payload) => assert!(payload.as_ref().is_empty()),
            other => panic!("expected an NSID option, got {other:?}"),
        }
        let query = &message.queries[0];
        assert!(query.name().is_root());
        assert_eq!(query.query_type(), RecordType::NS);
    }

    #[test]
    fn nsid_payloads_decode_as_ascii_or_hex() {
        assert_eq!(decode_nsid(b"gpdns-yul").as_deref(), Some("gpdns-yul"));
        // Trailing whitespace/NULs some servers pad with carry no meaning.
        assert_eq!(decode_nsid(b"  yul01 ").as_deref(), Some("yul01"));
        // Non-ASCII stays verifiable as hex instead of becoming U+FFFD.
        assert_eq!(decode_nsid(&[0xc0, 0xff, 0xee]).as_deref(), Some("c0ffee"));
        // An echoed-but-unfilled option identifies nothing.
        assert_eq!(decode_nsid(b""), None);
        assert_eq!(decode_nsid(b"   "), None);
    }

    /// A response as classify sees it: flip the id-generated query into a
    /// response with the given code, answers, and (optionally) an ECS echo.
    fn response(
        code: ResponseCode,
        answers: Vec<hickory_resolver::proto::rr::Record>,
        echo: bool,
    ) -> Message {
        let mut message = Message::response(0, hickory_resolver::proto::op::OpCode::Query);
        message.metadata.response_code = code;
        message.answers = answers;
        if echo {
            let mut edns = Edns::new();
            edns.options_mut()
                .insert(EdnsOption::Subnet(parse_ecs("203.0.113.0/24").unwrap()));
            message.edns = Some(edns);
        }
        message
    }

    fn a_record(ip: &str, ttl: u32) -> hickory_resolver::proto::rr::Record {
        use hickory_resolver::proto::rr::rdata::A;
        hickory_resolver::proto::rr::Record::from_rdata(
            Name::from_str("example.com.").unwrap(),
            ttl,
            RData::A(A::from_str(ip).unwrap()),
        )
    }

    #[test]
    fn ecs_echo_detection_only_applies_to_real_answers() {
        let (result, honored) = classify_ecs_response(
            &response(ResponseCode::NoError, vec![a_record("192.0.2.1", 60)], true),
            RecordType::A,
        );
        assert!(matches!(result, QueryResult::Records { .. }));
        assert_eq!(honored, Some(true));

        // No echo: the resolver ignored ECS (Cloudflare, Quad9, …).
        let (_, honored) = classify_ecs_response(
            &response(
                ResponseCode::NoError,
                vec![a_record("192.0.2.1", 60)],
                false,
            ),
            RecordType::A,
        );
        assert_eq!(honored, Some(false));

        let (result, honored) = classify_ecs_response(
            &response(ResponseCode::NXDomain, vec![], false),
            RecordType::A,
        );
        assert!(matches!(result, QueryResult::NoRecords(_)));
        assert_eq!(honored, Some(false));

        // Errors carry no echo verdict — they say nothing about the subnet.
        let (result, honored) = classify_ecs_response(
            &response(ResponseCode::Refused, vec![], false),
            RecordType::A,
        );
        assert!(matches!(result, QueryResult::Error(_)));
        assert_eq!(honored, None);
        let (result, honored) = classify_ecs_response(
            &response(ResponseCode::ServFail, vec![], false),
            RecordType::A,
        );
        assert!(matches!(result, QueryResult::ServFail(None)));
        assert_eq!(honored, None);
    }

    fn ede(code: u16, text: &str) -> EdnsOption {
        let mut data = code.to_be_bytes().to_vec();
        data.extend_from_slice(text.as_bytes());
        EdnsOption::Unknown(EDE_OPTION, data)
    }

    #[test]
    fn servfail_carries_every_extended_error_off_the_wire() {
        let mut message = response(ResponseCode::ServFail, vec![], false);
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(ede(22, "at delegation example.com."));
        edns.options_mut().insert(ede(23, ""));
        message.edns = Some(edns);
        // Round-trip through bytes: this pins how hickory surfaces option 15.
        let message = Message::from_vec(&message.to_vec().unwrap()).unwrap();
        let (result, _) = classify_ecs_response(&message, RecordType::A);
        match result {
            QueryResult::ServFail(Some(reason)) => assert_eq!(
                reason,
                "No Reachable Authority: at delegation example.com.; Network Error"
            ),
            other => panic!("expected an explained SERVFAIL, got {other:?}"),
        }
    }

    #[test]
    fn extended_errors_decode_codes_and_text() {
        assert_eq!(decode_ede(&[0, 10]).as_deref(), Some("RRSIGs Missing"));
        // Codes newer than our table stay identifiable.
        assert_eq!(decode_ede(&[1, 0]).as_deref(), Some("EDE 256"));
        // "Other" is only as useful as its text.
        assert_eq!(
            decode_ede(b"\0\0upstream down").as_deref(),
            Some("upstream down")
        );
        assert_eq!(decode_ede(&[0, 0]), None);
        // Too short to hold an INFO-CODE.
        assert_eq!(decode_ede(&[0]), None);
    }

    #[test]
    fn extended_error_text_cannot_carry_escape_sequences() {
        assert_eq!(
            decode_ede(b"\0\x16\x1b[31mdead\r\n").as_deref(),
            Some("No Reachable Authority: [31mdead")
        );
    }

    #[test]
    fn unexplained_servfail_falls_back_to_the_guess() {
        assert_eq!(servfail_text(None), SERVFAIL_UNEXPLAINED);
        assert_eq!(servfail_text(Some("DNSSEC Bogus")), "DNSSEC Bogus");
    }

    #[test]
    fn ecs_classification_matches_the_resolver_path() {
        // Empty NoError answer → "empty answer", like the lookup path.
        let (result, _) = classify_ecs_response(
            &response(ResponseCode::NoError, vec![], true),
            RecordType::A,
        );
        assert!(matches!(result, QueryResult::NoRecords(code) if code == "empty answer"));

        // Min TTL across records, values sorted and deduped.
        let answers = vec![
            a_record("192.0.2.9", 300),
            a_record("192.0.2.1", 60),
            a_record("192.0.2.9", 300),
        ];
        let (result, _) = classify_ecs_response(
            &response(ResponseCode::NoError, answers, true),
            RecordType::A,
        );
        match result {
            QueryResult::Records { values, min_ttl } => {
                assert_eq!(values, vec!["192.0.2.1", "192.0.2.9"]);
                assert_eq!(min_ttl, 60);
            }
            other => panic!("expected records, got {other:?}"),
        }
    }

    #[test]
    fn truncation_respects_char_boundaries() {
        // A multi-byte char straddling the 48-byte cut used to panic.
        let message = format!("{}éxxxx", "x".repeat(47));
        assert_eq!(short_error(message), "x".repeat(47));

        let long_ascii = "e".repeat(80);
        assert_eq!(short_error(long_ascii), "e".repeat(48));
    }
}
