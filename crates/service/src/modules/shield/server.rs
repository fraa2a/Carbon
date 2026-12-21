//! The DNS server on 127.0.0.1 and ::1, port 53, that Windows asks once the
//! adapters point at Carbon.

use std::net::{TcpListener as StdTcpListener, UdpSocket as StdUdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle;

use super::cache::{self, Cache};
use super::filter::{self, Filter, Judge, Verdict};
use super::stats::Counts;
use super::upstream::Upstream;
use super::wire::{self, PACKET, Packet};

/// A TCP client that sends nothing for this long is dropped.
const TCP_IDLE: Duration = Duration::from_secs(10);

pub struct Sockets {
    udp: Vec<StdUdpSocket>,
    tcp: Vec<StdTcpListener>,
    /// The IPv6 loopback could be opened too, so adapters can point their
    /// IPv6 DNS at Carbon as well.
    pub v6: bool,
}

/// Opens port 53 on both loopback addresses. Fails when another program
/// already serves DNS there; IPv6 is skipped when the PC has it turned off.
pub fn bind() -> anyhow::Result<Sockets> {
    let taken = "port 53 is used by another program (another DNS filter, or Windows connection sharing)";
    let mut udp = vec![StdUdpSocket::bind("127.0.0.1:53").context(taken)?];
    let mut tcp = vec![StdTcpListener::bind("127.0.0.1:53").context(taken)?];
    let v6 = match (StdUdpSocket::bind("[::1]:53"), StdTcpListener::bind("[::1]:53")) {
        (Ok(u), Ok(t)) => {
            udp.push(u);
            tcp.push(t);
            true
        }
        (Err(e), _) | (_, Err(e)) => {
            tracing::warn!("serving DNS on IPv4 only: {e}");
            false
        }
    };
    Ok(Sockets { udp, tcp, v6 })
}

pub struct Answerer {
    pub filter: Arc<Filter>,
    pub upstream: Arc<Upstream>,
    pub cache: Arc<Cache>,
    pub counts: Arc<Counts>,
    /// Set when a site is blocked, so the module tells the front ends.
    pub changed: Arc<AtomicBool>,
    pub names: Arc<super::names::NameBook>,
}

/// Serves until the service stops. Must run inside the tokio runtime.
pub fn serve(sockets: Sockets, answerer: Arc<Answerer>) -> anyhow::Result<()> {
    for socket in sockets.udp {
        let (runtime, answerer) = (Handle::current(), answerer.clone());
        std::thread::Builder::new()
            .name("carbon-dns".into())
            .stack_size(256 * 1024)
            .spawn(move || serve_udp(Arc::new(socket), answerer, runtime))?;
    }
    for listener in sockets.tcp {
        listener.set_nonblocking(true)?;
        tokio::spawn(serve_tcp(TcpListener::from_std(listener)?, answerer.clone()));
    }
    Ok(())
}

/// A thread of its own waits for each question, so a refusal or a kept answer
/// leaves at once, without a turn through the async runtime.
fn serve_udp(socket: Arc<StdUdpSocket>, answerer: Arc<Answerer>, runtime: Handle) {
    let mut packet: Packet = [0; PACKET];
    let mut reply = Vec::with_capacity(PACKET);
    let mut judge = Judge::new(answerer.filter.clone());
    loop {
        // Windows reports an earlier reply that could not be delivered as an
        // error on the next receive; it says nothing about this socket.
        let Ok((size, peer)) = socket.recv_from(&mut packet) else {
            std::thread::yield_now();
            continue;
        };
        match answerer.answer_now(&packet, size, &mut judge, &mut reply) {
            Some(answered) => {
                let _ = socket.send_to(&reply, peer);
                answerer.record(&packet, answered, &runtime);
            }
            None => {
                let query = packet[..size].to_vec();
                let (socket, answerer) = (socket.clone(), answerer.clone());
                runtime.spawn(async move {
                    if let Some(reply) = answerer.answer(&query, true).await {
                        let _ = socket.send_to(&reply, peer);
                    }
                });
            }
        }
    }
}

async fn serve_tcp(listener: TcpListener, answerer: Arc<Answerer>) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::task::yield_now().await;
            continue;
        };
        tokio::spawn(serve_tcp_client(stream, answerer.clone()));
    }
}

/// DNS over TCP: each message is preceded by its length.
async fn serve_tcp_client(mut stream: TcpStream, answerer: Arc<Answerer>) {
    loop {
        let Ok(Ok(length)) = tokio::time::timeout(TCP_IDLE, stream.read_u16()).await else { return };
        let mut query = vec![0u8; length as usize];
        if !matches!(tokio::time::timeout(TCP_IDLE, stream.read_exact(&mut query)).await, Ok(Ok(_))) {
            return;
        }
        let Some(reply) = answerer.answer(&query, false).await else { return };
        let Ok(length) = u16::try_from(reply.len()) else { return };
        if stream.write_u16(length).await.is_err() || stream.write_all(&reply).await.is_err() {
            return;
        }
    }
}

/// Asks the server above for `site`, as Windows would. `true` when it answers
/// that the site does not exist.
pub fn refuses(site: &str) -> anyhow::Result<bool> {
    let mut query = Message::query();
    query.add_query(Query::query(Name::from_ascii(format!("{site}."))?, RecordType::A));
    let socket = StdUdpSocket::bind("127.0.0.1:0")?;
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    socket.send_to(&query.to_vec()?, "127.0.0.1:53")?;
    let mut buffer = [0u8; 4096];
    let (size, _) = socket.recv_from(&mut buffer)?;
    Ok(Message::from_vec(&buffer[..size])?.metadata.response_code == ResponseCode::NXDomain)
}

/// What is left to do once the reply is on its way.
enum Answered {
    Refused { list: Option<&'static str>, name_end: usize },
    Kept { refresh: Option<usize> },
}

impl Answerer {
    /// Writes the reply to a question over UDP that needs no lookup: a
    /// refused site or a kept answer. `None` leaves it to [`Self::answer`].
    #[inline]
    fn answer_now(&self, packet: &Packet, size: usize, judge: &mut Judge, reply: &mut Vec<u8>) -> Option<Answered> {
        if !wire::is_plain_question(packet, size) {
            return None;
        }
        let (verdict, name_end) = judge.judge(packet, size)?;
        if name_end + 4 > size {
            return None;
        }
        let list = match verdict {
            Verdict::Block(list) => Some(list),
            Verdict::Canary => None,
            Verdict::Pass => {
                let query = &packet[..size];
                let hit = self.cache.get(query, name_end, wire::udp_limit(query, name_end), reply)?;
                return Some(Answered::Kept { refresh: hit.refresh.then_some(size) });
            }
        };
        wire::refuse(packet, name_end, reply);
        Some(Answered::Refused { list, name_end })
    }

    fn record(self: &Arc<Self>, packet: &Packet, answered: Answered, runtime: &Handle) {
        self.counts.looked_up();
        match answered {
            Answered::Refused { list: Some(list), name_end } => {
                self.refused(&name_text(&packet[wire::NAME..name_end]), list);
            }
            Answered::Kept { refresh: Some(size) } => {
                let (query, answerer) = (packet[..size].to_vec(), self.clone());
                runtime.spawn(async move {
                    let _ = answerer.look_up(&query, false).await;
                });
            }
            _ => {}
        }
    }

    fn refused(&self, name: &str, list: &str) {
        self.counts.blocked(name, list);
        self.changed.store(true, Ordering::Relaxed);
    }

    /// Asks the resolver, and keeps the answer when it came encrypted.
    async fn look_up(&self, query: &[u8], local: bool) -> anyhow::Result<Vec<u8>> {
        let round = self.cache.round();
        let reply = self.upstream.resolve(query, local).await?;
        if reply.encrypted && let Some(name_end) = cache::name_end(query) {
            self.cache.put(query, name_end, &reply.bytes, round);
        }
        Ok(reply.bytes)
    }

    /// The reply to one DNS message, `None` to stay silent (not a question).
    /// `udp`: the reply must fit the size the asker accepts over UDP.
    async fn answer(&self, query: &[u8], udp: bool) -> Option<Vec<u8>> {
        let request = Message::from_vec(query).ok()?;
        if request.metadata.message_type != MessageType::Query {
            return None;
        }
        let Some(question) = request.queries.first() else {
            return reply_with(&request, ResponseCode::FormErr);
        };
        let name = question.name().to_ascii().trim_end_matches('.').to_ascii_lowercase();

        self.counts.looked_up();
        match self.filter.judge(&name) {
            Verdict::Block(list) => {
                self.refused(&name, list);
                return reply_with(&request, ResponseCode::NXDomain);
            }
            Verdict::Canary => return reply_with(&request, ResponseCode::NXDomain),
            Verdict::Pass => {}
        }

        let mut kept = Vec::new();
        let hit = cache::name_end(query).and_then(|end| self.cache.get(query, end, usize::MAX, &mut kept));
        let reply = if hit.is_some() {
            kept
        } else {
            let local = filter::is_local(&name, &self.upstream.network_suffixes().await);
            match self.look_up(query, local).await {
                Ok(reply) => {
                    self.names.learn(&name, &reply);
                    reply
                }
                Err(e) => {
                    tracing::debug!(name, "lookup failed: {e:#}");
                    return reply_with(&request, ResponseCode::ServFail);
                }
            }
        };
        if udp && reply.len() > request.max_payload() as usize {
            // Too big for UDP: say so, and Windows asks again over TCP.
            return Message::from_vec(&reply).ok()?.truncate().to_vec().ok();
        }
        Some(reply)
    }
}

/// A name in wire format as text, `ads.example.com`.
fn name_text(wire: &[u8]) -> String {
    let mut text = String::with_capacity(wire.len());
    let mut rest = wire;
    while let [size, tail @ ..] = rest
        && *size > 0
    {
        let (label, next) = tail.split_at(usize::from(*size));
        if !text.is_empty() {
            text.push('.');
        }
        text.extend(label.iter().map(|b| if b.is_ascii_graphic() { b.to_ascii_lowercase() as char } else { '?' }));
        rest = next;
    }
    text
}

/// An answer with no records, only a response code, for the question asked.
fn reply_with(request: &Message, code: ResponseCode) -> Option<Vec<u8>> {
    let mut reply = Message::error_msg(request.metadata.id, request.metadata.op_code, code);
    reply.metadata.recursion_desired = request.metadata.recursion_desired;
    reply.metadata.recursion_available = true;
    reply.add_queries(request.queries.iter().cloned());
    reply.to_vec().ok()
}

#[cfg(test)]
mod tests {
    use std::hint::black_box;
    use std::time::Instant;

    use super::super::index::Index;
    use super::super::{lists, upstream};
    use super::*;

    fn answerer(filter: Arc<Filter>) -> Arc<Answerer> {
        Arc::new(Answerer {
            filter,
            upstream: Arc::new(Upstream::new(upstream::find("quad9").unwrap()).unwrap()),
            cache: Default::default(),
            counts: Default::default(),
            changed: Default::default(),
            names: Default::default(),
        })
    }

    fn question(site: &str, edns: bool) -> (Vec<u8>, Packet) {
        let mut query = Message::query();
        query.metadata.id = 0xBEEF;
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(Name::from_ascii(format!("{site}.")).unwrap(), RecordType::A));
        if edns {
            query.set_edns(hickory_proto::op::Edns::new());
        }
        let bytes = query.to_vec().unwrap();
        let mut packet = [0; PACKET];
        packet[..bytes.len()].copy_from_slice(&bytes);
        (bytes, packet)
    }

    #[tokio::test]
    async fn the_quick_refusal_is_the_same_reply() {
        let filter = Arc::new(Filter::default());
        filter.set_own(&[], &["example.com".to_owned()]);
        let answerer = answerer(filter.clone());
        let mut judge = Judge::new(filter);
        let mut quick = Vec::new();
        for edns in [false, true] {
            let (query, packet) = question("Ads.Example.com", edns);
            assert!(answerer.answer_now(&packet, query.len(), &mut judge, &mut quick).is_some());
            assert_eq!(Some(&quick), answerer.answer(&query, true).await.as_ref());
        }
    }

    /// Needs the downloaded lists: set CARBON_DATA_DIR, and run in release
    /// with `--ignored --nocapture`.
    #[tokio::test]
    #[ignore]
    async fn real_lists_are_applied_and_timed() {
        let specs: Vec<_> = lists::ALL.iter().filter(|spec| spec.path().exists()).collect();
        let start = Instant::now();
        drop(Index::open(&specs).unwrap());
        println!("open, compiling if needed {:?}", start.elapsed());
        let start = Instant::now();
        let index = Index::open(&specs).unwrap();
        println!("open again                {:?}", start.elapsed());

        // Against the plain definition: a name is refused when it or a parent
        // is on a list.
        let mut listed = std::collections::HashSet::new();
        for spec in &specs {
            let text = std::fs::read_to_string(spec.path()).unwrap();
            let sites: std::collections::HashSet<_> = lists::sites(&text).map(str::to_ascii_lowercase).collect();
            assert_eq!(sites.len(), index.sites(lists::position(spec)), "{}", spec.id);
            listed.extend(sites);
        }
        println!("sites                     {}", listed.len());
        let filter = Arc::new(Filter::default());
        filter.set_index(Some(index), u8::MAX);
        let mut judge = Judge::new(filter.clone());
        let mut packet = [0; PACKET];
        let mut check = |name: &str| {
            // Too long a label to be a DNS name.
            let Some(end) = wire::write_name(&mut packet, name) else { return };
            let parents = std::iter::successors(Some(name), |rest| rest.split_once('.').map(|(_, parent)| parent));
            let expected = parents.into_iter().any(|parent| listed.contains(parent));
            let refused = matches!(judge.judge(&packet, end).unwrap().0, Verdict::Block(_));
            assert_eq!(refused, expected, "{name}");
        };
        for site in &listed {
            check(site);
            check(&format!("x1.{site}"));
            check(&format!("not{site}"));
            check(site.split_once('.').unwrap().1);
        }

        let answerer = answerer(filter.clone());
        let mut judge = Judge::new(filter);
        let mut reply = Vec::with_capacity(PACKET);
        let time = |label: &str, run: &mut dyn FnMut()| {
            let best = (0..20).map(|_| {
                let start = Instant::now();
                (0..50_000).for_each(|_| run());
                start.elapsed().as_nanos() as f64 / 50_000.0
            });
            println!("{label:44} {:7.2} ns", best.fold(f64::MAX, f64::min));
        };
        for site in ["google-analytics.com", "www.wikipedia.org", "a.b.c.metrics.example.com"] {
            let (query, packet) = question(site, false);
            time(&format!("verdict {site}"), &mut || {
                black_box(judge.judge(black_box(&packet), query.len()));
            });
        }
        let (query, packet) = question("google-analytics.com", false);
        time("refused, question to reply", &mut || {
            assert!(answerer.answer_now(black_box(&packet), query.len(), &mut judge, &mut reply).is_some());
        });
        // A reply with one address, as a resolver would send it.
        let (query, packet) = question("www.wikipedia.org", false);
        let mut kept = query.clone();
        kept[2..4].copy_from_slice(&[0x81, 0x80]);
        kept[7] = 1;
        kept.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 14, 16, 0, 4, 1, 2, 3, 4]);
        answerer.cache.put(&query, cache::name_end(&query).unwrap(), &kept, answerer.cache.round());
        time("kept answer, question to reply", &mut || {
            assert!(answerer.answer_now(black_box(&packet), query.len(), &mut judge, &mut reply).is_some());
        });
    }
}
