//! The DNS server on 127.0.0.1 and ::1, port 53, that Windows asks once the
//! adapters point at Carbon.

use std::net::{TcpListener as StdTcpListener, UdpSocket as StdUdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::filter::{self, Filter, Verdict};
use super::stats::Stats;
use super::upstream::Upstream;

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
    pub stats: Arc<Mutex<Stats>>,
    /// Set when a site is blocked, so the module tells the front ends.
    pub changed: Arc<AtomicBool>,
    pub names: Arc<super::names::NameBook>,
}

/// Serves until the service stops. Must run inside the tokio runtime.
pub fn serve(sockets: Sockets, answerer: Arc<Answerer>) -> anyhow::Result<()> {
    for socket in sockets.udp {
        socket.set_nonblocking(true)?;
        let socket = Arc::new(UdpSocket::from_std(socket)?);
        tokio::spawn(serve_udp(socket, answerer.clone()));
    }
    for listener in sockets.tcp {
        listener.set_nonblocking(true)?;
        tokio::spawn(serve_tcp(TcpListener::from_std(listener)?, answerer.clone()));
    }
    Ok(())
}

async fn serve_udp(socket: Arc<UdpSocket>, answerer: Arc<Answerer>) {
    let mut buffer = vec![0u8; 4096];
    loop {
        // Windows reports an earlier reply that could not be delivered as an
        // error on the next receive; it says nothing about this socket.
        let Ok((size, peer)) = socket.recv_from(&mut buffer).await else {
            tokio::task::yield_now().await;
            continue;
        };
        let query = buffer[..size].to_vec();
        let (socket, answerer) = (socket.clone(), answerer.clone());
        tokio::spawn(async move {
            if let Some(reply) = answerer.answer(&query, true).await {
                let _ = socket.send_to(&reply, peer).await;
            }
        });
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

impl Answerer {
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

        self.stats.lock().expect("stats lock").looked_up();
        match self.filter.judge(&name) {
            Verdict::Block(list) => {
                self.stats.lock().expect("stats lock").blocked(&name, list);
                self.changed.store(true, Ordering::Relaxed);
                return reply_with(&request, ResponseCode::NXDomain);
            }
            Verdict::Canary => return reply_with(&request, ResponseCode::NXDomain),
            Verdict::Pass => {}
        }

        let local = filter::is_local(&name, &self.upstream.network_suffixes().await);
        let reply = match self.upstream.resolve(query, local).await {
            Ok(reply) => reply,
            Err(e) => {
                tracing::debug!(name, "lookup failed: {e:#}");
                return reply_with(&request, ResponseCode::ServFail);
            }
        };
        self.names.learn(&name, &reply);
        if udp && reply.len() > request.max_payload() as usize {
            // Too big for UDP: say so, and Windows asks again over TCP.
            return Message::from_vec(&reply).ok()?.truncate().to_vec().ok();
        }
        Some(reply)
    }
}

/// An answer with no records, only a response code, for the question asked.
fn reply_with(request: &Message, code: ResponseCode) -> Option<Vec<u8>> {
    let mut reply = Message::error_msg(request.metadata.id, request.metadata.op_code, code);
    reply.metadata.recursion_desired = request.metadata.recursion_desired;
    reply.metadata.recursion_available = true;
    reply.add_queries(request.queries.iter().cloned());
    reply.to_vec().ok()
}
