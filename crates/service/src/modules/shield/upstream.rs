//! Looks up the sites the lists allow: encrypted (DNS over HTTPS) by
//! default, or through the network's own DNS servers.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use carbon_proto::DnsMode;
use tokio::net::UdpSocket;

use super::adapters;

pub struct ResolverSpec {
    pub id: &'static str,
    pub title: &'static str,
    pub blurb: &'static str,
    /// DNS over HTTPS addresses, tried in order. Written as IP addresses so
    /// reaching them never needs a DNS lookup of its own. Empty: use the
    /// network's servers.
    urls: &'static [&'static str],
}

pub const ALL: &[ResolverSpec] = &[
    ResolverSpec {
        id: "quad9",
        title: "Quad9",
        blurb: "Encrypted. Run by a Swiss non-profit that also refuses known dangerous sites.",
        urls: &["https://9.9.9.9/dns-query", "https://149.112.112.112/dns-query"],
    },
    ResolverSpec {
        id: "cloudflare",
        title: "Cloudflare",
        blurb: "Encrypted and fast. Run by Cloudflare.",
        urls: &["https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query"],
    },
    ResolverSpec {
        id: "network",
        title: "Your network",
        blurb: "Not encrypted. The servers your router or provider hands out.",
        urls: &[],
    },
];

pub const DEFAULT: &str = "quad9";

pub fn find(id: &str) -> Option<&'static ResolverSpec> {
    ALL.iter().find(|spec| spec.id == id)
}

const DOH_TIMEOUT: Duration = Duration::from_secs(4);
const PLAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// How long the list of the network's servers is reused before reading it again.
const SERVERS_TTL: Duration = Duration::from_secs(30);

pub struct Upstream {
    client: reqwest::Client,
    chosen: Mutex<&'static ResolverSpec>,
    mode: Mutex<DnsMode>,
    /// The last encrypted lookup failed, so lookups go to the network's
    /// servers until one succeeds again (e.g. behind a hotel login page).
    falling_back: AtomicBool,
    network: Mutex<Option<(Instant, Vec<IpAddr>)>>,
    suffixes: Mutex<Option<(Instant, Arc<[String]>)>>,
}

pub struct Reply {
    pub bytes: Vec<u8>,
    /// From the encrypted resolver, not from whatever network this is.
    pub encrypted: bool,
}

impl Upstream {
    pub fn new(chosen: &'static ResolverSpec) -> anyhow::Result<Upstream> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(DOH_TIMEOUT)
            .pool_idle_timeout(Duration::from_secs(90))
            .build()
            .context("cannot set up encrypted DNS")?;
        Ok(Upstream {
            client,
            chosen: Mutex::new(chosen),
            mode: Mutex::new(DnsMode::Balanced),
            falling_back: AtomicBool::new(false),
            network: Mutex::new(None),
            suffixes: Mutex::new(None),
        })
    }

    pub fn set_mode(&self, mode: DnsMode) {
        *self.mode.lock().expect("upstream lock") = mode;
    }

    pub fn mode(&self) -> DnsMode {
        *self.mode.lock().expect("upstream lock")
    }

    pub fn choose(&self, spec: &'static ResolverSpec) {
        *self.chosen.lock().expect("upstream lock") = spec;
        self.falling_back.store(false, Ordering::Relaxed);
    }

    pub fn chosen(&self) -> &'static ResolverSpec {
        *self.chosen.lock().expect("upstream lock")
    }

    pub fn is_falling_back(&self) -> bool {
        self.falling_back.load(Ordering::Relaxed)
    }

    /// Answers a DNS message in wire format with the reply in wire format.
    /// `local`: a name only the local network can answer.
    pub async fn resolve(&self, query: &[u8], local: bool) -> anyhow::Result<Reply> {
        let plain = |bytes| Reply { bytes, encrypted: false };
        let spec = self.chosen();
        if local || spec.urls.is_empty() {
            return self.ask_network(query).await.map(plain);
        }
        for url in spec.urls {
            match self.ask_https(url, query).await {
                Ok(bytes) => {
                    if self.falling_back.swap(false, Ordering::Relaxed) {
                        tracing::info!("encrypted DNS works again");
                    }
                    return Ok(Reply { bytes, encrypted: true });
                }
                Err(e) => tracing::debug!(url, "encrypted DNS failed: {e:#}"),
            }
        }
        let mode = self.mode();
        if mode == DnsMode::Strict {
            self.falling_back.store(true, Ordering::Relaxed);
            bail!("encrypted DNS cannot be reached and Strict DNS mode blocks unencrypted fallback");
        }
        if mode == DnsMode::Balanced && !self.falling_back.swap(true, Ordering::Relaxed) {
            tracing::warn!(resolver = spec.id, "encrypted DNS cannot be reached, using the network's servers");
        }
        self.ask_network(query).await.map(plain)
    }

    async fn ask_https(&self, url: &str, query: &[u8]) -> anyhow::Result<Vec<u8>> {
        let response = self
            .client
            .post(url)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(query.to_vec())
            .send()
            .await?;
        if !response.status().is_success() {
            bail!("answered {}", response.status());
        }
        let reply = response.bytes().await?.to_vec();
        check_reply(query, &reply)?;
        Ok(reply)
    }

    async fn ask_network(&self, query: &[u8]) -> anyhow::Result<Vec<u8>> {
        let servers = self.network_servers().await;
        if servers.is_empty() {
            bail!("the network offers no DNS servers");
        }
        let mut last_error = None;
        for server in servers {
            match ask_plain(SocketAddr::new(server, 53), query).await {
                Ok(reply) => return Ok(reply),
                Err(e) => last_error = Some(e),
            }
        }
        Err(last_error.expect("at least one server was tried"))
    }

    async fn network_servers(&self) -> Vec<IpAddr> {
        if let Some((at, servers)) = self.network.lock().expect("upstream lock").as_ref()
            && at.elapsed() < SERVERS_TTL
        {
            return servers.clone();
        }
        let servers = tokio::task::spawn_blocking(adapters::network_servers).await.unwrap_or_default();
        *self.network.lock().expect("upstream lock") = Some((Instant::now(), servers.clone()));
        servers
    }

    /// The domains the connected networks call their own, such as a
    /// company's `corp.example.com`.
    pub async fn network_suffixes(&self) -> Arc<[String]> {
        if let Some((at, suffixes)) = self.suffixes.lock().expect("upstream lock").as_ref()
            && at.elapsed() < SERVERS_TTL
        {
            return suffixes.clone();
        }
        let suffixes: Arc<[String]> = tokio::task::spawn_blocking(|| {
            adapters::connected()
                .unwrap_or_default()
                .into_iter()
                .map(|adapter| adapter.suffix)
                .filter(|suffix| !suffix.is_empty())
                .collect()
        })
        .await
        .unwrap_or_default();
        *self.suffixes.lock().expect("upstream lock") = Some((Instant::now(), suffixes.clone()));
        suffixes
    }
}

async fn ask_plain(server: SocketAddr, query: &[u8]) -> anyhow::Result<Vec<u8>> {
    let bind: SocketAddr = if server.is_ipv4() { "0.0.0.0:0".parse()? } else { "[::]:0".parse()? };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(server).await?;
    socket.send(query).await?;
    let mut buffer = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + PLAIN_TIMEOUT;
    loop {
        let size = tokio::time::timeout_at(deadline, socket.recv(&mut buffer))
            .await
            .with_context(|| format!("{server} did not answer"))??;
        let reply = &buffer[..size];
        // Ignore stray packets that are not the answer to this question.
        if check_reply(query, reply).is_ok() {
            return Ok(reply.to_vec());
        }
    }
}

/// A reply must carry the question's id.
fn check_reply(query: &[u8], reply: &[u8]) -> anyhow::Result<()> {
    if reply.len() < 12 || query.len() < 2 || reply[..2] != query[..2] {
        bail!("the reply does not match the question");
    }
    Ok(())
}
