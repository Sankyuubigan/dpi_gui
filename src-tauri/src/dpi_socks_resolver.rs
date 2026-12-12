//! DNS только для destination SOCKS5. FakeResolver на тестах, никакого 127.0.0.1
//! после ошибки резолва: сервер вернёт REP Host Unreachable.

use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};
use trust_dns_resolver::config::{
    LookupIpStrategy, NameServerConfigGroup, ResolverConfig, ResolverOpts,
};
use trust_dns_resolver::TokioAsyncResolver;

const DNS_WAIT: Duration = Duration::from_millis(1500);
const DNS_QUEUE: usize = 32;

pub trait DomainResolver: Send + Sync {
    fn resolve_ipv4(&self, host: &str) -> Result<Vec<Ipv4Addr>, String>;
    fn label(&self) -> &'static str;
}

pub struct SystemDnsResolver;

impl DomainResolver for SystemDnsResolver {
    fn resolve_ipv4(&self, host: &str) -> Result<Vec<Ipv4Addr>, String> {
        let host = canonical_host(host)?;
        if let Ok(ip) = host.parse::<IpAddr>() {
            return match ip {
                IpAddr::V4(ip) => Ok(vec![ip]),
                IpAddr::V6(_) => Err("IPv6 destination не поддержан IPv4-only DPI pool".into()),
            };
        }
        // Альтернатива явная: системный резолвер, а не скрытый fallback DoH.
        // Ожидание SOCKS-caller ограничено worker-readiness, Windows API DNS
        // не отменяем силой посреди запроса и не подставляем фиктивный ответ.
        let answers = (host.clone(), 0).to_socket_addrs()
            .map_err(|e| format!("system DNS {}: {}", host, e))?;
        let mut ips: Vec<Ipv4Addr> = answers.filter_map(|addr| match addr.ip() {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        }).collect();
        ips.sort_unstable();
        ips.dedup();
        if ips.is_empty() { Err(format!("system DNS {}: IPv4-ответов нет", host)) } else { Ok(ips) }
    }

    fn label(&self) -> &'static str { "system_dns" }
}

#[derive(Debug)]
enum Request {
    Lookup(String, mpsc::SyncSender<Result<Vec<Ipv4Addr>, String>>),
}

pub struct DohResolver {
    sender: Option<mpsc::SyncSender<Request>>,
    closing: std::sync::Arc<AtomicBool>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl DohResolver {
    /// Основной режим: Google+Cloudflare HTTPS, bounded cache/TTL и сроки.
    /// Построение конфига само по себе не делает внешнего DNS-запроса.
    pub fn new() -> Result<Self, String> {
        let closing = std::sync::Arc::new(AtomicBool::new(false));
        let worker_closing = closing.clone();
        let (sender, receiver) = mpsc::sync_channel::<Request>(DNS_QUEUE);
        let worker = std::thread::Builder::new()
            .name("dpi-doh-resolver".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    Ok(runtime) => runtime,
                    Err(e) => {
                        log::error!("[DPI DNS] Tokio runtime: {}", e);
                        return;
                    }
                };
                let mut group = NameServerConfigGroup::google_https();
                group.merge(NameServerConfigGroup::cloudflare_https());
                let resolver = TokioAsyncResolver::tokio(
                    ResolverConfig::from_parts(None, Vec::new(), group), bounded_options(),
                );
                while let Ok(Request::Lookup(host, reply)) = receiver.recv() {
                    if worker_closing.load(Ordering::SeqCst) {
                        let _ = reply.send(Err("DPI DNS resolver останавливается".into()));
                        continue;
                    }
                    let answer = runtime.block_on(async {
                        tokio::time::timeout(DNS_WAIT, resolver.lookup_ip(host.clone())).await
                    });
                    let result = match answer {
                        Err(_) => Err(format!("DoH {}: таймаут {} мс", host, DNS_WAIT.as_millis())),
                        Ok(Err(e)) => Err(format!("DoH {}: {}", host, e)),
                        Ok(Ok(lookup)) => {
                            let mut ips: Vec<Ipv4Addr> = lookup.iter().filter_map(|ip| match ip {
                                IpAddr::V4(ip) => Some(ip),
                                IpAddr::V6(_) => None,
                            }).collect();
                            ips.sort_unstable();
                            ips.dedup();
                            if ips.is_empty() { Err(format!("DoH {}: IPv4-ответов нет", host)) } else { Ok(ips) }
                        }
                    };
                    let _ = reply.send(result);
                }
            })
            .map_err(|e| format!("DPI DNS worker не запущен: {}", e))?;
        Ok(Self { sender: Some(sender), closing, worker: Mutex::new(Some(worker)) })
    }
}

impl DomainResolver for DohResolver {
    fn resolve_ipv4(&self, host: &str) -> Result<Vec<Ipv4Addr>, String> {
        let host = canonical_host(host)?;
        if let Ok(ip) = host.parse::<IpAddr>() {
            return match ip {
                IpAddr::V4(ip) => Ok(vec![ip]),
                IpAddr::V6(_) => Err("IPv6 destination не поддержан IPv4-only DPI pool".into()),
            };
        }
        let (reply, answer) = mpsc::sync_channel(1);
        self.sender.as_ref().ok_or_else(|| "DPI DNS resolver остановлен".to_string())?
            .try_send(Request::Lookup(host.clone(), reply))
            .map_err(|_| format!("DPI DNS очередь переполнена или остановлена: {}", host))?;
        answer.recv_timeout(DNS_WAIT + Duration::from_millis(250))
            .map_err(|_| format!("DoH {}: нет ответа за {} мс", host, DNS_WAIT.as_millis() + 250))?
    }

    fn label(&self) -> &'static str { "doh_google_cloudflare" }
}

impl Drop for DohResolver {
    fn drop(&mut self) {
        self.closing.store(true, Ordering::SeqCst);
        self.sender.take(); // закрытие канала будит blocked receiver.
        let worker = self.worker.lock().ok().and_then(|mut slot| slot.take());
        if let Some(worker) = worker {
            let deadline = Instant::now() + DNS_WAIT + Duration::from_millis(250);
            while !worker.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            if worker.is_finished() {
                if worker.join().is_err() { log::warn!("[DPI DNS] resolver thread завершился panic"); }
            } else {
                log::warn!("[DPI DNS] resolver не завершился за ограниченный timeout");
            }
        }
    }
}

fn bounded_options() -> ResolverOpts {
    let mut opts = ResolverOpts::default();
    opts.timeout = Duration::from_millis(750);
    opts.attempts = 1;
    opts.cache_size = 1024;
    opts.positive_min_ttl = Some(Duration::from_secs(15));
    opts.positive_max_ttl = Some(Duration::from_secs(3600));
    opts.negative_min_ttl = Some(Duration::from_secs(5));
    opts.negative_max_ttl = Some(Duration::from_secs(60));
    opts.ip_strategy = LookupIpStrategy::Ipv4Only;
    opts.use_hosts_file = false;
    opts
}

fn canonical_host(host: &str) -> Result<String, String> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() || host.len() > 253 || host.bytes().any(|b| b == 0 || b.is_ascii_whitespace()) {
        return Err("пустой, слишком длинный или некорректный DNS name".into());
    }
    if !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_') {
        return Err("DNS name должен быть ASCII (IDN заранее преобразуйте клиентом)".into());
    }
    Ok(host.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doh_cache_timeouts_and_ipv4_are_explicit() {
        let opts = bounded_options();
        assert_eq!(opts.timeout, Duration::from_millis(750));
        assert_eq!(opts.attempts, 1);
        assert_eq!(opts.cache_size, 1024);
        assert_eq!(opts.positive_min_ttl, Some(Duration::from_secs(15)));
        assert_eq!(opts.positive_max_ttl, Some(Duration::from_secs(3600)));
        assert_eq!(opts.ip_strategy, LookupIpStrategy::Ipv4Only);
        assert!(!opts.use_hosts_file);
        for servers in [NameServerConfigGroup::google_https(), NameServerConfigGroup::cloudflare_https()] {
            // Группа содержит IPv4+IPv6 endpoints резолвера; Ipv4-only — стратегия ответа lookup,
            // а не обещание удалить IPv6 из конфигурации DoH-провайдера.
            assert_eq!(servers.len(), 4);
            assert_eq!(servers.iter().filter(|server| server.socket_addr.is_ipv4()).count(), 2);
            assert!(servers.iter().all(|server| server.socket_addr.port() == 443));
        }
    }

    #[test]
    fn system_alternative_never_fakes_ip_on_invalid_name() {
        let resolver = SystemDnsResolver;
        assert_eq!(resolver.label(), "system_dns");
        assert!(resolver.resolve_ipv4("bad name.example").is_err());
        assert_eq!(resolver.resolve_ipv4("127.0.0.1").expect("literal"), vec![Ipv4Addr::LOCALHOST]);
        assert!(resolver.resolve_ipv4("::1").is_err());
    }
}
