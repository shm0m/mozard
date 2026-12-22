use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, LazyLock, RwLock};

use ipnet::IpNet;
use regex::Regex;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::Url;

use crate::error::{Error, Result};
use crate::redact::pattern;

pub const WEB_SCHEMES: [&str; 2] = ["http", "https"];
pub const POSTGRES_SCHEMES: [&str; 2] = ["postgres", "postgresql"];

fn networks(list: &[&str]) -> Vec<IpNet> {
    list.iter()
        .map(|network| network.parse().expect("built-in network"))
        .collect()
}

static ALWAYS_BLOCKED: LazyLock<Vec<IpNet>> = LazyLock::new(|| {
    networks(&[
        "169.254.0.0/16",
        "fe80::/10",
        "100.100.100.200/32",
        "192.0.0.192/32",
        "fd00:ec2::254/128",
        "0.0.0.0/8",
        "224.0.0.0/4",
        "ff00::/8",
    ])
});
static NON_PUBLIC: LazyLock<Vec<IpNet>> = LazyLock::new(|| {
    networks(&[
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "240.0.0.0/4",
        "::/127",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "3fff::/20",
        "fc00::/7",
    ])
});
static NAT64: LazyLock<IpNet> = LazyLock::new(|| networks(&["64:ff9b::/96"])[0]);
static HOSTNAME: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"^[a-z0-9_][a-z0-9_-]{0,62}(\.[a-z0-9_][a-z0-9_-]{0,62})*$"));

fn trailing_ipv4(address: Ipv6Addr) -> Ipv4Addr {
    let [.., a, b, c, d] = address.octets();
    Ipv4Addr::new(a, b, c, d)
}

fn destinations(address: IpAddr) -> Vec<IpAddr> {
    let IpAddr::V6(v6) = address else {
        return vec![address];
    };
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return vec![mapped.into()];
    }
    if NAT64.contains(&address) {
        return vec![address, trailing_ipv4(v6).into()];
    }
    if v6.segments()[0] == 0x2002 {
        let octets = v6.octets();
        return vec![
            address,
            Ipv4Addr::new(octets[2], octets[3], octets[4], octets[5]).into(),
        ];
    }
    vec![address]
}

fn parse_ip(host: &str) -> Option<IpAddr> {
    host.trim_start_matches('[').trim_end_matches(']').parse().ok()
}

pub fn is_loopback_host(host: &str) -> bool {
    matches!(host.to_lowercase().as_str(), "localhost" | "localhost.localdomain")
        || parse_ip(host).is_some_and(|address| address.is_loopback())
}

pub fn authorized_hosts(host: &str) -> Vec<String> {
    let mut hosts = vec![host.to_owned()];
    if is_loopback_host(host) {
        for address in ["127.0.0.1", "::1"] {
            if host != address {
                hosts.push(address.to_owned());
            }
        }
    }
    hosts
}

pub fn host_of(url: &str) -> Option<String> {
    let parsed = Url::parse(url).ok()?;
    let host = parsed.host_str()?.trim_end_matches('.').to_lowercase();
    Some(host.trim_start_matches('[').trim_end_matches(']').to_owned()).filter(|host| !host.is_empty())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostRule {
    Network(IpNet),
    Exact(String),
    Subdomains(String),
}

impl HostRule {
    pub fn parse(raw: &str) -> Result<Self> {
        let value = raw.trim().to_lowercase();
        let value = value.trim_end_matches('.');
        if let Some(address) = parse_ip(value) {
            return Ok(Self::Network(address.into()));
        }
        if value.contains('/') {
            return value
                .parse::<IpNet>()
                .map(|network| Self::Network(network.trunc()))
                .map_err(|_| Error::scope(format!("invalid network in scope: {raw:?}")));
        }
        let (domain, wildcard) = match value.strip_prefix("*.") {
            Some(domain) => (domain, true),
            None => (value, false),
        };
        if domain.len() > 253 || !HOSTNAME.is_match(domain) || (wildcard && !domain.contains('.')) {
            return Err(Error::scope(format!("invalid scope entry: {raw:?}")));
        }
        Ok(if wildcard {
            Self::Subdomains(format!(".{domain}"))
        } else {
            Self::Exact(domain.to_owned())
        })
    }

    pub fn matches_host(&self, host: &str) -> bool {
        match self {
            Self::Network(network) => parse_ip(host).is_some_and(|address| network.contains(&address)),
            Self::Exact(name) => host == name,
            Self::Subdomains(suffix) => host.ends_with(suffix),
        }
    }

    fn matches_address(&self, address: IpAddr) -> bool {
        matches!(self, Self::Network(network) if network.contains(&address))
    }
}

pub struct ScopeGuard {
    rules: Vec<HostRule>,
    allow_private_networks: bool,
    verified: RwLock<HashMap<String, Arc<[IpAddr]>>>,
}

impl ScopeGuard {
    pub fn new(hosts: &[String], allow_private_networks: bool) -> Result<Self> {
        Ok(Self {
            rules: hosts.iter().map(|host| HostRule::parse(host)).collect::<Result<_>>()?,
            allow_private_networks,
            verified: RwLock::default(),
        })
    }

    pub fn check_syntax(&self, url: &str, schemes: &[&str]) -> Result<(String, u16)> {
        let parsed = Url::parse(url).map_err(|error| Error::scope(format!("invalid URL {url:?}: {error}")))?;
        if !schemes.contains(&parsed.scheme()) {
            return Err(Error::scope(format!(
                "unsupported scheme in {url:?}: allowed schemes are {}",
                schemes.join(", ")
            )));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(Error::scope("credentials embedded in URLs are forbidden"));
        }
        let host = host_of(url).ok_or_else(|| Error::scope(format!("missing host in {url:?}")))?;
        if !self.rules.iter().any(|rule| rule.matches_host(&host)) {
            return Err(Error::scope(format!("host {host:?} is outside the authorized scope")));
        }
        Ok((host, parsed.port_or_known_default().unwrap_or(5432)))
    }

    pub async fn check(&self, url: &str, schemes: &[&str]) -> Result<Arc<[IpAddr]>> {
        let (host, port) = self.check_syntax(url, schemes)?;
        if let Some(addresses) = self.verified_addresses(&host) {
            return Ok(addresses);
        }
        let addresses: Arc<[IpAddr]> = match parse_ip(&host) {
            Some(address) => Arc::new([address]),
            None => tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|error| Error::scope(format!("cannot resolve {host}: {error}")))?
                .map(|address| address.ip())
                .collect(),
        };
        if addresses.is_empty() {
            return Err(Error::scope(format!("cannot resolve {host}: no address")));
        }
        addresses
            .iter()
            .try_for_each(|address| self.check_address(&host, *address))?;
        self.verified
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(host, Arc::clone(&addresses));
        Ok(addresses)
    }

    fn verified_addresses(&self, host: &str) -> Option<Arc<[IpAddr]>> {
        self.verified
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(host)
            .cloned()
    }

    fn check_address(&self, host: &str, address: IpAddr) -> Result<()> {
        let reached = destinations(address);
        let within = |ranges: &[IpNet], destination: &IpAddr| ranges.iter().any(|range| range.contains(destination));
        if reached.iter().any(|destination| within(&ALWAYS_BLOCKED, destination)) {
            return Err(Error::scope(format!(
                "{host} resolves to {address}, a forbidden metadata or link-local range"
            )));
        }
        let public = !reached.iter().any(|destination| within(&NON_PUBLIC, destination));
        let listed = self.rules.iter().any(|rule| rule.matches_address(address));
        if public || self.allow_private_networks || listed {
            return Ok(());
        }
        Err(Error::scope(format!(
            "{host} resolves to non-public address {address}; set scope.allow_private_networks or list the network explicitly"
        )))
    }
}

pub struct PinnedResolver(pub Arc<ScopeGuard>);

impl Resolve for PinnedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().trim_end_matches('.').to_lowercase();
        let addresses = self.0.verified_addresses(&host);
        Box::pin(async move {
            let addresses = addresses
                .ok_or_else(|| Error::scope(format!("connection to unverified destination {host} refused")))?;
            let sockets: Vec<SocketAddr> = addresses.iter().map(|address| SocketAddr::new(*address, 0)).collect();
            Ok(Box::new(sockets.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard(hosts: &[&str], private: bool) -> ScopeGuard {
        let hosts: Vec<String> = hosts.iter().map(|host| (*host).to_owned()).collect();
        ScopeGuard::new(&hosts, private).expect("valid rules")
    }

    #[test]
    fn metadata_ranges_stay_blocked_in_every_disguise() {
        let guard = guard(&["rag.example.com"], true);
        for address in [
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "2002:a9fe:a9fe::1",
            "fd00:ec2::254",
            "100.100.100.200",
            "0.0.0.0",
        ] {
            let address = address.parse().expect("address");
            assert!(guard.check_address("rag.example.com", address).is_err(), "{address}");
        }
    }

    #[test]
    fn private_addresses_need_an_authorization() {
        for address in [
            "10.0.0.1",
            "127.0.0.1",
            "100.64.0.1",
            "::1",
            "::ffff:10.0.0.1",
            "fc00::1",
        ] {
            let address: IpAddr = address.parse().expect("address");
            assert!(
                guard(&["a.example"], false)
                    .check_address("a.example", address)
                    .is_err(),
                "{address}"
            );
            assert!(
                guard(&["a.example"], true).check_address("a.example", address).is_ok(),
                "{address}"
            );
        }
        let public = "8.8.8.8".parse().expect("address");
        assert!(guard(&["a.example"], false).check_address("a.example", public).is_ok());
        let listed = "10.1.2.3".parse().expect("address");
        assert!(guard(&["10.0.0.0/8"], false).check_address("10.1.2.3", listed).is_ok());
    }

    #[test]
    fn only_listed_hosts_are_reachable() {
        let guard = guard(&["rag.example.com", "*.pinecone.io"], false);
        let accepted = |url: &str| guard.check_syntax(url, &WEB_SCHEMES).is_ok();
        assert!(accepted("https://rag.example.com/ask"));
        assert!(accepted("https://RAG.example.com./ask"));
        assert!(accepted("https://index.svc.pinecone.io"));
        assert!(!accepted("https://pinecone.io"));
        assert!(!accepted("https://evilpinecone.io"));
        assert!(!accepted("https://rag.example.com.evil.test"));
        assert!(!accepted("https://user:pass@rag.example.com"));
        assert!(!accepted("ftp://rag.example.com"));
        assert!(!accepted("https://evil.test\\@rag.example.com/"));
    }

    #[test]
    fn invalid_rules_are_refused() {
        for rule in ["*", "*.com", "10.0.0.0/99", "a b", ""] {
            assert!(HostRule::parse(rule).is_err(), "{rule:?}");
        }
    }

    #[tokio::test]
    async fn the_resolver_refuses_unverified_names() {
        let resolver = PinnedResolver(Arc::new(guard(&["rag.example.com"], false)));
        let name = "rag.example.com".parse().expect("name");
        assert!(resolver.resolve(name).await.is_err());
    }
}
