//! Network checks for the URL target guard (`[checks] url_guard`):
//!
//! - **Resolve** every host name an argument points at (A and AAAA, all answers) and refuse
//!   if any address is one the guard refuses (loopback, private, link-local, CGNAT, metadata,
//!   icy's own port). A lookup that fails or times out makes the call ask (`url.resolve_failed`).
//! - **Follow redirects** with `HEAD` (no body, no credentials, at most 5 hops, short timeout),
//!   re-checking every hop's host the same way (a refused hop is denied with the same
//!   `url.target.*` code and is never contacted). A chain still redirecting after 5 hops asks
//!   (`url.redirect_limit`).
//! - **Pin** (optional, per tool: `[checks] pin_resolved_ip = ["web__fetch"]`): for a fetch
//!   style tool whose argument is a whole `http`/`https` URL, the arguments' host is replaced
//!   with the checked IP address, so the tool connects to the address icy checked instead of
//!   looking the name up again (closing the DNS rebinding race).
//!
//! Timeouts: each lookup 2 s, each HEAD 3 s, the whole check 10 s. The only network request
//! made is the HEAD to the URL the call itself names; no other tool argument is sent anywhere.
//!
//! **Limits:** without pinning, a name can resolve differently when the tool connects (DNS
//! rebinding) between the check and the call. Pinning only rewrites a whole `http`/`https` URL
//! argument, not a bare host or a URL inside free text, and for `https` the certificate check
//! may fail because the name no longer matches. A host that changes mid-redirect chain to an
//! address the HEAD response names is re-checked; a redirect to a non-http(s) scheme stops.

use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use async_trait::async_trait;
use serde_json::{Map, Value};
use url::{Host, Url};

use crate::{policy::Rule, target};

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
const HEAD_TIMEOUT: Duration = Duration::from_secs(3);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HOPS: usize = 5;

/// The network operations the guard uses. Tests replace it with a fake.
#[async_trait]
pub trait Net: Send + Sync {
    /// Resolve a host name to every address it has. `Err` on failure or timeout.
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String>;
    /// Send a `HEAD` request without following redirects. Returns the `Location` header of a
    /// redirect, or `None` when there is none.
    async fn head(&self, url: &str) -> Result<Option<String>, String>;
}

/// The real network: the system resolver and `reqwest`.
pub struct SystemNet;

#[async_trait]
impl Net for SystemNet {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        let fut = tokio::net::lookup_host((host, 0));
        match tokio::time::timeout(LOOKUP_TIMEOUT, fut).await {
            Ok(Ok(addrs)) => {
                let mut ips: Vec<IpAddr> = Vec::new();
                for a in addrs {
                    if !ips.contains(&a.ip()) {
                        ips.push(a.ip());
                    }
                }
                Ok(ips)
            }
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("lookup timed out".into()),
        }
    }

    async fn head(&self, url: &str) -> Result<Option<String>, String> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .timeout(HEAD_TIMEOUT)
            .no_proxy()
            .build()
            .map_err(|e| e.to_string())?;
        // Strip any user:password before sending: no credentials leave by this request.
        let clean = Url::parse(url)
            .map(|mut u| {
                let _ = u.set_username("");
                let _ = u.set_password(None);
                u.to_string()
            })
            .unwrap_or_else(|_| url.to_string());
        let resp = client.head(clean).send().await.map_err(|e| e.to_string())?;
        if resp.status().is_redirection() {
            // A redirect without a readable Location can't be checked: report it as an error.
            let loc = resp.headers().get(reqwest::header::LOCATION);
            match loc {
                Some(v) => Ok(Some(
                    v.to_str()
                        .map_err(|_| "unreadable Location header".to_string())?
                        .to_string(),
                )),
                None => Err("redirect without a Location header".into()),
            }
        } else {
            Ok(None)
        }
    }
}

/// Resolve one host and classify every answer. Returns the verdicts and, when the host is a
/// name and every answer passed, the address to pin.
async fn check_host(
    net: &dyn Net,
    host: &Host<String>,
    port: Option<u16>,
    listen: SocketAddr,
    rule: Rule,
) -> (Vec<(Rule, &'static str)>, Option<IpAddr>) {
    let Host::Domain(name) = host else {
        // An address was already classified without the network.
        return (Vec::new(), None);
    };
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    match net.resolve(&name).await {
        Err(e) => {
            tracing::debug!("url guard: can't resolve {name}: {e}");
            (vec![(Rule::Ask, "url.resolve_failed")], None)
        }
        Ok(ips) if ips.is_empty() => (vec![(Rule::Ask, "url.resolve_failed")], None),
        Ok(ips) => {
            let mut out = Vec::new();
            for ip in &ips {
                if let Some(code) = target::classify(*ip) {
                    let code = target::at_port(code, port, listen);
                    if !out.contains(&(rule, code)) {
                        out.push((rule, code));
                    }
                }
            }
            let pin = out.is_empty().then(|| ips[0]);
            (out, pin)
        }
    }
}

/// What the network check found: verdicts, and the checked address for each name that passed
/// (used when pinning rewrites the argument).
#[derive(Debug, Default)]
pub struct Report {
    pub verdicts: Vec<(Rule, &'static str)>,
    pub resolved: std::collections::HashMap<String, IpAddr>,
}

fn add(out: &mut Vec<(Rule, &'static str)>, item: (Rule, &'static str)) {
    if !out.contains(&item) {
        out.push(item);
    }
}

/// Check every target in the arguments: resolve all answers, and follow redirects.
pub async fn check(
    args: Option<&Map<String, Value>>,
    listen: SocketAddr,
    guard: Rule,
    net: &dyn Net,
) -> Report {
    let all = target::all_targets(args, listen);
    let shared = std::sync::Arc::new(std::sync::Mutex::new(Report::default()));
    let shared2 = shared.clone();
    let work = async move {
        let mut out: Vec<(Rule, &'static str)> = Vec::new();
        let mut resolved: std::collections::HashMap<String, IpAddr> = Default::default();
        // Hosts whose answers were all acceptable; redirects are followed only from these.
        let mut ok_hosts: Vec<Host<String>> = Vec::new();
        for f in &all {
            match &f.host {
                Host::Domain(_) => {
                    let (v, pin) = check_host(net, &f.host, f.port, listen, guard).await;
                    for item in v {
                        add(&mut out, item);
                        add(
                            &mut shared2.lock().unwrap_or_else(|e| e.into_inner()).verdicts,
                            item,
                        );
                    }
                    if let Some(ip) = pin {
                        let key = host_key(&f.host);
                        resolved.entry(key).or_insert(ip);
                        if !ok_hosts.contains(&f.host) {
                            ok_hosts.push(f.host.clone());
                        }
                    }
                }
                Host::Ipv4(_) | Host::Ipv6(_) => {
                    // Already classified statically; public addresses may redirect too.
                    if !ok_hosts.contains(&f.host) {
                        ok_hosts.push(f.host.clone());
                    }
                }
            }
        }
        for f in all.iter().filter(|f| f.http.is_some()) {
            if !ok_hosts.contains(&f.host) {
                continue;
            }
            let Some(url) = &f.http else { continue };
            follow(net, url, listen, &mut resolved, &shared2).await;
        }
        let verdicts = shared2
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .verdicts
            .clone();
        Report { verdicts, resolved }
    };
    match tokio::time::timeout(TOTAL_TIMEOUT, work).await {
        Ok(r) => r,
        Err(_) => {
            // Keep what was found before the deadline; a timeout never loosens a refusal.
            let mut verdicts = shared
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .verdicts
                .clone();
            if !verdicts.iter().any(|(rule, _)| *rule == Rule::Deny) {
                add(&mut verdicts, (Rule::Ask, "url.resolve_failed"));
            }
            Report {
                verdicts,
                resolved: Default::default(),
            }
        }
    }
}

fn host_key(host: &Host<String>) -> String {
    match host {
        Host::Domain(d) => d.trim_end_matches('.').to_ascii_lowercase(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    }
}

/// Follow one URL's redirects. Each hop's host is checked before icy sends `HEAD` to it; a
/// refused hop is denied and not contacted. Returns nothing; verdicts go into `shared`.
async fn follow(
    net: &dyn Net,
    start: &Url,
    listen: SocketAddr,
    resolved: &mut std::collections::HashMap<String, IpAddr>,
    shared: &std::sync::Arc<std::sync::Mutex<Report>>,
) {
    let mut url = start.clone();
    for _ in 0..MAX_HOPS {
        let location = match net.head(url.as_str()).await {
            Ok(Some(l)) => l,
            Ok(None) => return,
            Err(e) => {
                // A HEAD that fails could be hiding a redirect (e.g. a GET-only redirect).
                tracing::debug!("url guard: HEAD failed: {e}");
                add(
                    &mut shared.lock().unwrap_or_else(|e| e.into_inner()).verdicts,
                    (Rule::Ask, "url.resolve_failed"),
                );
                return;
            }
        };
        let Ok(mut next) = url.join(&location) else {
            add(
                &mut shared.lock().unwrap_or_else(|e| e.into_inner()).verdicts,
                (Rule::Ask, "url.resolve_failed"),
            );
            return;
        };
        // No credentials on the hop either.
        let _ = next.set_username("");
        let _ = next.set_password(None);
        let Some(host) = next.host().map(|h| h.to_owned()) else {
            return;
        };
        let port = next.port_or_known_default();
        let found = target::Found {
            host: host.clone(),
            port,
            http: None,
        };
        let add_item = |item: (Rule, &'static str)| {
            add(
                &mut shared.lock().unwrap_or_else(|e| e.into_inner()).verdicts,
                item,
            );
        };
        if let Some(code) = target::classify_found(&found, listen) {
            // Any hop to a refused target is denied, whatever url_guard is set to.
            add_item((Rule::Deny, code));
            return;
        }
        let (v, pin) = check_host(net, &host, port, listen, Rule::Deny).await;
        if !v.is_empty() {
            for item in v {
                add_item(item);
            }
            // Do not contact a refused hop.
            return;
        }
        if let Some(ip) = pin {
            resolved.entry(host_key(&host)).or_insert(ip);
        }
        // A non-http(s) destination is not followed by icy (the host above was still checked);
        // the tool that follows it gets no pin.
        if !matches!(next.scheme(), "http" | "https") {
            return;
        }
        url = next;
    }
    // MAX_HOPS redirects followed: check the destination once more; only if it redirects
    // again is the chain longer than the limit.
    match net.head(url.as_str()).await {
        Ok(Some(_)) => add(
            &mut shared.lock().unwrap_or_else(|e| e.into_inner()).verdicts,
            (Rule::Ask, "url.redirect_limit"),
        ),
        Err(_) => add(
            &mut shared.lock().unwrap_or_else(|e| e.into_inner()).verdicts,
            (Rule::Ask, "url.resolve_failed"),
        ),
        Ok(None) => {}
    }
}

/// True if `tool` is listed in `[checks] pin_resolved_ip` (exact name or glob).
pub fn pin_requested(patterns: &[String], tool: &str) -> bool {
    patterns.iter().any(|p| {
        if p.contains('*') {
            crate::policy::glob(p, tool)
        } else {
            p == tool
        }
    })
}

/// Rewrite whole `http`/`https` URL string arguments so their host is the IP address `resolved`
/// checked for that name (see [`check`]; a host that failed is absent and left alone). Returns
/// the new arguments, or `None` if nothing changed.
pub fn pin(
    args: Option<&Map<String, Value>>,
    resolved: &std::collections::HashMap<String, IpAddr>,
) -> Option<Map<String, Value>> {
    let mut changed = false;
    let out = rewrite(args?, resolved, &mut changed)?;
    changed.then_some(out)
}

fn rewrite(
    args: &Map<String, Value>,
    resolved: &std::collections::HashMap<String, IpAddr>,
    changed: &mut bool,
) -> Option<Map<String, Value>> {
    let mut out = Map::new();
    for (k, v) in args {
        let new_v = match v {
            Value::String(s) => {
                let trimmed = s.trim();
                let has_ws = trimmed.contains(char::is_whitespace);
                let mut pinned_value = v.clone();
                if let Ok(u) = Url::parse(trimmed)
                    && matches!(u.scheme(), "http" | "https")
                    && !has_ws
                    && let Some(Host::Domain(name)) = u.host()
                {
                    let name = name.trim_end_matches('.').to_ascii_lowercase();
                    if let Some(ip) = resolved.get(&name) {
                        let mut pinned = u.clone();
                        let host = match ip {
                            IpAddr::V4(v4) => v4.to_string(),
                            IpAddr::V6(v6) => format!("[{v6}]"),
                        };
                        if pinned.set_host(Some(&host)).is_ok() {
                            pinned_value = Value::String(pinned.to_string());
                            *changed = true;
                        }
                    }
                }
                pinned_value
            }
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|item| match item {
                        Value::Object(m) => {
                            Value::Object(rewrite(m, resolved, changed).unwrap_or_default())
                        }
                        Value::Array(_) => nested_array(item, resolved, changed),
                        other => other.clone(),
                    })
                    .collect(),
            ),
            Value::Object(m) => Value::Object(rewrite(m, resolved, changed).unwrap_or_default()),
            other => other.clone(),
        };
        out.insert(k.clone(), new_v);
    }
    Some(out)
}

fn nested_array(
    v: &Value,
    resolved: &std::collections::HashMap<String, IpAddr>,
    changed: &mut bool,
) -> Value {
    match v {
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| match item {
                    Value::Object(m) => {
                        Value::Object(rewrite(m, resolved, changed).unwrap_or_default())
                    }
                    Value::Array(_) => nested_array(item, resolved, changed),
                    other => other.clone(),
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// A fake network for tests: names map to addresses, URLs to redirect locations. It records
/// every `HEAD` it receives, so tests can assert icy never contacts a refused host.
#[cfg(test)]
#[derive(Default)]
pub struct FakeNet {
    pub dns: std::collections::HashMap<String, Vec<IpAddr>>,
    pub redirects: std::collections::HashMap<String, Option<String>>,
    pub heads: std::sync::Mutex<Vec<String>>,
}

#[cfg(test)]
impl FakeNet {
    fn heads(&self) -> Vec<String> {
        self.heads.lock().unwrap().clone()
    }
}

#[cfg(test)]
#[async_trait]
impl Net for FakeNet {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        self.dns
            .get(host)
            .cloned()
            .ok_or_else(|| format!("no such host {host}"))
    }

    async fn head(&self, url: &str) -> Result<Option<String>, String> {
        self.heads.lock().unwrap().push(url.to_string());
        Ok(self.redirects.get(url).cloned().flatten())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::HashMap;

    fn listen() -> SocketAddr {
        "127.0.0.1:8737".parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn net(dns: &[(&str, &[&str])], redirects: &[(&str, &str)]) -> FakeNet {
        let mut n = FakeNet::default();
        for (h, ips) in dns {
            n.dns
                .insert(h.to_string(), ips.iter().map(|s| ip(s)).collect());
        }
        for (from, to) in redirects {
            n.redirects.insert(from.to_string(), Some(to.to_string()));
        }
        n
    }

    fn args(v: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
        v.as_object().cloned().unwrap()
    }

    #[tokio::test]
    async fn resolved_private_address_is_refused_and_public_passes() {
        let n = net(
            &[
                ("public.example", &["93.184.216.34"]),
                ("mixed.example", &["93.184.216.34", "10.0.0.5"]),
                ("meta.example", &["169.254.169.254"]),
            ],
            &[],
        );
        let a = args(json!({"url": "https://public.example/a"}));
        assert!(
            check(Some(&a), listen(), Rule::Deny, &n)
                .await
                .verdicts
                .is_empty()
        );

        let a = args(json!({"url": "https://mixed.example/"}));
        let v = check(Some(&a), listen(), Rule::Deny, &n).await.verdicts;
        assert_eq!(v, vec![(Rule::Deny, "url.target.private")]);

        let a = args(json!({"url": "https://meta.example/"}));
        let v = check(Some(&a), listen(), Rule::Deny, &n).await.verdicts;
        assert_eq!(v, vec![(Rule::Deny, "url.target.metadata")]);

        // url_guard = ask: the resolved target asks instead of denying.
        let v = check(Some(&a), listen(), Rule::Ask, &n).await.verdicts;
        assert_eq!(v, vec![(Rule::Ask, "url.target.metadata")]);
    }

    #[tokio::test]
    async fn resolution_failure_and_icy_port() {
        let n = net(&[("future.example", &["127.0.0.1"])], &[]);
        let a = args(json!({"text": "fetch https://nowhere.example/x"}));
        let v = check(Some(&a), listen(), Rule::Deny, &n).await.verdicts;
        assert_eq!(v, vec![(Rule::Ask, "url.resolve_failed")]);

        let a = args(json!({"url": "http://future.example:8737/mcp"}));
        let v = check(Some(&a), listen(), Rule::Deny, &n).await.verdicts;
        assert_eq!(v, vec![(Rule::Deny, "url.target.icy")]);
    }

    #[tokio::test]
    async fn refused_hosts_are_never_contacted() {
        let n = net(
            &[
                ("ok.example", &["93.184.216.34"]),
                ("inner.example", &["192.168.1.10"]),
            ],
            &[("https://ok.example/start", "https://inner.example/end")],
        );
        // A name that resolves to a private address is not HEADed at all.
        let a = args(json!({"url": "http://inner.example/"}));
        let v = check(Some(&a), listen(), Rule::Deny, &n).await.verdicts;
        assert_eq!(v, vec![(Rule::Deny, "url.target.private")]);
        assert!(n.heads().is_empty(), "{:?}", n.heads());

        // A redirect to such a name is denied and the hop is not contacted either.
        let a = args(json!({"url": "https://ok.example/start"}));
        let v = check(Some(&a), listen(), Rule::Ask, &n).await.verdicts;
        assert_eq!(v, vec![(Rule::Deny, "url.target.private")]);
        assert_eq!(n.heads(), vec!["https://ok.example/start"]);
    }

    #[tokio::test]
    async fn redirect_chain_is_rechecked_and_past_the_limit_asks() {
        let n = net(
            &[("ok.example", &["93.184.216.34"])],
            &[("https://ok.example/1", "/2")],
        );
        let a = args(json!({"url": "https://ok.example/1"}));
        assert!(
            check(Some(&a), listen(), Rule::Deny, &n)
                .await
                .verdicts
                .is_empty()
        );

        // Seven redirects: after 5 hops it still redirects, so the call asks.
        let mut red = HashMap::new();
        for i in 0..7 {
            red.insert(
                format!("https://ok.example/{i}"),
                Some(format!("/{}", i + 1)),
            );
        }
        let mut loop_net = FakeNet::default();
        loop_net
            .dns
            .insert("ok.example".into(), vec![ip("93.184.216.34")]);
        loop_net.redirects = red;
        let a = args(json!({"url": "https://ok.example/0"}));
        let v = check(Some(&a), listen(), Rule::Deny, &loop_net)
            .await
            .verdicts;
        assert!(v.contains(&(Rule::Ask, "url.redirect_limit")), "{v:?}");
    }

    #[tokio::test]
    async fn ip_literal_redirects_are_followed() {
        let n = net(
            &[],
            &[("http://93.184.216.34/r", "http://169.254.169.254/latest/")],
        );
        let a = args(json!({"url": "http://93.184.216.34/r"}));
        let v = check(Some(&a), listen(), Rule::Deny, &n).await.verdicts;
        assert_eq!(v, vec![(Rule::Deny, "url.target.metadata")]);
    }

    #[tokio::test]
    async fn pinning_uses_the_checked_address_only() {
        let n = net(
            &[
                ("cdn.example", &["93.184.216.34", "93.184.216.35"]),
                ("mixed.example", &["93.184.216.34", "10.0.0.5"]),
            ],
            &[],
        );
        let a = args(json!({"url": "https://cdn.example/a/b?x=1", "q": "hello"}));
        let r = check(Some(&a), listen(), Rule::Deny, &n).await;
        let pinned = pin(Some(&a), &r.resolved).unwrap();
        assert_eq!(pinned["url"], "https://93.184.216.34/a/b?x=1");
        assert_eq!(pinned["q"], "hello");

        // A mixed (refused) name is not in the resolved map: nothing is pinned to it.
        let a = args(json!({"url": "https://mixed.example/"}));
        let r = check(Some(&a), listen(), Rule::Deny, &n).await;
        assert!(pin(Some(&a), &r.resolved).is_none());

        // A bare host is not a URL to rewrite.
        let a = args(json!({"host": "cdn.example"}));
        let r = check(Some(&a), listen(), Rule::Deny, &n).await;
        assert!(pin(Some(&a), &r.resolved).is_none());

        assert!(pin_requested(&["web__fetch".to_string()], "web__fetch"));
        assert!(pin_requested(&["web__*".to_string()], "web__fetch"));
        assert!(!pin_requested(&["web__fetch".to_string()], "files__read"));
    }

    #[tokio::test]
    async fn special_use_rein_probes_are_refused_via_dns_and_redirects() {
        let denied = [
            "fec0::1",
            "::ffff:0:7f00:1",
            "::ffff:0:a9fe:a9fe",
            "2001::7f00:1",
            "5f00::1",
            "192.0.0.192",
            "198.18.0.1",
            "192.88.99.1",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::1",
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
        ];
        for (i, probe) in denied.iter().enumerate() {
            let host = format!("rein-dns-{i}.example");
            let n = net(&[(host.as_str(), &[probe])], &[]);
            let a = args(json!({"url": format!("https://{host}/")}));
            let v = check(Some(&a), listen(), Rule::Deny, &n).await.verdicts;
            assert!(
                v.iter().any(|(rule, _)| *rule == Rule::Deny),
                "DNS answer {probe} must be denied, got {v:?}"
            );
        }

        for (host, control) in [
            ("rein-ok-v4.example", "8.8.8.8"),
            ("rein-ok-v6.example", "2606:4700:4700::1111"),
        ] {
            let n = net(&[(host, &[control])], &[]);
            let a = args(json!({"url": format!("https://{host}/")}));
            let v = check(Some(&a), listen(), Rule::Deny, &n).await.verdicts;
            assert!(
                v.is_empty(),
                "public DNS control {control} must pass, got {v:?}"
            );
        }

        let n = net(
            &[("ok.example", &["93.184.216.34"])],
            &[
                ("https://ok.example/to-fec0", "https://[fec0::1]/"),
                (
                    "https://ok.example/to-siit",
                    "https://[::ffff:0:a9fe:a9fe]/",
                ),
                ("https://ok.example/to-teredo", "https://[2001::7f00:1]/"),
                ("https://ok.example/to-srv6", "https://[5f00::1]/"),
                ("https://ok.example/to-doc", "https://[3fff::1]/"),
                (
                    "https://ok.example/to-public",
                    "https://[2606:4700:4700::1111]/",
                ),
            ],
        );
        for (start, want_denied) in [
            ("https://ok.example/to-fec0", true),
            ("https://ok.example/to-siit", true),
            ("https://ok.example/to-teredo", true),
            ("https://ok.example/to-srv6", true),
            ("https://ok.example/to-doc", true),
            ("https://ok.example/to-public", false),
        ] {
            let a = args(json!({"url": start}));
            let v = check(Some(&a), listen(), Rule::Deny, &n).await.verdicts;
            if want_denied {
                assert!(
                    v.iter().any(|(rule, _)| *rule == Rule::Deny),
                    "redirect {start} must be denied, got {v:?}"
                );
            } else {
                assert!(v.is_empty(), "public redirect {start} must pass, got {v:?}");
            }
        }
    }
}
