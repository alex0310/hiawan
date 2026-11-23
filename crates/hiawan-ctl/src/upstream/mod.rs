//! Upstream URI parsing, resolve, probe and spec.json patching.

pub mod parse;
pub mod probe;
pub mod resolve;
pub mod spec;
pub mod uci;

use parse::{ParseOptions, UpstreamSpec};
use resolve::FamilyFilter;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

/// Pure seams used by unit tests: no DNS or TCP traffic is performed there.
type ResolveFn = fn(&str, u16, Option<IpAddr>, FamilyFilter) -> Result<Vec<IpAddr>, String>;
type ProbeFn = fn(&UpstreamSpec, IpAddr, Duration) -> Result<probe::ProbeOk, probe::ProbeErr>;

#[derive(Debug, Clone, Default)]
pub struct AddOptions {
    pub bootstrap: Option<String>,
    pub sni: Option<String>,
    pub ipv4_only: bool,
    pub ipv6_only: bool,
    pub detour: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RefreshOptions {
    pub bootstrap: Option<String>,
    pub ipv4_only: bool,
    pub ipv6_only: bool,
}

fn family_filter(ipv4_only: bool, ipv6_only: bool) -> Result<FamilyFilter, String> {
    if ipv4_only && ipv6_only {
        return Err("нельзя одновременно --ipv4-only и --ipv6-only".into());
    }
    if ipv4_only {
        Ok(FamilyFilter::Ipv4Only)
    } else if ipv6_only {
        Ok(FamilyFilter::Ipv6Only)
    } else {
        Ok(FamilyFilter::Any)
    }
}

fn parse_bootstrap(bootstrap: Option<&str>) -> Result<Option<IpAddr>, String> {
    match bootstrap {
        None => Ok(None),
        Some(s) => s
            .parse::<IpAddr>()
            .map(Some)
            .map_err(|_| format!("некорректный --bootstrap IP: {s}")),
    }
}

pub fn add_to_spec(spec_path: &Path, uri: &str, opts: &AddOptions) -> Result<Value, String> {
    add_to_spec_with(
        spec_path,
        uri,
        opts,
        resolve::resolve_host,
        probe::probe_candidate,
    )
}

fn add_to_spec_with(
    spec_path: &Path,
    uri: &str,
    opts: &AddOptions,
    resolve: ResolveFn,
    probe: ProbeFn,
) -> Result<Value, String> {
    let filter = family_filter(opts.ipv4_only, opts.ipv6_only)?;
    let bootstrap = parse_bootstrap(opts.bootstrap.as_deref())?;
    let popts = ParseOptions {
        sni_override: opts.sni.clone(),
        detour: opts.detour.clone(),
    };
    let spec_t = parse::parse_uri(uri, &popts)?;
    let candidates = resolve_candidates(&spec_t, bootstrap, filter, resolve)?;
    let (working, errors) = probe_candidates(&spec_t, &candidates, probe);
    if working.is_empty() {
        return Err(render_probe_failure(&spec_t, &errors));
    }
    let specs = specs_from_working(&spec_t, &working);
    let mut root = spec::load_or_init_spec(spec_path)?;
    let (added, changed) = if spec_t.origin_url.is_some() {
        let origin = spec_t.origin_url.clone().unwrap();
        let changed = spec::replace_origin_servers(&mut root, &origin, &specs)?;
        if changed {
            spec::save_spec_atomic(spec_path, &root)?;
        }
        let added = specs.iter().map(|s| s.to_json()).collect::<Vec<_>>();
        (added, changed)
    } else {
        let added = spec::append_servers(&mut root, &specs)?;
        spec::save_spec_atomic(spec_path, &root)?;
        (added, true)
    };
    Ok(json!({
        "ok": true,
        "changed": changed,
        "added": added,
        "probe_errors": errors.iter().map(|e| json!({"ip": e.ip.to_string(), "stage": e.stage, "detail": e.detail})).collect::<Vec<_>>()
    }))
}

fn parse_candidate_ip(address: &str) -> Result<IpAddr, String> {
    address.parse().map_err(|_| "некорректный IP".to_string())
}

fn resolve_candidates(
    spec: &UpstreamSpec,
    bootstrap: Option<IpAddr>,
    filter: FamilyFilter,
    resolve: ResolveFn,
) -> Result<Vec<IpAddr>, String> {
    if spec.is_ip() {
        let ip = parse_candidate_ip(&spec.address)?;
        if !filter.allows(ip) {
            return Err(format!("адрес {ip} отфильтрован"));
        }
        return Ok(vec![ip]);
    }
    resolve(&spec.address, spec.port, bootstrap, filter)
}

fn probe_candidates(
    spec: &UpstreamSpec,
    candidates: &[IpAddr],
    probe: ProbeFn,
) -> (Vec<probe::ProbeOk>, Vec<probe::ProbeErr>) {
    let timeout = Duration::from_secs(3);
    let mut ok = Vec::new();
    let mut err = Vec::new();
    for ip in candidates {
        match probe(spec, *ip, timeout) {
            Ok(v) => ok.push(v),
            Err(e) => err.push(e),
        }
    }
    ok.sort_by_key(|v| v.rtt_ms);
    (ok, err)
}

fn specs_from_working(template: &UpstreamSpec, working: &[probe::ProbeOk]) -> Vec<UpstreamSpec> {
    working
        .iter()
        .map(|w| UpstreamSpec {
            protocol: template.protocol.clone(),
            address: w.ip.to_string(),
            port: template.port,
            sni: template.sni.clone(),
            path: template.path.clone(),
            detour: template.detour.clone(),
            origin_url: template.origin_url.clone(),
        })
        .collect()
}

fn render_probe_failure(spec: &UpstreamSpec, errors: &[probe::ProbeErr]) -> String {
    let mut msg = format!(
        "ни один кандидат для {} не прошёл проверку:",
        spec.hostname()
    );
    for e in errors {
        msg.push_str(&format!("\n  - {} [{}]: {}", e.ip, e.stage, e.detail));
    }
    if errors.is_empty() {
        msg.push_str("\n  - нет кандидатов");
    }
    msg
}

pub fn refresh_spec(spec_path: &Path, opts: &RefreshOptions) -> Result<Value, String> {
    refresh_spec_with(
        spec_path,
        opts,
        resolve::resolve_host,
        probe::probe_candidate,
    )
}

fn refresh_spec_with(
    spec_path: &Path,
    opts: &RefreshOptions,
    resolve: ResolveFn,
    probe: ProbeFn,
) -> Result<Value, String> {
    let filter = family_filter(opts.ipv4_only, opts.ipv6_only)?;
    let bootstrap = parse_bootstrap(opts.bootstrap.as_deref())?;
    let mut root = spec::load_spec(spec_path)?;
    let urls = spec::origin_urls(&root);
    let mut changed_any = false;
    let mut results = Vec::new();
    for url in urls {
        let popts = ParseOptions {
            sni_override: None,
            detour: None,
        };
        let spec_t = match parse::parse_uri(&url, &popts) {
            Ok(s) => s,
            Err(e) => {
                results.push(json!({"origin_url": url, "ok": false, "error": e}));
                continue;
            }
        };
        // Preserve detour from existing entries? Look up first matching entry
        let detour = find_detour(&root, &url);
        let mut spec_t = spec_t;
        spec_t.detour = detour;
        let candidates = match resolve_candidates(&spec_t, bootstrap, filter, resolve) {
            Ok(c) => c,
            Err(e) => {
                results.push(json!({"origin_url": url, "ok": false, "error": e}));
                continue;
            }
        };
        let (working, errors) = probe_candidates(&spec_t, &candidates, probe);
        if working.is_empty() {
            results.push(json!({"origin_url": url, "ok": false, "error": render_probe_failure(&spec_t, &errors)}));
            continue;
        }
        let specs = specs_from_working(&spec_t, &working);
        let changed = spec::replace_origin_servers(&mut root, &url, &specs)?;
        changed_any |= changed;
        results.push(json!({"origin_url": url, "ok": true, "changed": changed, "ips": working.iter().map(|w| w.ip.to_string()).collect::<Vec<_>>()}));
    }
    if changed_any {
        spec::save_spec_atomic(spec_path, &root)?;
    }
    Ok(json!({"ok": true, "changed": changed_any, "results": results}))
}

fn find_detour(root: &Value, origin_url: &str) -> Option<String> {
    let servers = root.get("dns")?.get("servers")?.as_array()?;
    for s in servers {
        if s.get("origin_url").and_then(|v| v.as_str()) == Some(origin_url) {
            if let Some(d) = s.get("detour").and_then(|v| v.as_str()) {
                return Some(d.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod injected_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("hiawan-ctl-up-{name}-{nanos}.json"))
    }

    #[test]
    fn family_and_bootstrap_parse() {
        assert!(family_filter(true, true).is_err());
        assert_eq!(family_filter(true, false).unwrap(), FamilyFilter::Ipv4Only);
        assert_eq!(family_filter(false, true).unwrap(), FamilyFilter::Ipv6Only);
        assert_eq!(family_filter(false, false).unwrap(), FamilyFilter::Any);
        assert!(parse_bootstrap(Some("bad")).is_err());
        assert_eq!(
            parse_bootstrap(Some("1.1.1.1")).unwrap(),
            Some("1.1.1.1".parse().unwrap())
        );
    }

    #[test]
    fn resolve_candidates_ip_and_filter() {
        let spec =
            parse::parse_uri("https://1.1.1.1/dns-query#cf", &ParseOptions::default()).unwrap();
        let ips =
            resolve_candidates(&spec, None, FamilyFilter::Any, resolve::resolve_host).unwrap();
        assert_eq!(ips, vec!["1.1.1.1".parse::<IpAddr>().unwrap()]);
        let err = resolve_candidates(&spec, None, FamilyFilter::Ipv6Only, resolve::resolve_host)
            .unwrap_err();
        assert!(err.contains("отфильтрован"));
    }

    #[test]
    fn specs_from_working_preserves_meta() {
        let spec =
            parse::parse_uri("https://dns-ai.ru/dns-query", &ParseOptions::default()).unwrap();
        let working = vec![probe::ProbeOk {
            ip: "1.2.3.4".parse().unwrap(),
            rtt_ms: 10,
        }];
        let out = specs_from_working(&spec, &working);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].address, "1.2.3.4");
        assert_eq!(out[0].sni.as_deref(), Some("dns-ai.ru"));
        assert_eq!(
            out[0].origin_url.as_deref(),
            Some("https://dns-ai.ru/dns-query")
        );
    }

    #[test]
    fn add_to_spec_refuses_on_probe_failure() {
        let p = tmp("fail");
        fs::write(&p, r#"{"version":2,"rules":[]}"#).unwrap();
        let opts = AddOptions::default();
        // localhost port 9 (discard) should fail TLS/connect quickly
        let err = add_to_spec(&p, "https://127.0.0.1:9/dns-query#localhost", &opts).unwrap_err();
        assert!(err.contains("не прошёл проверку"));
        let root: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        assert!(
            root.get("dns").is_none(),
            "spec must not be modified on probe failure"
        );
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn refresh_keeps_spec_on_failure() {
        let p = tmp("refresh-fail");
        fs::write(&p, r#"{"version":2,"dns":{"fakeip":"198.18.0.0/15","servers":[{"protocol":"doh","address":"127.0.0.1","port":9,"sni":"localhost","path":"/dns-query","origin_url":"https://localhost/dns-query"}],"cache":true}}"#).unwrap();
        let opts = RefreshOptions::default();
        let res = refresh_spec(&p, &opts).unwrap();
        assert_eq!(res["ok"], true);
        assert_eq!(res["changed"], false);
        let root: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        let servers = root["dns"]["servers"].as_array().unwrap();
        assert_eq!(servers[0]["address"], "127.0.0.1");
        let _ = fs::remove_file(&p);
    }
}
