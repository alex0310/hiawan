//! Тесты политики маршрутизации (вынесены для лимита 500 строк).

use super::*;
use hiawan_core::dns_cache::IpAddr;
use std::path::PathBuf;

fn temp_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("hiawan-route-policy-{name}"));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn bang_entries_warn_and_are_not_added() {
    let dir = temp_dir("bang");
    fs::write(dir.join("list.txt"), "!excluded.com\nyoutube.com\n").unwrap();
    let spec = r#"{
          "version":2,"lan":{"devices":["br-lan"]},
          "lists":{"l":{"domains_file":"list.txt"}},
          "outputs":{"direct":{"kind":"direct"}},
          "rules":[{"name":"list-l","to":"l","out":"direct"}]
        }"#;
    let built = build_from_text(spec, &dir);
    assert!(built.warnings.iter().any(|w| w.contains("!excluded.com")));
    assert_eq!(
        built.policy.route_id_for("excluded.com"),
        built.policy.default_route_id()
    );
    assert_eq!(built.policy.route_id_for("youtube.com"), 0);
}

#[test]
fn parse_domains_skips_comments_and_blanks() {
    let got = parse_domains(" # comment\n\n  EXAMPLE.COM.  \nsub.example\n");
    assert_eq!(got, vec!["EXAMPLE.COM.", "sub.example"]);
}

#[test]
fn lists_map_to_fptn_route_and_all_to_default() {
    let dir = temp_dir("map");
    fs::write(dir.join("vpn.txt"), "ifconfig.me\n2ip.ru\n").unwrap();
    let spec = r#"{
          "version":2,
          "lan":{"devices":["br-lan"]},
          "lists":{"vpn":{"domains_file":"vpn.txt"}},
          "outputs":{
            "direct":{"kind":"direct"},
            "fptn":{"kind":"plugin","plugin":"fptn","access_token":"x"}
          },
          "plugins":{"allow":["fptn"]},
          "rules":[
            {"name":"vpn","out":"fptn","to":["vpn"]},
            {"name":"all","out":"direct","to":["all"]}
          ]
        }"#;
    let out = build_from_text(spec, &dir);
    assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    assert_eq!(out.policy.default_route_id(), 0);
    assert_eq!(out.policy.route_id_for("ifconfig.me"), 2);
    assert_eq!(out.policy.route_id_for("www.2ip.ru"), 2);
    assert_eq!(out.policy.route_id_for("unknown.example"), 0);
    assert_eq!(out.policy.len(), 2);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn split_include_adds_domains_to_fptn_route() {
    let dir = temp_dir("split-include");
    fs::write(dir.join("split.txt"), "# comment\nsplit.example\n").unwrap();
    let spec = r#"{
          "version":2,
          "lan":{"devices":["br-lan"]},
          "outputs":{
            "direct":{"kind":"direct"},
            "fptn":{"kind":"plugin","plugin":"fptn","access_token":"x",
              "enable_split_tunnel":true,"split_tunnel_mode":"include",
              "split_tunnel_domains_file":"split.txt"}
          },
          "plugins":{"allow":["fptn"]},
          "rules":[{"name":"all","out":"direct","to":["all"]}]
        }"#;
    let out = build_from_text(spec, &dir);
    assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    assert_eq!(out.policy.default_route_id(), 0);
    assert_eq!(out.policy.route_id_for("www.split.example"), 2);
    assert_eq!(out.policy.route_id_for("unknown.example"), 0);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn split_exclude_makes_tunnel_default_and_domains_direct() {
    let dir = temp_dir("split-exclude");
    fs::write(dir.join("split.txt"), "split.example\n").unwrap();
    let spec = r#"{
          "version":2,
          "lan":{"devices":["br-lan"]},
          "lists":{"vpn":{"domains_file":"split.txt"}},
          "outputs":{
            "direct":{"kind":"direct"},
            "fptn":{"kind":"plugin","plugin":"fptn","access_token":"x",
              "enable_split_tunnel":true,"split_tunnel_mode":"exclude",
              "split_tunnel_domains_file":"split.txt"}
          },
          "plugins":{"allow":["fptn"]},
          "rules":[
            {"name":"vpn","out":"fptn","to":["vpn"]},
            {"name":"all","out":"direct","to":["all"]}
          ]
        }"#;
    let out = build_from_text(spec, &dir);
    assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    assert_eq!(out.policy.default_route_id(), 2);
    assert_eq!(out.policy.route_id_for("split.example"), 0);
    assert_eq!(out.policy.route_id_for("www.split.example"), 0);
    assert_eq!(out.policy.route_id_for("unknown.example"), 2);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn empty_exclude_list_keeps_direct_default() {
    let dir = temp_dir("split-empty");
    fs::write(dir.join("split.txt"), "# only a comment\n").unwrap();
    let spec = r#"{
          "version":2,
          "lan":{"devices":["br-lan"]},
          "outputs":{
            "direct":{"kind":"direct"},
            "fptn":{"kind":"plugin","plugin":"fptn","access_token":"x",
              "enable_split_tunnel":true,"split_tunnel_mode":"exclude",
              "split_tunnel_domains_file":"split.txt"}
          },
          "plugins":{"allow":["fptn"]},
          "rules":[{"name":"all","out":"direct","to":["all"]}]
        }"#;
    let out = build_from_text(spec, &dir);
    assert_eq!(out.warnings.len(), 1);
    assert!(out.warnings[0].contains("пустой список доменов"));
    assert_eq!(out.policy.default_route_id(), 0);
    assert_eq!(out.policy.route_id_for("unknown.example"), 0);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn split_network_exceptions_and_invalid_cidr() {
    let dir = temp_dir("split-nets");
    fs::write(dir.join("split.txt"), "split.example\n").unwrap();
    let spec = r#"{
          "version":2,
          "lan":{"devices":["br-lan"]},
          "outputs":{
            "direct":{"kind":"direct"},
            "fptn":{"kind":"plugin","plugin":"fptn","access_token":"x",
              "enable_split_tunnel":true,"split_tunnel_mode":"include",
              "split_tunnel_domains_file":"split.txt",
              "exclude_tunnel_networks":["10.0.0.0/8","2001:db8::/32","bad-cidr"]}
          },
          "plugins":{"allow":["fptn"]},
          "rules":[{"name":"all","out":"direct","to":["all"]}]
        }"#;
    let out = build_from_text(spec, &dir);
    assert_eq!(out.warnings.len(), 1);
    assert!(out.warnings[0].contains("bad-cidr"), "{:?}", out.warnings);
    assert_eq!(
        out.policy.route_id_for_addr(&IpAddr::V4([10, 1, 2, 3])),
        Some(0)
    );
    let mut v6 = [0u8; 16];
    v6[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    assert_eq!(out.policy.route_id_for_addr(&IpAddr::V6(v6)), Some(0));
    assert_eq!(
        out.policy.route_id_for_addr(&IpAddr::V4([11, 1, 2, 3])),
        None
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn missing_domain_file_is_a_warning_not_a_failure() {
    let dir = temp_dir("missing");
    let spec = r#"{
          "version":2,
          "lan":{"devices":["br-lan"]},
          "lists":{"vpn":{"domains_file":"nope.txt"}},
          "outputs":{"direct":{"kind":"direct"},
            "fptn":{"kind":"plugin","plugin":"fptn","access_token":"x"}},
          "plugins":{"allow":["fptn"]},
          "rules":[{"name":"vpn","out":"fptn","to":["vpn"]}]
        }"#;
    let out = build_from_text(spec, &dir);
    assert_eq!(out.warnings.len(), 1);
    assert!(out.policy.is_empty());
    assert_eq!(out.policy.default_route_id(), ROUTE_ID_WARP);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn build_from_spec_reads_file_and_reports_missing_file() {
    let dir = temp_dir("from-file");
    let path = dir.join("spec.json");
    fs::write(
        &path,
        r#"{
          "version":2,"lan":{"devices":["br-lan"]},
          "outputs":{"direct":{"kind":"direct"}},
          "rules":[{"name":"all","out":"direct","to":["all"]}]
        }"#,
    )
    .unwrap();
    let out = build_from_spec(&path);
    assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    assert_eq!(out.policy.default_route_id(), 0);

    let missing = build_from_spec(&dir.join("missing.json"));
    assert_eq!(missing.policy.default_route_id(), ROUTE_ID_WARP);
    assert_eq!(missing.warnings.len(), 1);
    assert!(missing.warnings[0].contains("не удалось прочитать спеку"));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn bad_spec_text_keeps_default_policy() {
    let out = build_from_text("not json", Path::new("/tmp"));
    assert_eq!(out.policy.default_route_id(), ROUTE_ID_WARP);
    assert_eq!(out.warnings.len(), 1);
}

#[test]
fn external_desync_marks_are_applied_to_direct_list_rules() {
    let spec = r#"{
            "version":2,
            "lan":{"devices":["br-lan"]},
            "outputs":{"direct":{"kind":"direct"}},
            "lists":{"youtube":{"domains_file":"lists/youtube.txt"}},
            "rules":[
                {"name":"all","to":"all","out":"direct"},
                {"name":"list-youtube","to":"youtube","out":"direct"}
            ],
            "external":{"desync_marks":["0x40000000"]}
        }"#;
    let dir = std::env::temp_dir().join(format!("hiawan-desync-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(dir.join("lists"));
    std::fs::write(dir.join("lists/youtube.txt"), "youtube.com\n").unwrap();
    let res = build_from_text(spec, &dir);
    let policy = res.policy;
    assert_eq!(policy.desync_for("youtube.com"), Some(0x4000_0000));
    assert_eq!(policy.route_id_for("youtube.com"), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(test)]
mod masque_tests {
    use super::*;

    #[test]
    fn interface_masque_output_maps_to_warp_route() {
        let dir = temp_dir("masque");
        fs::write(dir.join("list.txt"), "adguard-vpn.com\nexample.org\n").unwrap();
        let spec = r#"{
          "version":2,"lan":{"devices":["br-lan"]},
          "lists":{"l":{"domains_file":"list.txt"}},
          "outputs":{
            "direct":{"kind":"direct"},
            "masque":{"kind":"interface","device":"hiawan-masque0","on_fail":"direct"}
          },
          "rules":[
            {"name":"list-l","to":"l","out":"masque"},
            {"name":"all","out":"direct"}
          ]
        }"#;
        let built = build_from_text(spec, &dir);
        assert_eq!(built.policy.route_id_for("adguard-vpn.com"), ROUTE_ID_WARP);
        assert_eq!(built.policy.default_route_id(), 0);
        assert!(built
            .policy
            .domains()
            .iter()
            .any(|(d, id)| *d == "example.org" && *id == ROUTE_ID_WARP));
    }
}

#[cfg(test)]
mod awg_tests {
    use super::*;

    #[test]
    fn awg_output_maps_to_route_3() {
        let spec = r#"{
          "version":2,"lan":{"devices":["br-lan"]},
          "lists":{"l":{"domains_file":"list.txt"}},
          "outputs":{
            "direct":{"kind":"direct"},
            "awg0":{"kind":"plugin","plugin":"awg","driver":"amneziawg","iface":"awg0","private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","peer_public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","endpoint":"1.2.3.4:51820","mtu":1280,"address":["172.16.0.2/32"],"allowed_ips":["0.0.0.0/0"],"dns":["1.1.1.1"]}
          },
          "rules":[{"name":"list-l","to":"l","out":"awg0"},{"name":"all","out":"direct"}]
        }"#;
        let dir = std::env::temp_dir().join("hiawan-route-policy-awg");
        let _ = fs::create_dir_all(&dir);
        fs::write(dir.join("list.txt"), "github.com\n").unwrap();
        let built = build_from_text(spec, &dir);
        assert!(built.warnings.is_empty(), "{:?}", built.warnings);
        assert_eq!(built.policy.default_route_id(), 0);
        assert_eq!(built.policy.route_id_for("github.com"), ROUTE_ID_AWG);
        assert_eq!(hiawan_core::mark::table_for_route(ROUTE_ID_AWG), Some(103));
    }
}

#[test]
fn first_matching_rule_wins_over_later_fptn_list() {
    let dir = temp_dir("first-match");
    fs::write(dir.join("auto.txt"), "youtube.com\n").unwrap();
    fs::write(dir.join("inside.txt"), "youtube.com\n").unwrap();
    let spec = r#"{
          "version":2,"lan":{"devices":["br-list"]},
          "lists":{"auto":{"domains_file":"auto.txt"},"inside":{"domains_file":"inside.txt"}},
          "outputs":{"direct":{"kind":"direct"},
            "fptn":{"kind":"plugin","plugin":"fptn","access_token":"x"}},
          "external":{"desync_marks":["0x40000000"]},
          "plugins":{"allow":["fptn"]},
          "rules":[
            {"name":"list-auto","out":"direct","to":"auto"},
            {"name":"list-inside","out":"fptn","to":"inside"},
            {"name":"all","out":"direct","to":"all"}
          ]
        }"#;
    let out = build_from_text(spec, &dir);
    assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    assert_eq!(out.policy.route_id_for("youtube.com"), 0);
    assert_eq!(out.policy.desync_for("youtube.com"), Some(0x4000_0000));
    let _ = fs::remove_dir_all(dir);
}
