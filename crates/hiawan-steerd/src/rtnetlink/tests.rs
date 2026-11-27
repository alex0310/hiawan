use super::*;
use hiawan_core::rules::{IpRuleSpec, RouteFamily, RouteSpec};

fn hdr(buf: &[u8]) -> NlMsgHdr {
    unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const NlMsgHdr) }
}

#[test]
fn tunnel_route_ids_match_fptn_derivation() {
    let ids = TunnelRouteIds::new(3);
    assert_eq!(ids.route_id, 3);
    assert_eq!(ids.table, 103);
    assert_eq!(ids.priority, 5103);
}

#[test]
fn build_rule_msg_v4_add_flags_and_attrs() {
    let rule = IpRuleSpec::new(1, 101, 5101);
    let buf = build_rule_msg(&rule, RouteFamily::V4, true, 7);
    let h = hdr(&buf);
    assert_eq!(h.nlmsg_type, RTM_NEWRULE);
    assert_eq!(h.nlmsg_seq, 7);
    assert_ne!(h.nlmsg_flags & NLM_F_REQUEST, 0);
    assert_ne!(h.nlmsg_flags & NLM_F_ACK, 0);
    assert_ne!(h.nlmsg_flags & NLM_F_CREATE, 0);
    assert_ne!(h.nlmsg_flags & NLM_F_EXCL, 0);
    let msg: FibRuleHdr = unsafe {
        std::ptr::read_unaligned(buf.as_ptr().add(mem::size_of::<NlMsgHdr>()) as *const FibRuleHdr)
    };
    assert_eq!(msg.family, libc::AF_INET as u8);
    assert_eq!(msg.table, 101);
    assert_eq!(msg.action, FR_ACT_TO_TBL);
    // attrs should contain priority, fwmark, fwmask, table? table<=255 so in header
    assert!(buf.windows(4).any(|w| w == 5101u32.to_ne_bytes()));
    assert!(buf.windows(4).any(|w| w == 0x0001_0000u32.to_ne_bytes()));
    assert!(buf.windows(4).any(|w| w == 0x00FF_0000u32.to_ne_bytes()));
}

#[test]
fn build_rule_msg_v6_del_has_no_create() {
    let rule = IpRuleSpec::new(2, 102, 5102);
    let buf = build_rule_msg(&rule, RouteFamily::V6, false, 9);
    let h = hdr(&buf);
    assert_eq!(h.nlmsg_type, RTM_DELRULE);
    assert_eq!(h.nlmsg_flags & NLM_F_CREATE, 0);
    assert_eq!(h.nlmsg_flags & NLM_F_EXCL, 0);
    let msg: FibRuleHdr = unsafe {
        std::ptr::read_unaligned(buf.as_ptr().add(mem::size_of::<NlMsgHdr>()) as *const FibRuleHdr)
    };
    assert_eq!(msg.family, libc::AF_INET6 as u8);
}

#[test]
fn build_rule_msg_big_table_uses_rta_table() {
    let rule = IpRuleSpec::new(1, 300, 5101);
    let buf = build_rule_msg(&rule, RouteFamily::V4, true, 1);
    let msg: FibRuleHdr = unsafe {
        std::ptr::read_unaligned(buf.as_ptr().add(mem::size_of::<NlMsgHdr>()) as *const FibRuleHdr)
    };
    assert_eq!(msg.table, 0);
    assert!(buf.windows(4).any(|w| w == 300u32.to_ne_bytes()));
}

#[test]
fn build_route_msg_v4_default() {
    let route = RouteSpec::default_v4(101, "tun-fptn0");
    let buf = build_route_msg(&route, 7, true, 3).unwrap();
    let h = hdr(&buf);
    assert_eq!(h.nlmsg_type, RTM_NEWROUTE);
    assert_ne!(h.nlmsg_flags & NLM_F_CREATE, 0);
    assert_ne!(h.nlmsg_flags & NLM_F_REPLACE, 0);
    let msg: RtMsg = unsafe {
        std::ptr::read_unaligned(buf.as_ptr().add(mem::size_of::<NlMsgHdr>()) as *const RtMsg)
    };
    assert_eq!(msg.rtm_family, libc::AF_INET as u8);
    assert_eq!(msg.rtm_dst_len, 0);
    assert_eq!(msg.rtm_table, 101);
    assert!(buf.windows(4).any(|w| w == 7u32.to_ne_bytes())); // OIF
}

#[test]
fn build_route_msg_v6_default_del() {
    let route = RouteSpec::default_v6(102, "tun-fptn0");
    let buf = build_route_msg(&route, 9, false, 4).unwrap();
    let h = hdr(&buf);
    assert_eq!(h.nlmsg_type, RTM_DELROUTE);
    assert_eq!(h.nlmsg_flags & NLM_F_CREATE, 0);
    let msg: RtMsg = unsafe {
        std::ptr::read_unaligned(buf.as_ptr().add(mem::size_of::<NlMsgHdr>()) as *const RtMsg)
    };
    assert_eq!(msg.rtm_family, libc::AF_INET6 as u8);
    assert_eq!(msg.rtm_dst_len, 0);
}

#[test]
fn parse_ipv4_and_v6() {
    assert_eq!(parse_ipv4("0.0.0.0/0").unwrap(), (0, [0, 0, 0, 0]));
    assert_eq!(parse_ipv4("10.0.0.1/32").unwrap(), (32, [10, 0, 0, 1]));
    assert!(parse_ipv4("bad").is_err());
    let (p, b) = parse_ipv6("::/0").unwrap();
    assert_eq!(p, 0);
    assert_eq!(b, [0u8; 16]);
    let (p, b) = parse_ipv6("2001:db8::1/64").unwrap();
    assert_eq!(p, 64);
    assert_eq!(b[0], 0x20);
    assert_eq!(b[1], 0x01);
    assert_eq!(b[15], 0x01);
    assert!(parse_ipv6("gggg::1/64").is_err());
}

#[test]
fn if_nametoindex_bad_name() {
    let err = if_nametoindex("definitely-no-such-iface-xyz").unwrap_err();
    assert!(matches!(err, RtError::Io(_) | RtError::BadName));
}

fn fptn_cfg() -> crate::plugins::FptnPluginConfig {
    crate::plugins::FptnPluginConfig {
        output_name: "f".into(),
        keepalive_idle: None,
        access_token: String::new(),
        vpn_dns: Vec::new(),
        route_id: 1,
        sni: String::new(),
        preferred_server: String::new(),
        connection_strategy: String::new(),
        tunnel_lifetime: String::new(),
        enable_split_tunnel: false,
        split_tunnel_mode: String::new(),
        split_tunnel_domains_file: String::new(),
        exclude_tunnel_networks: Vec::new(),
    }
}

#[test]
fn client_fd_seq_and_rule_route_ack_paths() {
    let mut rt = test_pair();
    assert!(rt.fd() >= 0);
    assert_eq!(rt.next_seq(), 1);
    assert_eq!(rt.next_seq(), 2);
    let rule = IpRuleSpec::new(1, 101, 5101);
    rt.apply_rule(&rule, RouteFamily::V4).unwrap();
    rt.del_rule(&rule, RouteFamily::V4).unwrap();
    let route = RouteSpec::default_v4(101, "lo");
    rt.apply_route(&route).unwrap();
    rt.del_route(&route).unwrap();
    let route6 = RouteSpec::default_v6(102, "lo");
    rt.apply_route(&route6).unwrap();
    rt.del_route(&route6).unwrap();
}

#[test]
fn fptn_routing_apply_and_cleanup_on_test_pair() {
    let cfg = fptn_cfg();
    let mut rt = test_pair();
    apply_fptn_routing(&mut rt, &cfg, "lo", true).unwrap();
    cleanup_fptn_routing(&mut rt, &cfg, Some("lo"), true);
    cleanup_fptn_routing(&mut rt, &cfg, None, false);
}

#[test]
fn rterror_display() {
    assert!(!RtError::BadName.to_string().is_empty());
    assert!(!RtError::BadAddr.to_string().is_empty());
    assert!(!RtError::Overflow.to_string().is_empty());
    assert!(!RtError::Io("x".into()).to_string().is_empty());
    assert!(!RtError::Ack {
        code: -1,
        msg: "x".into()
    }
    .to_string()
    .is_empty());
}
