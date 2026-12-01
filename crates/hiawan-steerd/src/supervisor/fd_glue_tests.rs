//! Тесты glue-методов супервизора для fd плагинов.

use super::*;

#[test]
fn fd_glue_covers_fallback_without_rtnetlink() {
    let _ = take_log();
    let mut sup = PluginSupervisor::new();
    sup.fptn.configure(Some(FptnPluginConfig {
        output_name: "f".into(),
        keepalive_idle: None,
        access_token: "tok".into(),
        vpn_dns: Vec::new(),
        route_id: 1,
        sni: "google.com".into(),
        preferred_server: String::new(),
        connection_strategy: String::new(),
        bypass_method: String::new(),
        tunnel_lifetime: String::new(),
        enable_split_tunnel: false,
        split_tunnel_mode: String::new(),
        split_tunnel_domains_file: String::new(),
        exclude_tunnel_networks: Vec::new(),
    }));
    sup.box_runtime
        .configure(Some(crate::plugins::BoxPluginConfig {
            output_name: "b".into(),
            profile_json: "{}".into(),
            route_id: 2,
        }));
    sup.set_epfd(-1);
    assert!(sup.fptn_fd().is_none());
    assert!(sup.box_fd().is_none());

    sup.handle_fptn_fd(1000, &mut log);
    sup.handle_box_fd(&mut log);
    sup.tick_fptn(1000, &mut log);
    sup.fptn_cleanup_routes(&mut log);
    sup.fptn_on_stopping(&mut log);
    sup.fptn_on_crash(1000, &mut log);
    let _ = take_log();
}
