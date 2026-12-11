use super::*;
use crate::awg_config::sync_firewall_zone;
use crate::catalog;
use crate::keys::KeyPool;
use crate::manifests::{check_spec_plugins_signed, host_arch};
use crate::rtnetlink::{self, Rtnetlink, TunnelRouteIds};
use hiawan_core::dns_cache::ROUTE_ID_AWG;

impl PluginSupervisor {
    /// Загрузить подписанный каталог и сверить все плагины спеки до запуска.
    /// При выключенной опции состояние каталога очищается, чтобы не оставался
    /// устаревший доверенный список от предыдущего apply.
    fn verify_index_for(
        &mut self,
        desired: &[String],
        awg: bool,
        cfg: &SupervisorConfig,
    ) -> Result<(), String> {
        if !cfg.require_index_signatures || (desired.is_empty() && !awg) {
            self.signed_index = None;
            return Ok(());
        }
        let pool = match KeyPool::plugins() {
            Ok(pool) => pool,
            Err(e) => return Err(format!("ключи: {e}")),
        };
        let index = catalog::load_signed_index_in(
            Path::new(&cfg.index_path),
            Path::new(&cfg.index_sig_path),
            0,
            &pool,
        )
        .map_err(|e| {
            self.signature_failures = self.signature_failures.saturating_add(1);
            format!("index.json: {e}")
        })?;
        for name in desired
            .iter()
            .map(String::as_str)
            .chain(awg.then_some("awg"))
        {
            if let Err(e) = catalog::check_plugin_in(
                &index,
                Path::new(&cfg.plugin_base_dir),
                name,
                host_arch(),
                cfg.require_manifests,
                &pool,
            ) {
                self.signature_failures = self.signature_failures.saturating_add(1);
                return Err(format!("index.json: плагин {name}: {e}"));
            }
        }
        self.signed_index = Some(index);
        Ok(())
    }

    /// Применить спеку из пути: parse+compile без мутации, затем diff/start/stop.
    /// `now_ms` — монотонное время для планирования backoff/таймаутов.
    pub fn apply_spec_path(
        &mut self,
        cfg: &SupervisorConfig,
        now_ms: u64,
        log: &mut dyn FnMut(&str),
    ) -> ApplyOutcome {
        let path = Path::new(&cfg.spec_path);
        if !path.exists() {
            log("спека отсутствует: холостой режим (плагины не запускаются)");
            return self.apply_prepared(cfg, None, now_ms, log);
        }
        match prepare_spec(path) {
            Ok(prepared) => self.apply_prepared(cfg, Some(prepared), now_ms, log),
            Err(e) => {
                let msg = e.to_string();
                log(&format!("apply: ошибка спеки: {msg}"));
                ApplyOutcome {
                    ok: false,
                    generation: self.generation,
                    degraded: self.status_degraded(),
                    message: msg,
                }
            }
        }
    }

    /// Применить уже подготовленный план (или пустое состояние).
    /// Ошибка парсинга/компиляции сюда не доходит — действующие плагины не трогаем.
    pub fn apply_prepared(
        &mut self,
        cfg: &SupervisorConfig,
        prepared: Option<PreparedPlan>,
        now_ms: u64,
        log: &mut dyn FnMut(&str),
    ) -> ApplyOutcome {
        let (desired_all, generation, dns_config, fptn_configs, box_configs, awg_config) =
            match prepared {
                Some(p) => (
                    p.plugin_names,
                    Some(p.generation),
                    p.dns_config,
                    p.fptn_configs,
                    p.box_configs,
                    p.awg_config,
                ),
                None => (Vec::new(), None, None, Vec::new(), Vec::new(), None),
            };
        // Спека не применяется, пока для всех её плагинов нет подходящего
        // манифеста: проверка id/provides.kinds/class/api/arch до spawn'ов.
        if let Err(e) = check_spec_plugins_signed(
            &desired_all,
            awg_config.is_some(),
            cfg.require_manifests,
            cfg.require_manifest_signatures,
            host_arch(),
        ) {
            log(&format!("apply: манифест плагина: {e}"));
            return ApplyOutcome {
                ok: false,
                generation: self.generation,
                degraded: self.status_degraded(),
                message: e,
            };
        }
        // Каталог проверяется до мутации состояния и до всех spawn/one-shot.
        if let Err(e) = self.verify_index_for(&desired_all, awg_config.is_some(), cfg) {
            log(&format!("apply: {e}"));
            return ApplyOutcome {
                ok: false,
                generation: self.generation,
                degraded: self.status_degraded(),
                message: e,
            };
        }
        let old_dns_config = self.last_dns_config.clone();
        self.last_dns_config = dns_config.clone();
        let dns_changed = old_dns_config != self.last_dns_config;
        self.last_fptn_configs = fptn_configs;
        self.last_box_configs = box_configs;
        self.box_runtime
            .configure(self.last_box_configs.first().cloned());
        self.fptn.configure(self.last_fptn_configs.first().cloned());
        // AWG — короткоживущий конфигуратор: 0600-файл + один spawn по изменению.
        // Он не попадает в `plugins`, поэтому не занимает слот и не получает backoff.
        let old_awg_config = self.last_awg_config.clone();
        self.last_awg_config = awg_config.clone();
        let actions = awg_actions(old_awg_config.as_ref(), awg_config.as_ref());
        if actions.is_empty() {
            if let Some(awg) = &awg_config {
                match prepare_awg_runtime_in(Path::new(PLUGIN_RUN_BASE), awg) {
                    Ok(()) => log("plugin awg: конфиг 0600 записан"),
                    Err(e) => log(&format!("plugin awg: config.json: {e}")),
                }
                // Интерфейс мог подняться до того, как зона появилась
                // (или её удалили вручную): повторяем идемпотентно на apply.
                sync_firewall_zone(&awg.iface, true, &mut |m| log(&format!("awg: fw4: {m}")));
            }
        } else {
            for action in &actions {
                let _ = run_bootstrap(
                    Path::new(PLUGIN_RUN_BASE),
                    action,
                    cfg,
                    &SystemOneShotExecutor,
                    log,
                );
                // AWG-интерфейс сам не настраивает ip rule/route: держим
                // таблицу 103 в синхроне с жизненным циклом конфигуратора.
                let (iface, up, has_v6) = match action {
                    AwgBootstrap::Up(c) => (
                        c.iface.clone(),
                        true,
                        c.address.iter().any(|a| a.contains(':')),
                    ),
                    AwgBootstrap::Down(i) => (
                        i.clone(),
                        false,
                        old_awg_config
                            .as_ref()
                            .is_some_and(|c| c.address.iter().any(|a| a.contains(':'))),
                    ),
                };
                if let Ok(mut rt) = Rtnetlink::open() {
                    let ids = TunnelRouteIds::new(ROUTE_ID_AWG);
                    if up {
                        if let Err(e) =
                            rtnetlink::apply_tunnel_routing(&mut rt, ids, &iface, has_v6)
                        {
                            log(&format!("awg: route apply: {e}"));
                        }
                    } else {
                        rtnetlink::cleanup_tunnel_routing(&mut rt, ids, Some(&iface), has_v6);
                    }
                }
                // fw4: без зоны LAN→awg0 режется policy drop, без masq
                // пир видит LAN source вместо адреса туннеля.
                sync_firewall_zone(&iface, up, &mut |m| log(&format!("awg: fw4: {m}")));
            }
            if matches!(actions.last(), Some(AwgBootstrap::Up(_))) {
                log("plugin awg: конфигуратор завершён, слот не занят");
            }
        }
        if !desired_all.iter().any(|n| n == "fptn") {
            self.fptn_cleanup_routes(log);
            self.fptn.client.close();
            self.fptn.sync_epoll(log);
        }
        if !desired_all.iter().any(|n| n == "box") {
            if let Some(rt) = self.rt.as_mut() {
                self.box_runtime.cleanup_routes(rt, log);
            }
            self.box_runtime.close_client();
            self.box_runtime.configure(None);
        }
        let (desired, rejected) = limit_plugins(&desired_all);
        for name in &rejected {
            log(&format!(
                "plugin {name}: отклонён (лимит резидентных плагинов)"
            ));
            self.plugins.insert(
                name.clone(),
                RuntimePlugin {
                    entry: PluginEntry {
                        name: name.clone(),
                        state: PluginState::Degraded {
                            failures: 0,
                            reason: "slot limit".to_string(),
                        },
                        generation: generation.unwrap_or(0),
                    },
                    pid: None,
                    failures: 0,
                    deadline_ms: None,
                    want_running: false,
                },
            );
        }

        let current: Vec<String> = self.plugins.keys().cloned().collect();
        let diff = diff_plugins(&current, &desired);
        for name in diff.stop {
            if rejected.iter().any(|r| r == &name) {
                continue;
            }
            self.request_stop(&name, now_ms, false, log);
            // Плагин, ушедший из плана, не нужен после остановки.
            if let Some(p) = self.plugins.get_mut(&name) {
                p.want_running = false;
            }
        }
        for name in &desired {
            enum Action {
                None,
                Start,
                RestartDnsd,
            }
            let action = {
                let entry = self
                    .plugins
                    .entry(name.clone())
                    .or_insert_with(|| RuntimePlugin::new(name.clone(), generation.unwrap_or(0)));
                entry.entry.generation = generation.unwrap_or(0);
                entry.want_running = true;
                match entry.entry.state {
                    PluginState::Running { .. } if name == "dnsd" && dns_changed => {
                        Action::RestartDnsd
                    }
                    PluginState::Running { .. }
                    | PluginState::Starting
                    | PluginState::Stopping { .. } => Action::None,
                    PluginState::Stopped
                    | PluginState::Backoff { .. }
                    | PluginState::Degraded { .. } => {
                        entry.failures = match entry.entry.state {
                            PluginState::Degraded { failures, .. } => failures,
                            PluginState::Backoff { failures } => failures,
                            _ => 0,
                        };
                        entry.deadline_ms = None;
                        entry.entry.state = PluginState::Stopped;
                        Action::Start
                    }
                }
            };
            match action {
                Action::RestartDnsd => {
                    log("plugin dnsd: конфиг DNS изменился, перезапуск");
                    self.request_stop(name, now_ms, true, log);
                }
                Action::Start => {
                    self.try_start(name, cfg, dns_config.as_ref(), now_ms, log);
                }
                Action::None => {}
            }
        }
        // Отклонённые по лимиту: фиксируем degraded и не запускаем.
        for name in &rejected {
            if let Some(p) = self.plugins.get_mut(name) {
                p.want_running = false;
                p.pid = None;
                p.deadline_ms = None;
                p.entry.state = PluginState::Degraded {
                    failures: p.failures,
                    reason: "slot limit".to_string(),
                };
                p.entry.generation = generation.unwrap_or(0);
            }
        }
        // Удалить записи плагинов, которые остановлены и больше не желаемы.
        self.plugins.retain(|_, p| {
            p.want_running || p.pid.is_some() || !matches!(p.entry.state, PluginState::Stopped)
        });
        self.generation = generation;
        self.degraded = self.status_degraded();
        let msg = if generation.is_none()
            && desired.is_empty()
            && current.is_empty()
            && rejected.is_empty()
        {
            "spec missing: idle".to_string()
        } else if self.degraded {
            "applied (degraded)".to_string()
        } else {
            "applied".to_string()
        };
        ApplyOutcome {
            ok: true,
            generation,
            degraded: self.degraded,
            message: msg,
        }
    }
}
