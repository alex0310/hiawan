use super::*;

impl PluginSupervisor {
    pub fn set_epfd(&mut self, epfd: i32) {
        self.fptn.set_epfd(epfd);
        self.box_runtime.set_epfd(epfd);
    }

    /// Обработать событие epoll на fd fptn-клиента.
    pub fn handle_fptn_fd(&mut self, now_ms: u64, log: &mut dyn FnMut(&str)) {
        if self.rt.is_none() {
            if let Ok(rt) = Rtnetlink::open() {
                self.rt = Some(rt);
            }
        }
        if let Some(rt) = self.rt.as_mut() {
            self.fptn.handle_fd_event(rt, now_ms, log);
        } else {
            self.fptn.client.close();
            self.fptn.sync_epoll(log);
        }
    }

    /// fd fptn RPC клиента, если он зарегистрирован.
    pub fn fptn_fd(&self) -> Option<i32> {
        self.fptn.registered_fd.or(self.fptn.client.fd())
    }

    /// Обработка epoll-события `plugin-box`.
    pub fn handle_box_fd(&mut self, log: &mut dyn FnMut(&str)) {
        if self.rt.is_none() {
            if let Ok(rt) = Rtnetlink::open() {
                self.rt = Some(rt);
            }
        }
        if let Some(rt) = self.rt.as_mut() {
            self.box_runtime.handle_fd_event(rt, log);
        } else {
            self.box_runtime.close_client();
        }
    }

    pub fn box_fd(&self) -> Option<i32> {
        self.box_runtime.registered_fd()
    }

    pub(crate) fn tick_fptn(&mut self, now_ms: u64, log: &mut dyn FnMut(&str)) {
        self.fptn.tick(now_ms, log);
        if let Some(fd) = self.fptn.client.fd() {
            if self.fptn.registered_fd != Some(fd)
                || self.fptn.client.wants_write()
                || self.fptn.client.connecting
            {
                self.fptn.sync_epoll(log);
            }
        }
    }

    pub(crate) fn fptn_cleanup_routes(&mut self, log: &mut dyn FnMut(&str)) {
        if self.rt.is_none() {
            if let Ok(rt) = Rtnetlink::open() {
                self.rt = Some(rt);
            }
        }
        if let Some(rt) = self.rt.as_mut() {
            self.fptn.cleanup_routes(rt, log);
        }
    }

    pub(crate) fn fptn_on_stopping(&mut self, log: &mut dyn FnMut(&str)) {
        if self.rt.is_none() {
            if let Ok(rt) = Rtnetlink::open() {
                self.rt = Some(rt);
            }
        }
        if let Some(rt) = self.rt.as_mut() {
            self.fptn.on_plugin_stopping(rt, log);
        } else {
            self.fptn.client.close();
            self.fptn.sync_epoll(log);
        }
    }

    pub(crate) fn fptn_on_crash(&mut self, now_ms: u64, log: &mut dyn FnMut(&str)) {
        if self.rt.is_none() {
            if let Ok(rt) = Rtnetlink::open() {
                self.rt = Some(rt);
            }
        }
        if let Some(rt) = self.rt.as_mut() {
            self.fptn.on_plugin_crash(rt, now_ms, log);
        } else {
            self.fptn.client.close();
            self.fptn.sync_epoll(log);
        }
    }
}
