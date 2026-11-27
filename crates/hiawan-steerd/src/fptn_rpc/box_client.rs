//! Отправка `box.start` через тот же NDJSON-клиент (вынесено по лимиту строк).

use super::{FptnRpcClient, FptnRpcError};

/// Параметры `box.start`: профиль конфигурации и идентификаторы маршрута.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxStartParams {
    pub profile: String,
    pub outbound_kind: String,
    pub fwmark: u32,
    pub config_path: String,
}
use serde_json::json;

impl FptnRpcClient {
    pub fn send_box_start(&mut self, params: &BoxStartParams) -> Result<u64, FptnRpcError> {
        if self.fd.is_none() {
            return Err(FptnRpcError::NotConnected);
        }
        let id = self.alloc_id();
        let msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "box.start",
            "params": {
                "profile": params.profile,
                "outbound_kind": params.outbound_kind,
                "fwmark": params.fwmark,
                "config_path": params.config_path,
            }
        });
        self.queue_line(&msg.to_string());
        Ok(id)
    }
}

impl Drop for FptnRpcClient {
    fn drop(&mut self) {
        self.close();
    }
}
