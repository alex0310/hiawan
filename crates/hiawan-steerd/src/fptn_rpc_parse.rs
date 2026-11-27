fn parse_event(text: &str) -> FptnEvent {
    let v: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(_) => {
            return FptnEvent::Error {
                id: None,
                error: FptnRpcError::BadJson,
            }
        }
    };
    let id = v.get("id").and_then(|x| x.as_u64());
    if let Some(err) = v.get("error") {
        let code = err.get("code").and_then(|c| c.as_i64()).unwrap_or(-1);
        let message = err
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("error")
            .to_string();
        return FptnEvent::Error {
            id,
            error: FptnRpcError::Remote { code, message },
        };
    }
    if let Some(method) = v.get("method").and_then(|m| m.as_str()) {
        let params = v.get("params").cloned().unwrap_or(Value::Null);
        return match method {
            "fptn.state" => match parse_state_notif(&params) {
                Ok(n) => FptnEvent::State(n),
                Err(e) => FptnEvent::Error { id: None, error: e },
            },
            "fptn.stats" => match parse_stats_notif(&params) {
                Ok(n) => FptnEvent::Stats(n),
                Err(e) => FptnEvent::Error { id: None, error: e },
            },
            _ => FptnEvent::Error {
                id,
                error: FptnRpcError::BadResponse(format!("unknown method {method}")),
            },
        };
    }
    let Some(result) = v.get("result") else {
        return FptnEvent::Error {
            id,
            error: FptnRpcError::BadResponse("no result/method/error".into()),
        };
    };
    let Some(id) = id else {
        return FptnEvent::Error {
            id: None,
            error: FptnRpcError::BadResponse("result without id".into()),
        };
    };
    // Heuristic: distinguish by fields.
    if let Some(rtt_ms) = result.get("rtt_ms").and_then(|v| v.as_u64()) {
        return FptnEvent::ProbeOk { id, rtt_ms };
    }
    if let Some(domains) = result.get("domains").and_then(|v| v.as_array()) {
        return FptnEvent::DomainsOk {
            id,
            domains: domains
                .iter()
                .filter_map(|x| x.as_str().map(ToString::to_string))
                .collect(),
        };
    }
    if result.get("endpoints").is_some() && result.get("servers").is_some() {
        return FptnEvent::CheckOk {
            id,
            servers: result.get("servers").and_then(|v| v.as_u64()).unwrap_or(0) as usize,
            endpoints: result.get("endpoints").and_then(|v| v.as_u64()).unwrap_or(0) as usize,
            version: result.get("version").and_then(|v| v.as_i64()).unwrap_or(0),
        };
    }
    if result.get("stopped").is_some() {
        let stopped = result
            .get("stopped")
            .and_then(|b| b.as_bool())
            .unwrap_or(false);
        return FptnEvent::StopOk { id, stopped };
    }
    if result.get("rx_bytes").is_some() && result.get("state").is_some() {
        return match parse_status(result) {
            Ok(s) => FptnEvent::StatusOk { id, status: s },
            Err(e) => FptnEvent::Error {
                id: Some(id),
                error: e,
            },
        };
    }
    if result.get("tun").is_some() {
        return match parse_start_result(result) {
            Ok(r) => FptnEvent::StartOk { id, result: r },
            Err(e) => FptnEvent::Error {
                id: Some(id),
                error: e,
            },
        };
    }
    FptnEvent::Error {
        id: Some(id),
        error: FptnRpcError::BadResponse("unknown result".into()),
    }
}

fn opt_string(v: &Value, k: &str) -> Option<String> {
    match v.get(k) {
        Some(Value::String(s)) => Some(s.clone()),
        _ => None,
    }
}

fn parse_start_result(v: &Value) -> Result<FptnStartResult, FptnRpcError> {
    let tun =
        opt_string(v, "tun").ok_or_else(|| FptnRpcError::BadResponse("missing tun".into()))?;
    let dns = match v.get("dns") {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect(),
        _ => Vec::new(),
    };
    Ok(FptnStartResult {
        tun,
        ipv4: opt_string(v, "ipv4"),
        ipv6: opt_string(v, "ipv6"),
        peer: opt_string(v, "peer"),
        dns,
    })
}

fn parse_status(v: &Value) -> Result<FptnStatus, FptnRpcError> {
    let state =
        opt_string(v, "state").ok_or_else(|| FptnRpcError::BadResponse("missing state".into()))?;
    Ok(FptnStatus {
        state,
        tun: opt_string(v, "tun"),
        ipv4: opt_string(v, "ipv4"),
        ipv6: opt_string(v, "ipv6"),
        peer: opt_string(v, "peer"),
        rx_bytes: v.get("rx_bytes").and_then(|x| x.as_u64()).unwrap_or(0),
        tx_bytes: v.get("tx_bytes").and_then(|x| x.as_u64()).unwrap_or(0),
        uptime_sec: v.get("uptime_sec").and_then(|x| x.as_u64()).unwrap_or(0),
    })
}

fn parse_state_notif(v: &Value) -> Result<FptnStateNotif, FptnRpcError> {
    let state =
        opt_string(v, "state").ok_or_else(|| FptnRpcError::BadResponse("missing state".into()))?;
    Ok(FptnStateNotif {
        state,
        tun: opt_string(v, "tun"),
        ipv4: opt_string(v, "ipv4"),
        ipv6: opt_string(v, "ipv6"),
        reason: opt_string(v, "reason"),
    })
}

fn parse_stats_notif(v: &Value) -> Result<FptnStatsNotif, FptnRpcError> {
    Ok(FptnStatsNotif {
        rx_bytes: v.get("rx_bytes").and_then(|x| x.as_u64()).unwrap_or(0),
        tx_bytes: v.get("tx_bytes").and_then(|x| x.as_u64()).unwrap_or(0),
    })
}

