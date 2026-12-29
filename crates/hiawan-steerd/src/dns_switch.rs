//! Фиксированные UCI-команды для failover DNS-апстрима dnsmasq.
//!
//! `dnsd` готов → dnsmasq шлёт запросы на 127.0.0.1:5353. `dnsd` остановлен →
//! удаляем переопределение и возвращаем штатный `resolvfile` провайдера.
//! Параметров от клиента нет: только Bool из состояния плагина.

const DNSMASQ: &str = "dhcp.@dnsmasq[0]";

/// Команды `uci` в порядке применения. Возвращаются как argv-векторы —
/// вызывающий исполняет их без `sh -c`.
pub fn uci_commands(ready: bool) -> Vec<Vec<String>> {
    let noresolv = format!("{DNSMASQ}.noresolv");
    let server = format!("{DNSMASQ}.server");
    let strict = format!("{DNSMASQ}.strictorder");
    let mut out = vec![
        vec!["uci".into(), "-q".into(), "delete".into(), noresolv.clone()],
        vec!["uci".into(), "-q".into(), "delete".into(), server.clone()],
        vec!["uci".into(), "-q".into(), "delete".into(), strict],
    ];
    if ready {
        // noresolv обязателен: иначе dnsmasq параллельно/по fallback шлёт
        // запросы провайдерским DNS из resolv.conf.auto и может вернуть
        // подменённый/заблокированный ответ (например, для rutracker.org).
        out.push(vec![
            "uci".into(),
            "set".into(),
            format!("{DNSMASQ}.noresolv=1"),
        ]);
        out.push(vec![
            "uci".into(),
            "set".into(),
            format!("{DNSMASQ}.strictorder=1"),
        ]);
        out.push(vec![
            "uci".into(),
            "add_list".into(),
            format!("{server}=127.0.0.1#5353"),
        ]);
    }
    out.push(vec!["uci".into(), "commit".into(), "dhcp".into()]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flat(ready: bool) -> Vec<Vec<String>> {
        uci_commands(ready)
    }

    fn cmd(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn ready_points_dnsmasq_to_dnsd() {
        assert_eq!(
            flat(true),
            vec![
                cmd(&["uci", "-q", "delete", "dhcp.@dnsmasq[0].noresolv"]),
                cmd(&["uci", "-q", "delete", "dhcp.@dnsmasq[0].server"]),
                cmd(&["uci", "-q", "delete", "dhcp.@dnsmasq[0].strictorder"]),
                cmd(&["uci", "set", "dhcp.@dnsmasq[0].noresolv=1"]),
                cmd(&["uci", "set", "dhcp.@dnsmasq[0].strictorder=1"]),
                cmd(&["uci", "add_list", "dhcp.@dnsmasq[0].server=127.0.0.1#5353",]),
                cmd(&["uci", "commit", "dhcp"]),
            ]
        );
    }

    #[test]
    fn stopped_restores_provider_resolvfile() {
        assert_eq!(
            flat(false),
            vec![
                cmd(&["uci", "-q", "delete", "dhcp.@dnsmasq[0].noresolv"]),
                cmd(&["uci", "-q", "delete", "dhcp.@dnsmasq[0].server"]),
                cmd(&["uci", "-q", "delete", "dhcp.@dnsmasq[0].strictorder"]),
                cmd(&["uci", "commit", "dhcp"]),
            ]
        );
    }
}
