//! Чистая логика обеспечения узла `/dev/net/tun` для MASQUE-TUN (Sans-I/O).
//! Ядро регистрирует `tun` как misc-устройство, но на некоторых сборках OpenWrt
//! hotplug не создаёт узел. Без него `hiawan-masque run` падает с ENOENT —
//! в т.ч. при ручном `warp masque up` после перезагрузки без init-скрипта.
//! Все сетевые/файловые вызовы остаются в `bin/glue`.

/// Minor-номер `tun` из содержимого `/proc/misc`. Если записи нет,
/// используем канонический fallback 200 (совпадает с init-скриптом).
pub fn tun_minor(misc: &str) -> u32 {
    misc.lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let minor = parts.next()?.parse::<u32>().ok()?;
            (parts.next()? == "tun").then_some(minor)
        })
        .next()
        .unwrap_or(200)
}

/// Идемпотентные sh-команды: узел создаётся только если его ещё нет.
pub fn render_ensure_tun_node(misc: &str) -> Vec<String> {
    let minor = tun_minor(misc);
    vec![
        // Узел бесполезен, если драйвер misc-устройства ещё не загружен:
        // после перезагрузки kmod-tun может быть не загружен.
        "command -v modprobe >/dev/null 2>&1 && modprobe tun 2>/dev/null || true".to_string(),
        "mkdir -p /dev/net".to_string(),
        format!("[ -c /dev/net/tun ] || mknod /dev/net/tun c 10 {minor} 2>/dev/null || true"),
        "chmod 0666 /dev/net/tun 2>/dev/null || true".to_string(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minor_is_read_from_proc_misc() {
        assert_eq!(tun_minor("200 tun\n"), 200);
        assert_eq!(tun_minor("10 misc\n200 tun\n"), 200);
        assert_eq!(tun_minor("  201\ttun  \n"), 201);
    }

    #[test]
    fn malformed_lines_are_ignored() {
        assert_eq!(tun_minor("tun 200\nnot-a-number tun\n200 tuntap\n"), 200);
        assert_eq!(tun_minor("4294967296 tun\n"), 200);
    }

    #[test]
    fn missing_proc_misc_uses_canonical_fallback() {
        assert_eq!(tun_minor(""), 200);
        assert_eq!(tun_minor("10 misc\n"), 200);
    }

    #[test]
    fn ensure_commands_are_idempotent_and_use_minor() {
        let cmds = render_ensure_tun_node("237 tun\n");
        assert_eq!(cmds.len(), 4);
        assert!(cmds[0].contains("modprobe tun"));
        assert_eq!(cmds[1], "mkdir -p /dev/net");
        assert_eq!(
            cmds[2],
            "[ -c /dev/net/tun ] || mknod /dev/net/tun c 10 237 2>/dev/null || true"
        );
        assert!(cmds[2].contains("-c /dev/net/tun"));
        assert_eq!(cmds[3], "chmod 0666 /dev/net/tun 2>/dev/null || true");
        assert!(render_ensure_tun_node("")[2].contains("c 10 200"));
    }
}
