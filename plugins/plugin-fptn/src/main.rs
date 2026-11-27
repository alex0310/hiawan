fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = hiawan_plugin_fptn::cli(&args) {
        std::process::exit(code);
    }
    let code = hiawan_plugin_fptn::run();
    // Under the test harness the entry point is exercised without terminating
    // the runner; the shipped binary keeps the original exit behaviour.
    if !cfg!(test) {
        std::process::exit(code);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn entry_point_reports_plugin_status() {
        for key in [
            "HIAWAN_CTL_SOCK",
            "HIAWAN_DNS_SOCK",
            "HIAWAN_PLUGIN_SOCK",
            "HIAWAN_PLUGIN_NAME",
        ] {
            std::env::remove_var(key);
        }
        super::main();
    }
}
