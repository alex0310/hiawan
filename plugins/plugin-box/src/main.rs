fn main() {
    let code = hiawan_plugin_box::run();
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
