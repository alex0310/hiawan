fn main() {
    let code = hiawan_plugin_dnsd::run();
    #[cfg(not(test))]
    std::process::exit(code);
    #[cfg(test)]
    let _ = code;
}

#[cfg(test)]
mod tests {
    #[test]
    fn main_calls_run_without_exiting() {
        super::main();
    }
}
