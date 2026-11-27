//! CLI коннектора: version/check/format/merge/rule-set. Без сети и без root.

#[cfg(not(test))]
fn run() -> i32 {
    use hiawan_box_connector::{merge, parse, rule_sets, translate};
    use std::fs;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match args.first().map(String::as_str) {
        Some(c) => c,
        None => {
            eprintln!(
                "usage: hiawan-box-connector <version|check|format|merge|rule-set> [file...]"
            );
            return 2;
        }
    };
    if command == "version" {
        println!("hiawan-box-connector 0.1.0 / hiawan-api ^1.0");
        return 0;
    }
    let files = &args[1..];
    if files.is_empty() {
        eprintln!("{command}: нужен хотя бы один файл");
        return 2;
    }
    let mut inputs = Vec::new();
    for path in files {
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("{path}: {e}");
                return 1;
            }
        };
        match parse(&text) {
            Ok(v) => inputs.push(v),
            Err(e) => {
                eprintln!("{path}: {e}");
                return 1;
            }
        }
    }
    let result = match command {
        "check" => check_from(&inputs),
        "format" => format_from(&inputs),
        "merge" => merge(&inputs).and_then(|v| translate(&v)),
        "rule-set" => Ok(rule_sets(&inputs[0])),
        _ => {
            eprintln!("неизвестная команда: {command}");
            return 2;
        }
    };
    match result {
        Ok(v) => {
            if command == "format" {
                if let serde_json::Value::String(text) = v {
                    println!("{text}");
                }
            } else {
                println!("{v}");
            }
            0
        }
        Err(e) => {
            eprintln!("{command}: {e}");
            1
        }
    }
}

#[cfg(not(test))]
fn check_from(
    inputs: &[serde_json::Value],
) -> Result<serde_json::Value, hiawan_box_connector::ConvertError> {
    hiawan_box_connector::check(&serde_json::to_string(&inputs[0]).unwrap_or_default())
}

#[cfg(not(test))]
fn format_from(
    inputs: &[serde_json::Value],
) -> Result<serde_json::Value, hiawan_box_connector::ConvertError> {
    let spec = hiawan_box_connector::translate(&inputs[0])?;
    let text = hiawan_box_connector::format(&spec);
    Ok(serde_json::Value::String(text))
}

#[cfg(not(test))]
fn main() {
    std::process::exit(run());
}
