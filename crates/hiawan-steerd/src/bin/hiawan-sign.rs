//! Офлайн-утилита подписи релизных артефактов. Вся логика и тесты — в
//! `hiawan_steerd::signer_cli`; здесь только аргументы и код возврата.

#[cfg(not(test))]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match hiawan_steerd::signer_cli::run(&args) {
        Ok(summary) => println!("{summary}"),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    }
}
