//! FROZ terminal frontend for frozen-core.
#![forbid(unsafe_code)]

use std::ffi::OsString;

fn main() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let command = match frozen_core::froz_cli::parse_args(&args) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("froz: {error}\n\n{}", frozen_core::froz_cli::usage());
            std::process::exit(2);
        }
    };
    if let Err(error) = frozen_core::froz_cli::run(command) {
        eprintln!("froz: {error}");
        std::process::exit(1);
    }
}
