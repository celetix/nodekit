use std::{env, process::ExitCode, thread};

const VERSION: &str = concat!("nodekit ", env!("CARGO_PKG_VERSION"));
const HELP: &str = "Usage: nodekit [idle | --help | --version]\n\nIdle is a blocking placeholder, not a server. Serving, TLS, inference, attestation and kernel log reading are not implemented.";

fn main() -> ExitCode {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let args = args.iter().map(String::as_str).collect::<Vec<_>>();
    match args.as_slice() {
        [] | ["--help" | "-h"] => println!("{HELP}"),
        ["--version" | "-V"] => println!("{VERSION}"),
        ["idle"] => loop {
            // No timers, busy-spin, listeners or descriptor readers. A spurious
            // wakeup only parks again. Default termination signals remain intact.
            thread::park();
        },
        ["serve", ..] => {
            eprintln!("nodekit: serving is not implemented; refusing to start");
            return ExitCode::FAILURE;
        }
        _ => {
            eprintln!("nodekit: unsupported command; use --help");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
