use clap::Parser;
use dingo_server::cli::{format_cli_error, run, Cli};

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli).await {
        eprintln!("{}", format_cli_error(&err));
        std::process::exit(1);
    }
}
