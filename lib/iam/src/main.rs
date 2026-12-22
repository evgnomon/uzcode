// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! uz-iam: iam.clusterlean.com, identity and access for every Clusterlean
//! component (#170, ADR-0003). See `server` for what it serves.

mod server;

#[tokio::main]
async fn main() {
    // One process-wide TLS provider for the database and the SMTP client;
    // graviola is pure Rust, like the rest of the workspace.
    let _ = rustls_graviola::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    if let Err(err) = server::run().await {
        tracing::error!("{err:#}");
        std::process::exit(1);
    }
}
