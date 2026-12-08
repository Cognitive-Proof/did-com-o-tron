//! `did-com-o-tron` server binary. Configuration comes from the environment
//! (see README and [`api::Config::from_env`]).

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,tower_http=info".into()))
        .init();
    let config = api::Config::from_env();
    let app = api::app(&config)?;
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", config.port)).await?;
    tracing::info!("did-com-o-tron listening on http://localhost:{} (public origin {})", config.port, config.public_origin);
    axum::serve(listener, app).await?;
    Ok(())
}
