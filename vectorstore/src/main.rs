mod partition;
mod query;
mod tier_manager;

use anyhow::Result;
use tracing::info;

const VECTORSTORE_PORT: u16 = 50051;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("vectorstore=debug,info")
        .init();

    info!("Starting ChronoVector vectorstore service");
    info!("gRPC listener on port {}", VECTORSTORE_PORT);

    tokio::signal::ctrl_c().await?;
    info!("Shutting down vectorstore");

    Ok(())
}

pub use partition::Partition;
pub use query::QueryEngine;
pub use tier_manager::TierManager;
