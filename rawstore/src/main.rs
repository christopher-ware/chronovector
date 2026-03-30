use std::io::Seek;

mod segments;
mod index;
mod hasher;
mod retriever;

use anyhow::Result;
use tracing::info;

const RAWSTORE_PORT: u16 = 50052;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("rawstore=debug,info")
        .init();

    info!("Starting ChronoVector rawstore service");
    info!("gRPC listener on port {}", RAWSTORE_PORT);

    tokio::signal::ctrl_c().await?;
    info!("Shutting down rawstore");

    Ok(())
}

pub use segments::SegmentManager;
pub use index::RecordIndex;
pub use hasher::compute_hash;
pub use retriever::RecordRetriever;
