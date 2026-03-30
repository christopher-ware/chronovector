.PHONY: build install test clean run

build:
	cd /opt/chronovector && RUSTFLAGS="-C target-cpu=native" cargo build --release

install: build
	cd /opt/chronovector && ./deploy/install.sh

test:
	cd /opt/chronovector && cargo test

clean:
	cd /opt/chronovector && cargo clean

run-ingestion:
	cd /opt/chronovector && cargo run --release -p ingestion

run-vectorstore:
	cd /opt/chronovector && cargo run --release -p vectorstore

run-rawstore:
	cd /opt/chronovector && cargo run --release -p rawstore

run-alertengine:
	cd /opt/chronovector && cargo run --release -p alertengine
