//! `emls-interop-client`: emls as a client of the MLS WG interop framework
//! (`mlswg/mls-implementations`, directory `interop`).
//!
//! The framework's test runner drives every client through the gRPC
//! service `MLSClient` of `interop/proto/mls_client.proto`. This binary
//! serves it for emls: each RPC maps to emls member, hub or KeyPackage
//! operations, and every group lives as the parts emls reports in its
//! `Changes`, applied to an in-memory store and reloaded for each call.
//!
//! Usage: `emls-interop-client [--host ADDR] [--port PORT]`. The default
//! host is 127.0.0.1 and the default port 0 (any free port). Once the
//! listener is bound, the binary prints `listening on ADDR:PORT` as its
//! first line of standard output, so a parent process can wait for that
//! line instead of polling.
#![warn(clippy::missing_docs_in_private_items)]

mod handles;
mod service;

use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio_stream::{StreamExt as _, wrappers::TcpListenerStream};

/// The generated protobuf messages and gRPC service traits.
#[allow(
    dead_code,
    clippy::missing_docs_in_private_items,
    clippy::all,
    clippy::pedantic
)]
mod pb {
    tonic::include_proto!("mls_client");
}

/// The command line.
struct Args {
    /// The address to listen on.
    host: IpAddr,
    /// The port to listen on; 0 picks a free one.
    port: u16,
}

/// Parses `--host ADDR` and `--port PORT` (also `-p PORT`).
///
/// # Errors
///
/// Returns a message naming the offending argument.
fn parse_args(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut parsed = Args {
        host: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: 0,
    };
    while let Some(arg) = args.next() {
        let value = |args: &mut dyn Iterator<Item = String>| {
            args.next().ok_or_else(|| format!("{arg} needs a value"))
        };
        match arg.as_str() {
            "--host" => {
                let v = value(&mut args)?;
                parsed.host = v.parse().map_err(|e| format!("--host {v}: {e}"))?;
            }
            "--port" | "-p" => {
                let v = value(&mut args)?;
                parsed.port = v.parse().map_err(|e| format!("--port {v}: {e}"))?;
            }
            "--help" | "-h" => {
                return Err("usage: emls-interop-client [--host ADDR] [--port PORT]".into());
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(parsed)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = parse_args(std::env::args().skip(1))?;
    let listener = tokio::net::TcpListener::bind(SocketAddr::new(args.host, args.port)).await?;
    let addr = listener.local_addr()?;
    // The readiness line: the listener is bound, so connections queue from
    // here on even before the server below accepts them.
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "listening on {addr}")?;
    stdout.flush()?;
    drop(stdout);
    // The runner makes one small RPC at a time, so Nagle's algorithm would
    // hold each response for the peer's delayed acknowledgement.
    let incoming = TcpListenerStream::new(listener).map(|stream| {
        let stream = stream?;
        stream.set_nodelay(true)?;
        Ok::<_, std::io::Error>(stream)
    });
    tonic::transport::Server::builder()
        .add_service(pb::mls_client_server::MlsClientServer::new(
            service::Service::start(),
        ))
        .serve_with_incoming(incoming)
        .await?;
    Ok(())
}
