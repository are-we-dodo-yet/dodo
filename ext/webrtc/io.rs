// Copyright 2018-2026 the Deno authors. MIT license.
// Copyright 2018-2026 the Deno authors. MIT license.

//! The engine's sockets and name lookups ([`NetIo`]): delegates sockets to
//! `dodo_webrtc_host`'s [`PlainNetIo`] and name resolution to `deno_net`.
//!
//! The engine asks its gate ([`crate::gate::PermissionsGate`]) first; each
//! call that creates a socket or resolves a name carries the
//! [`GateToken`] of that allow.

use std::io;
use std::net::IpAddr;
use std::net::SocketAddr;

use dodo_webrtc_host::GateToken;
use dodo_webrtc_host::LocalBoxFuture;
use dodo_webrtc_host::NetIo;
use dodo_webrtc_host::PlainNetIo;
use dodo_webrtc_host::UdpOpts;
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::net::UdpSocket;

/// [`NetIo`] using OS sockets and `deno_net`'s name resolver.
#[derive(Clone, Copy, Debug, Default)]
pub struct DenoNetIo;

impl NetIo for DenoNetIo {
  fn bind_udp(
    &self,
    token: &GateToken,
    addr: SocketAddr,
    opts: UdpOpts,
  ) -> io::Result<UdpSocket> {
    PlainNetIo.bind_udp(token, addr, opts)
  }

  fn bind_mdns(
    &self,
    token: &GateToken,
    hosts: &[IpAddr],
  ) -> io::Result<UdpSocket> {
    PlainNetIo.bind_mdns(token, hosts)
  }

  fn bind_tcp(
    &self,
    token: &GateToken,
    addr: SocketAddr,
  ) -> io::Result<TcpListener> {
    PlainNetIo.bind_tcp(token, addr)
  }

  fn connect_tcp<'a>(
    &'a self,
    token: &'a GateToken,
    bind: Option<IpAddr>,
    to: SocketAddr,
    host: Option<&'a str>,
  ) -> LocalBoxFuture<'a, io::Result<TcpStream>> {
    PlainNetIo.connect_tcp(token, bind, to, host)
  }

  fn resolve<'a>(
    &'a self,
    _token: &'a GateToken,
    host: &'a str,
    port: u16,
  ) -> LocalBoxFuture<'a, io::Result<Vec<SocketAddr>>> {
    Box::pin(async move {
      Ok(
        deno_net::resolve_addr::resolve_addr(host, port)
          .await?
          .collect(),
      )
    })
  }

  fn route_probe(&self, peer: IpAddr) -> Option<IpAddr> {
    PlainNetIo.route_probe(peer)
  }
}

#[cfg(test)]
mod tests {
  use std::net::Ipv4Addr;

  use super::*;

  #[test]
  fn route_probe_finds_loopback() {
    let local = DenoNetIo.route_probe(Ipv4Addr::LOCALHOST.into());
    assert_eq!(local, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
  }
}
