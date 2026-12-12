// Copyright 2018-2026 the Deno authors. MIT license.
// Copyright 2018-2026 the Deno authors. MIT license.

//! The runtime's permissions as `dodo_webrtc_host`'s net permission gate
//! ([`NetGate`]). Every answer is synchronous ([`NetGate::decide`] always
//! returns `Some`): the checks run on the isolate's thread, prompting there
//! when the permission is `prompt`, so the engine never waits on an answer
//! and its two-phase operations (`setRemoteDescription`, `addIceCandidate`)
//! finish before their ops return.
//!
//! - an address the engine sends to (a remote candidate, the first datagram
//!   to a new address, an ICE server's resolved address, the mDNS group):
//!   `--allow-net` for `ip:port`, then the deny lists for the resolved address;
//! - an IP the engine binds a socket on (any port), and the mDNS socket on
//!   `0.0.0.0`: `--allow-net` for the IP;
//! - an ICE server URL's host before DNS: `--allow-net` for `host:port` (the
//!   constructor and `setConfiguration` check it first themselves, as a
//!   `PermissionCheckError`);
//! - the machine's interface addresses (host candidates beyond loopback):
//!   `--allow-sys=networkInterfaces`, as `Deno.networkInterfaces()`.

use std::cell::RefCell;

use deno_permissions::PermissionCheckError;
use deno_permissions::PermissionsContainer;
use dodo_webrtc_host::Direction;
use dodo_webrtc_host::Host;
use dodo_webrtc_host::NetGate;
use dodo_webrtc_host::Reach;
use dodo_webrtc_host::Verdict;

use crate::API_NAME;

/// The runtime's `PermissionsContainer` as a [`NetGate`].
pub struct PermissionsGate(RefCell<PermissionsContainer>);

impl PermissionsGate {
  pub fn new(permissions: PermissionsContainer) -> Self {
    Self(RefCell::new(permissions))
  }

  fn check(&self, reach: &Reach) -> Result<(), PermissionCheckError> {
    let mut perms = self.0.borrow_mut();
    match (reach.dir, &reach.host) {
      (Direction::Connect, Host::Ip(ip)) => {
        let port = reach.port.unwrap_or(0);
        let host = ip.to_string();
        perms
          .check_net(&(host.as_str(), Some(port)), API_NAME)
          .and_then(|()| perms.check_net_resolved(ip, port, API_NAME))
      }
      // A bind is allowed for the IP, whatever port the OS picks.
      (Direction::Listen, Host::Ip(ip)) => {
        let host = ip.to_string();
        perms.check_net(&(host.as_str(), None), API_NAME)
      }
      (Direction::Connect, Host::Name(name)) => {
        perms.check_net(&(name.as_str(), reach.port), API_NAME)
      }
      (Direction::Listen, Host::Name(name)) => {
        perms.check_net(&(name.as_str(), None), API_NAME)
      }
    }
  }
}

fn verdict(result: Result<(), PermissionCheckError>) -> Verdict {
  match result {
    Ok(()) => Verdict::Allow,
    Err(e) => Verdict::Deny(e.to_string()),
  }
}

impl NetGate for PermissionsGate {
  fn decide(&self, reach: &Reach) -> Option<Verdict> {
    Some(verdict(self.check(reach)))
  }

  fn interfaces(&self) -> Option<Verdict> {
    Some(verdict(
      self.0.borrow().check_sys("networkInterfaces", API_NAME),
    ))
  }
}

#[cfg(test)]
mod tests {
  use std::net::IpAddr;
  use std::net::Ipv4Addr;
  use std::net::SocketAddr;
  use std::sync::Arc;

  use deno_permissions::Permissions;
  use deno_permissions::PermissionsOptions;
  use deno_permissions::RuntimePermissionDescriptorParser;
  use dodo_webrtc_host::Proto;
  use dodo_webrtc_host::ReachKind;

  use super::*;

  fn gate(options: PermissionsOptions) -> PermissionsGate {
    let parser =
      RuntimePermissionDescriptorParser::new(sys_traits::impls::RealSys);
    let perms = Permissions::from_options(&parser, &options).unwrap();
    PermissionsGate::new(PermissionsContainer::new(Arc::new(parser), perms))
  }

  fn strs(list: &[&str]) -> Option<Vec<String>> {
    Some(list.iter().map(|s| s.to_string()).collect())
  }

  fn connect(ip: [u8; 4], port: u16) -> Reach {
    Reach::connect(
      ReachKind::RemoteCandidate,
      Proto::Udp,
      SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port),
    )
  }

  fn bind(ip: [u8; 4]) -> Reach {
    Reach::bind(ReachKind::Bind, Proto::Udp, IpAddr::V4(Ipv4Addr::from(ip)))
  }

  fn allowed(gate: &PermissionsGate, reach: &Reach) -> bool {
    gate.decide(reach).expect("always decides").is_allow()
  }

  #[test]
  fn net_allow_list_gates_every_reach() {
    let g = gate(PermissionsOptions {
      allow_net: strs(&["127.0.0.1"]),
      ..Default::default()
    });
    assert!(allowed(&g, &connect([127, 0, 0, 1], 5000)));
    assert!(allowed(&g, &bind([127, 0, 0, 1])));
    assert!(!allowed(&g, &connect([192, 0, 2, 1], 9999)));
    assert!(!allowed(&g, &bind([0, 0, 0, 0])));
    assert!(!allowed(
      &g,
      &Reach::ice_server(Proto::Udp, "stun.example.org", 3478)
    ));
    // Every kind of connect-direction reach is the same question.
    for kind in [ReachKind::SendTo, ReachKind::IceServerResolved] {
      let reach = Reach::connect(
        kind,
        Proto::Udp,
        "192.0.2.1:3478".parse::<SocketAddr>().unwrap(),
      );
      assert!(!allowed(&g, &reach));
    }
  }

  #[test]
  fn refusal_message_is_the_permission_error() {
    let g = gate(PermissionsOptions {
      allow_net: strs(&["127.0.0.1"]),
      ..Default::default()
    });
    let Some(Verdict::Deny(message)) = g.decide(&connect([192, 0, 2, 1], 9999))
    else {
      panic!("refused");
    };
    assert!(message.contains("192.0.2.1:9999"), "{message}");
    assert!(message.contains("net"), "{message}");
  }

  #[test]
  fn ice_server_names_are_checked_before_dns() {
    let g = gate(PermissionsOptions {
      allow_net: strs(&["stun.example.org:3478"]),
      ..Default::default()
    });
    assert!(allowed(
      &g,
      &Reach::ice_server(Proto::Udp, "stun.example.org", 3478)
    ));
    assert!(!allowed(
      &g,
      &Reach::ice_server(Proto::Udp, "stun.example.org", 3479)
    ));
  }

  #[test]
  fn deny_list_wins_for_the_resolved_address() {
    let g = gate(PermissionsOptions {
      allow_net: Some(vec![]),
      deny_net: strs(&["192.0.2.1"]),
      ..Default::default()
    });
    assert!(allowed(&g, &connect([192, 0, 2, 2], 9999)));
    assert!(!allowed(&g, &connect([192, 0, 2, 1], 9999)));
  }

  #[test]
  fn interfaces_need_sys_network_interfaces() {
    let without = gate(PermissionsOptions {
      allow_net: Some(vec![]),
      ..Default::default()
    });
    let Some(Verdict::Deny(message)) = without.interfaces() else {
      panic!("refused without --allow-sys");
    };
    assert!(message.contains("networkInterfaces"), "{message}");
    let with = gate(PermissionsOptions {
      allow_sys: strs(&["networkInterfaces"]),
      ..Default::default()
    });
    assert_eq!(with.interfaces(), Some(Verdict::Allow));
  }
}
