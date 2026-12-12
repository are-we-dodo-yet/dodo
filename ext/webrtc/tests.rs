// Copyright 2018-2026 the Deno authors. MIT license.
// Copyright 2018-2026 the Deno authors. MIT license.

//! Front end A's own tests: the error classes, and the gate and the routed
//! sockets driving `dodo_webrtc_host` together. The W3C behaviour is tested by
//! tests/unit/webrtc_*.ts and
//! WPT.

use std::rc::Rc;
use std::sync::Arc;

use deno_error::JsErrorClass;
use deno_permissions::Permissions;
use deno_permissions::PermissionsContainer;
use deno_permissions::PermissionsOptions;
use deno_permissions::RuntimePermissionDescriptorParser;
use dodo_webrtc_host::ErrorKind;
use dodo_webrtc_host::JsEvent;
use dodo_webrtc_host::Network;
use dodo_webrtc_host::NetworkArg;
use dodo_webrtc_host::NetworkOptions;
use dodo_webrtc_host::Peer;
use dodo_webrtc_host::PeerOptions;

use crate::DenoNetIo;
use crate::PermissionsGate;
use crate::WebRtcError;

fn permissions(options: PermissionsOptions) -> PermissionsContainer {
  let parser =
    RuntimePermissionDescriptorParser::new(sys_traits::impls::RealSys);
  let perms = Permissions::from_options(&parser, &options).unwrap();
  PermissionsContainer::new(Arc::new(parser), perms)
}

fn loopback_only() -> PermissionsGate {
  PermissionsGate::new(permissions(PermissionsOptions {
    allow_net: Some(vec!["127.0.0.1".to_string()]),
    ..Default::default()
  }))
}

fn class_of(kind: ErrorKind) -> String {
  WebRtcError::from(dodo_webrtc_host::Error::new(kind, "message"))
    .get_class()
    .into_owned()
}

#[test]
fn error_kinds_keep_their_js_classes() {
  assert_eq!(class_of(ErrorKind::Type), "TypeError");
  assert_eq!(class_of(ErrorKind::Syntax), "DOMExceptionSyntaxError");
  assert_eq!(
    class_of(ErrorKind::InvalidAccess),
    "DOMExceptionInvalidAccessError"
  );
  assert_eq!(
    class_of(ErrorKind::InvalidState),
    "DOMExceptionInvalidStateError"
  );
  assert_eq!(class_of(ErrorKind::Operation), "DOMExceptionOperationError");
  assert_eq!(
    class_of(ErrorKind::InvalidModification),
    "DOMExceptionInvalidModificationError"
  );
  assert_eq!(
    class_of(ErrorKind::NotSupported),
    "DOMExceptionNotSupportedError"
  );
  assert_eq!(class_of(ErrorKind::NotCapable), "NotCapable");
  assert_eq!(class_of(ErrorKind::Internal), "Error");
  let error =
    WebRtcError::from(dodo_webrtc_host::Error::not_capable("refused"));
  assert_eq!(error.get_message(), "refused");
}

#[test]
fn log_level_errors_are_type_errors() {
  let error = WebRtcError::from(
    crate::set_engine_log_level("loud").expect_err("not a level"),
  );
  assert_eq!(error.get_class(), "TypeError");
  assert!(!crate::is_engine_log_target("dodo_webrtc_host::peer"));
  assert!(crate::is_engine_log_target("dodo_webrtc_ice::agent"));
}

fn network_arg(json: serde_json::Value) -> NetworkOptions {
  let arg: NetworkArg = serde_json::from_value(json).unwrap();
  NetworkOptions::parse(arg).unwrap()
}

// A `port` network binds through DenoNetIo (the plain path: no kernel
// sandbox here) on the address the gate allowed.
#[tokio::test]
async fn network_binds_through_the_gate_and_routed_io() {
  let options = network_arg(serde_json::json!({ "port": 0, "tcpPort": 0 }));
  let network = Network::new(options, &loopback_only(), &DenoNetIo)
    .expect("loopback is allowed");
  let addresses = network.addresses();
  assert!(!addresses.is_empty());
  assert!(
    addresses.iter().all(|a| a.starts_with("127.0.0.1:")),
    "{addresses:?}"
  );
  let tcp = network.tcp_addresses();
  assert!(!tcp.is_empty());
  assert!(tcp.iter().all(|a| a.starts_with("127.0.0.1:")), "{tcp:?}");
  network.close();
}

#[tokio::test]
async fn network_bind_refused_is_not_capable() {
  let gate = PermissionsGate::new(permissions(PermissionsOptions {
    allow_net: Some(vec!["192.0.2.1".to_string()]),
    ..Default::default()
  }));
  let options = network_arg(serde_json::json!({ "port": 0 }));
  let Err(error) = Network::new(options, &gate, &DenoNetIo) else {
    panic!("the bind was refused");
  };
  let error = WebRtcError::from(error);
  assert_eq!(error.get_class(), "NotCapable");
}

/// The `opdone` events in `events`, as `(op, error kind)`.
fn op_outcomes(events: &[JsEvent]) -> Vec<(u32, Option<ErrorKind>)> {
  events
    .iter()
    .filter_map(|e| match e {
      JsEvent::OpDone { op, error } => {
        Some((*op, error.as_ref().map(|e| e.kind)))
      }
      _ => None,
    })
    .collect()
}

// With this front end's gate (it always decides), a two-phase operation's
// `opdone` is queued before the call returns, in order, and a refused
// remote candidate is a NotCapable outcome rather than the call's error.
#[tokio::test]
async fn refused_remote_candidate_is_a_not_capable_opdone() {
  let offerer = Peer::new(
    PeerOptions::default(),
    Rc::new(loopback_only()),
    Rc::new(DenoNetIo),
  )
  .unwrap();
  let answerer = Peer::new(
    PeerOptions::default(),
    Rc::new(loopback_only()),
    Rc::new(DenoNetIo),
  )
  .unwrap();
  let channel: dodo_webrtc_host::DataChannelArg =
    serde_json::from_value(serde_json::json!({
      "label": "x",
      "ordered": true,
      "maxPacketLifeTime": null,
      "maxRetransmits": null,
      "protocol": "",
      "negotiated": false,
      "id": null,
    }))
    .unwrap();
  offerer
    .create_data_channel(&channel.label, channel.to_init().unwrap())
    .unwrap();
  let offer = offerer.create_offer(false).unwrap();
  offerer
    .set_local_description("offer", offer.clone())
    .unwrap();
  let applied = answerer.set_remote_description("offer", offer).unwrap();
  let refused = answerer
    .add_ice_candidate(
      "candidate:1 1 udp 2130706431 192.0.2.1 9999 typ host".to_string(),
      Some("0".to_string()),
      None,
      None,
    )
    .unwrap();
  let allowed = answerer
    .add_ice_candidate(
      "candidate:2 1 udp 2130706431 127.0.0.1 9999 typ host".to_string(),
      Some("0".to_string()),
      None,
      None,
    )
    .unwrap();
  let events = answerer.next_events().await.expect("events queued");
  assert_eq!(
    op_outcomes(&events),
    vec![
      (applied, None),
      (refused, Some(ErrorKind::NotCapable)),
      (allowed, None),
    ]
  );
  offerer.close();
  answerer.close();
}
