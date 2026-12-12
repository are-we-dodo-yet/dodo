// Copyright 2018-2026 the Deno authors. MIT license.
// Copyright 2018-2026 the Deno authors. MIT license.

//! WebRTC data channels: `RTCPeerConnection`, `RTCDataChannel`,
//! `RTCSessionDescription`, `RTCIceCandidate` and their events, as globals
//!.
//!
//! The protocol stack (ICE, DTLS, SCTP, the data channel protocol) lives
//! in-tree under `auxiliary/webrtc/`, and the host around it (the sockets,
//! timers, STUN/TURN clients, ICE-TCP, mDNS and the media layer) is the
//! `dodo_webrtc_host` crate. This extension is `dodo_webrtc_host`'s
//! front end A: the ops, their resources, the certificate store, the
//! permission gate (`gate.rs`) and the kernel sandbox's routed sockets
//! (`io.rs`). The JavaScript side is `00_frontend.js` over `01_webrtc.js` to
//! `06_identity.js`.
//!
//! Permissions (least-privilege guardrails, like every other net API): the
//! constructor checks each ICE server's host and port (`--allow-net`, or
//! `--allow-net-connect`); every datagram is sent only to an address the net
//! permission allows (checked once per address); a remote candidate whose
//! address is refused makes `addIceCandidate` / `setRemoteDescription`
//! reject (through the operation's `opdone` event); a socket is bound on an
//! address only with the listen-direction permission for it; and the
//! machine's interface addresses (host candidates beyond `127.0.0.1`) are
//! gathered only with `--allow-sys=networkInterfaces`, the permission
//! `Deno.networkInterfaces()` needs.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use deno_core::OpState;
use deno_core::Resource;
use deno_core::ResourceId;
use deno_core::ToJsBuffer;
use deno_core::op2;
use deno_core::v8;
use deno_net::DefaultTlsOptions;
use deno_net::UnsafelyIgnoreCertificateErrors;
use deno_permissions::PermissionsContainer;
use dodo_webrtc_host::CandidateArg;
use dodo_webrtc_host::CertificateInfo;
use dodo_webrtc_host::CertificateStore;
use dodo_webrtc_host::ConfigArg;
use dodo_webrtc_host::CreatedChannel;
use dodo_webrtc_host::DataChannelArg;
use dodo_webrtc_host::IceEvent;
use dodo_webrtc_host::IceServerArg;
use dodo_webrtc_host::IceServerSpec;
use dodo_webrtc_host::IceTransport;
use dodo_webrtc_host::JsEvent;
use dodo_webrtc_host::KeygenArg;
use dodo_webrtc_host::Network;
use dodo_webrtc_host::NetworkArg;
use dodo_webrtc_host::NetworkOptions;
use dodo_webrtc_host::Payload;
use dodo_webrtc_host::Peer;
use dodo_webrtc_host::PeerDescriptions;
use dodo_webrtc_host::PeerOptions;
use dodo_webrtc_host::SelectedPair;
use dodo_webrtc_host::media_types;

mod gate;
mod io;

/// The engine's log level (`Deno.webrtc.setLogLevel`), which the runtime's
/// logger applies to the in-tree WebRTC engine crates' records.
pub use dodo_webrtc_host::engine_log_level;
pub use dodo_webrtc_host::is_engine_log_target;
pub use dodo_webrtc_host::set_engine_log_level;
pub use gate::PermissionsGate;
pub use io::DenoNetIo;

const API_NAME: &str = "RTCPeerConnection";

deno_core::extension!(
  deno_webrtc,
  deps = [deno_web, deno_net],
  ops = [
    op_webrtc_pc_create,
    op_webrtc_pc_create_offer,
    op_webrtc_pc_create_answer,
    op_webrtc_pc_set_local_description,
    op_webrtc_pc_set_remote_description,
    op_webrtc_pc_add_ice_candidate,
    op_webrtc_pc_descriptions,
    op_webrtc_pc_create_data_channel,
    op_webrtc_pc_next_events,
    op_webrtc_pc_get_stats,
    op_webrtc_pc_close,
    op_webrtc_pc_max_message_size,
    op_webrtc_dc_send,
    op_webrtc_dc_id,
    op_webrtc_dc_set_low_threshold,
    op_webrtc_dc_close,
    op_webrtc_generate_certificate,
    op_webrtc_certificate_to_pem,
    op_webrtc_certificate_from_pem,
    op_webrtc_certificate_drop,
    op_webrtc_capabilities,
    op_webrtc_pc_add_transceiver,
    op_webrtc_pc_attach_track,
    op_webrtc_pc_transceivers,
    op_webrtc_transceiver_set_direction,
    op_webrtc_transceiver_stop,
    op_webrtc_transceiver_set_codec_preferences,
    op_webrtc_sender_set_paused,
    op_webrtc_sender_set_streams,
    op_webrtc_sender_set_track_codec,
    op_webrtc_sender_parameters,
    op_webrtc_receiver_parameters,
    op_webrtc_receiver_sources,
    op_webrtc_sender_write_rtp,
    op_webrtc_sender_write_frame,
    op_webrtc_sender_write_fake,
    op_webrtc_sender_fake_frame,
    op_webrtc_sender_reserve_frame,
    op_webrtc_sender_write_frame_at,
    op_webrtc_receiver_transform,
    op_webrtc_fake_media_devices,
    op_webrtc_receiver_read_rtp,
    op_webrtc_receiver_request_key_frame,
    op_webrtc_sender_send_dtmf,
    op_webrtc_pc_selected_pair,
    op_webrtc_pc_set_ice_servers,
    op_webrtc_network_create,
    op_webrtc_network_addresses,
    op_webrtc_network_tcp_addresses,
    op_webrtc_network_close,
    op_webrtc_set_log_level,
    op_webrtc_data_globals,
    // wpt100:ice
    op_webrtc_pc_ice_selected_pair,
    op_webrtc_ice_create,
    op_webrtc_ice_local_parameters,
    op_webrtc_ice_gather,
    op_webrtc_ice_start,
    op_webrtc_ice_add_remote_candidate,
    op_webrtc_ice_selected_pair,
    op_webrtc_ice_stop,
    op_webrtc_ice_next_events,
    // wpt100:hdrext
    op_webrtc_transceiver_set_header_extensions,
    op_webrtc_pc_set_negotiation_options,
    // wpt100:mediasink
    op_webrtc_receiver_read_frames,
    op_webrtc_receiver_muted,
  ],
  lazy_loaded_js = [
    // Front end A: builds the transport and env 01-06 are factories over.
    "00_frontend.js",
    "01_webrtc.js",
    "02_media_devices.js",
    "03_encoded_transform.js",
    "04_sframe.js",
    // wpt100:S2 transferable RTCDataChannel
    "05_transfer.js",
    // wpt100:identity
    "06_identity.js",
  ],
);

/// The getter of a lazy data property (`op_webrtc_data_globals`): calls the
/// JavaScript getter the property had, which loads the module that defines
/// the interface. V8 then replaces the property with the value.
fn data_global_getter<'s>(
  scope: &mut v8::PinScope<'s, '_>,
  _key: v8::Local<'s, v8::Name>,
  args: v8::PropertyCallbackArguments<'s>,
  mut rv: v8::ReturnValue<v8::Value>,
) {
  let Ok(getter) = v8::Local::<v8::Function>::try_from(args.data()) else {
    return;
  };
  let receiver: v8::Local<v8::Value> = args.holder().into();
  if let Some(value) = getter.call(scope, receiver, &[]) {
    rv.set(value);
  }
}

/// Turns the lazily loaded WebRTC interface objects from accessors on the
/// global object into (lazy) data properties, as Web IDL has an interface
/// object: `Object.getOwnPropertyDescriptor(globalThis, "RTCPeerConnection")`
/// is `{ value, writable: true, enumerable: false, configurable: true }`
/// with no getter. The module still loads on first use: V8 calls the old
/// getter the first time the property is read, then keeps the value. Called
/// once per realm at bootstrap (a snapshot can't hold these properties
/// without an external reference for their getter); `names` that are not
/// own accessors of `target` are skipped.
#[op2(nofast)]
fn op_webrtc_data_globals<'s>(
  scope: &mut v8::PinScope<'s, '_>,
  target: v8::Local<'s, v8::Object>,
  names: v8::Local<'s, v8::Array>,
) {
  let get_key = v8::String::new_external_onebyte_static(scope, b"get")
    .unwrap()
    .into();
  for i in 0..names.length() {
    let Some(name) = names.get_index(scope, i) else {
      continue;
    };
    let Ok(name) = v8::Local::<v8::Name>::try_from(name) else {
      continue;
    };
    let Some(descriptor) = target.get_own_property_descriptor(scope, name)
    else {
      continue;
    };
    let Ok(descriptor) = v8::Local::<v8::Object>::try_from(descriptor) else {
      continue;
    };
    let Some(getter) = descriptor.get(scope, get_key) else {
      continue;
    };
    if !getter.is_function() {
      continue;
    }
    if target.delete(scope, name.into()) != Some(true) {
      continue;
    }
    target.set_lazy_data_property_with_data(
      scope,
      name,
      data_global_getter,
      getter,
      v8::PropertyAttribute::DONT_ENUM,
      v8::SideEffectType::HasSideEffect,
      v8::SideEffectType::HasSideEffect,
    );
  }
}

#[derive(Debug, thiserror::Error, deno_error::JsError)]
pub enum WebRtcError {
  #[class(type)]
  #[error("{0}")]
  Type(String),
  #[class("DOMExceptionSyntaxError")]
  #[error("{0}")]
  Syntax(String),
  #[class("DOMExceptionInvalidAccessError")]
  #[error("{0}")]
  InvalidAccess(String),
  #[class("DOMExceptionInvalidStateError")]
  #[error("{0}")]
  InvalidState(String),
  #[class("DOMExceptionOperationError")]
  #[error("{0}")]
  Operation(String),
  #[class("DOMExceptionInvalidModificationError")]
  #[error("{0}")]
  InvalidModification(String),
  #[class("DOMExceptionNotSupportedError")]
  #[error("{0}")]
  NotSupported(String),
  #[class("NotCapable")]
  #[error("{0}")]
  Permission(String),
  /// `dodo_webrtc_host::ErrorKind::Internal`: a failure no W3C class fits.
  #[class(generic)]
  #[error("{0}")]
  Internal(String),
  #[class(inherit)]
  #[error(transparent)]
  PermissionCheck(#[from] deno_permissions::PermissionCheckError),
  #[class(inherit)]
  #[error(transparent)]
  Resource(#[from] deno_core::error::ResourceError),
}

/// Each `dodo_webrtc_host` error kind as the class the extension throws.
impl From<dodo_webrtc_host::Error> for WebRtcError {
  fn from(e: dodo_webrtc_host::Error) -> Self {
    use dodo_webrtc_host::ErrorKind as K;
    let message = e.message;
    match e.kind {
      K::Type => Self::Type(message),
      K::Syntax => Self::Syntax(message),
      K::InvalidAccess => Self::InvalidAccess(message),
      K::InvalidState => Self::InvalidState(message),
      K::Operation => Self::Operation(message),
      K::InvalidModification => Self::InvalidModification(message),
      K::NotSupported => Self::NotSupported(message),
      K::NotCapable => Self::Permission(message),
      // `ErrorKind` is non-exhaustive: a kind added later is internal until
      // it gets a class of its own here.
      _ => Self::Internal(message),
    }
  }
}

/// A gate over this isolate's permissions.
fn permissions_gate(state: &OpState) -> Rc<PermissionsGate> {
  Rc::new(PermissionsGate::new(
    state.borrow::<PermissionsContainer>().clone(),
  ))
}

/// A received payload handed to V8 without a copy (the engine's `Bytes` is
/// unique by then).
fn js_buffer(payload: Payload) -> ToJsBuffer {
  ToJsBuffer::from(Vec::from(payload.into_bytes()))
}

struct PeerResource(Rc<Peer>);

impl Resource for PeerResource {
  fn name(&self) -> std::borrow::Cow<'_, str> {
    "rtcPeerConnection".into()
  }

  fn close(self: Rc<Self>) {
    self.0.close();
  }
}

fn peer(state: &OpState, rid: ResourceId) -> Result<Rc<Peer>, WebRtcError> {
  Ok(state.resource_table.get::<PeerResource>(rid)?.0.clone())
}

/// Parses and permission-checks `RTCConfiguration.iceServers`: each URL's
/// host and port before DNS, a refusal being the `PermissionCheckError`
/// itself (`NotCapable`, or the prompt's own error), as `Deno.connect`
/// throws. The engine asks its gate again for each server's host and its
/// resolved address when it uses the server.
fn ice_server_specs(
  state: &OpState,
  servers: &[IceServerArg],
) -> Result<Vec<IceServerSpec>, WebRtcError> {
  let specs = dodo_webrtc_host::parse_ice_servers(servers)?;
  let mut permissions = state.borrow::<PermissionsContainer>().clone();
  for spec in &specs {
    permissions.check_net(&(spec.host.as_str(), Some(spec.port)), API_NAME)?;
  }
  Ok(specs)
}

/// The TLS configuration when a server needs one (`turns:` / `stuns:`).
fn tls_for(
  state: &OpState,
  specs: &[IceServerSpec],
) -> Result<Option<Arc<rustls::ClientConfig>>, WebRtcError> {
  if dodo_webrtc_host::needs_tls(specs) {
    Ok(Some(tls_config(state)?))
  } else {
    Ok(None)
  }
}

#[op2(stack_trace)]
#[smi]
fn op_webrtc_pc_create(
  state: &mut OpState,
  #[serde] config: ConfigArg,
) -> Result<ResourceId, WebRtcError> {
  let specs = ice_server_specs(state, &config.ice_servers)?;
  let tls = tls_for(state, &specs)?;
  let mut certificates = Vec::new();
  let now = std::time::SystemTime::now();
  for id in &config.certificates {
    let cert = certificate_store(state).get(*id)?;
    // The constructor checks `expires` against `Date.now()` first; a
    // certificate that expired since, by this clock, is the same
    // InvalidAccessError, never the engine's OperationError.
    if cert.expires <= now {
      return Err(WebRtcError::InvalidAccess(
        "an RTCCertificate has expired".to_string(),
      ));
    }
    certificates.push(cert);
  }
  let network = match config.network {
    Some(rid) => {
      Some(state.resource_table.get::<NetworkResource>(rid)?.0.clone())
    }
    None => None,
  };
  if network.as_ref().is_some_and(|n| n.is_closed()) {
    return Err(WebRtcError::InvalidState(
      "The Deno.webrtc.Network is closed".to_string(),
    ));
  }
  let peer = Peer::new(
    PeerOptions {
      ice_servers: specs,
      relay_only: config.relay_only(),
      tls,
      certificates,
      bundle_policy: config.bundle_policy(),
      network,
    },
    permissions_gate(state),
    Rc::new(DenoNetIo),
  )?;
  Ok(state.resource_table.add(PeerResource(peer)))
}

/// The TLS client configuration for `turns:` servers: the runtime's root
/// store and `--unsafely-ignore-certificate-errors`, as `Deno.connectTls`.
fn tls_config(
  state: &OpState,
) -> Result<Arc<rustls::ClientConfig>, WebRtcError> {
  let root_cert_store = state
    .borrow::<DefaultTlsOptions>()
    .root_cert_store()
    .map_err(|e| WebRtcError::Operation(e.to_string()))?;
  let unsafely_ignore_certificate_errors = state
    .try_borrow::<UnsafelyIgnoreCertificateErrors>()
    .and_then(|it| it.0.clone());
  let config =
    deno_tls::create_client_config(deno_tls::TlsClientConfigOptions {
      root_cert_store,
      ca_certs: vec![],
      unsafely_ignore_certificate_errors,
      unsafely_disable_hostname_verification: false,
      cert_chain_and_key: deno_tls::TlsKeys::Null,
      socket_use: deno_tls::SocketUse::GeneralSsl,
    })
    .map_err(|e| WebRtcError::Operation(e.to_string()))?;
  Ok(Arc::new(config))
}

#[op2]
#[string]
fn op_webrtc_pc_create_offer(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  ice_restart: bool,
) -> Result<String, WebRtcError> {
  Ok(peer(state, rid)?.create_offer(ice_restart)?)
}

#[op2]
#[string]
fn op_webrtc_pc_create_answer(
  state: &mut OpState,
  #[smi] rid: ResourceId,
) -> Result<String, WebRtcError> {
  Ok(peer(state, rid)?.create_answer()?)
}

#[op2(fast)]
fn op_webrtc_pc_set_local_description(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  #[string] kind: String,
  #[string] sdp: String,
) -> Result<(), WebRtcError> {
  Ok(peer(state, rid)?.set_local_description(&kind, sdp)?)
}

/// Two-phase: returns the operation's id, and its outcome (the description
/// applied, a refused candidate's NotCapable, or the engine's error) is the
/// connection's `opdone` event for that id. This front end's gate answers
/// at once, so the `opdone` is queued before the op returns. A thrown error
/// is an argument error (a closed connection, an oversized description, an
/// invalid type).
#[op2(fast)]
fn op_webrtc_pc_set_remote_description(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  #[string] kind: String,
  #[string] sdp: String,
) -> Result<u32, WebRtcError> {
  Ok(peer(state, rid)?.set_remote_description(&kind, sdp)?)
}

/// Two-phase, as `op_webrtc_pc_set_remote_description`.
#[op2(stack_trace)]
fn op_webrtc_pc_add_ice_candidate(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  #[serde] candidate: CandidateArg,
) -> Result<u32, WebRtcError> {
  Ok(peer(state, rid)?.add_ice_candidate(
    candidate.candidate,
    candidate.sdp_mid,
    candidate.sdp_m_line_index,
    candidate.username_fragment,
  )?)
}

#[op2]
#[serde]
fn op_webrtc_pc_descriptions(
  state: &mut OpState,
  #[smi] rid: ResourceId,
) -> Result<PeerDescriptions, WebRtcError> {
  Ok(peer(state, rid)?.descriptions())
}

#[op2]
#[serde]
fn op_webrtc_pc_create_data_channel(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  #[serde] arg: DataChannelArg,
) -> Result<CreatedChannel, WebRtcError> {
  let peer = peer(state, rid)?;
  if peer.is_closed() {
    return Err(WebRtcError::InvalidState(
      "RTCPeerConnection is closed".to_string(),
    ));
  }
  let init = arg.to_init()?;
  let (channel, id) = peer.create_data_channel(&arg.label, init)?;
  Ok(CreatedChannel { channel, id })
}

#[op2]
#[serde]
async fn op_webrtc_pc_next_events(
  state: Rc<RefCell<OpState>>,
  #[smi] rid: ResourceId,
) -> Result<Option<Vec<JsEvent<ToJsBuffer>>>, WebRtcError> {
  let peer = {
    let state = state.borrow();
    match state.resource_table.get::<PeerResource>(rid) {
      Ok(r) => r.0.clone(),
      Err(_) => return Ok(None),
    }
  };
  Ok(peer.next_events().await.map(|events| {
    events
      .into_iter()
      .map(|e| e.map_payload(js_buffer))
      .collect()
  }))
}

/// `getStats(selector)`: with `selected`, `key` names a transceiver whose
/// sender (`sender`) or receiver is the selector; else the whole connection.
#[op2]
#[serde]
fn op_webrtc_pc_get_stats(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
  selected: bool,
  sender: bool,
) -> Result<Vec<serde_json::Value>, WebRtcError> {
  Ok(peer(state, rid)?.stats(selected.then_some((key, sender)))?)
}

/// `RTCSctpTransport.maxMessageSize`, or 0 before SCTP is up.
#[op2(fast)]
fn op_webrtc_pc_max_message_size(
  state: &mut OpState,
  #[smi] rid: ResourceId,
) -> Result<u32, WebRtcError> {
  Ok(peer(state, rid)?.max_message_size().unwrap_or(0))
}

#[op2(fast)]
fn op_webrtc_pc_close(
  state: &mut OpState,
  #[smi] rid: ResourceId,
) -> Result<(), WebRtcError> {
  if let Ok(resource) = state.resource_table.take::<PeerResource>(rid) {
    resource.0.close();
  }
  Ok(())
}

/// Sends a message; returns the channel's buffered amount after it.
#[op2(fast)]
fn op_webrtc_dc_send(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  #[smi] channel: u32,
  text: bool,
  #[buffer] data: &[u8],
) -> Result<u32, WebRtcError> {
  Ok(peer(state, rid)?.send(channel, text, data)?)
}

/// `RTCDataChannel.id` while it is still null on the JavaScript side: the
/// stream id the engine has assigned since, or -1 for none yet.
#[op2(fast)]
fn op_webrtc_dc_id(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  #[smi] channel: u32,
) -> i32 {
  match state.resource_table.get::<PeerResource>(rid) {
    Ok(r) => r.0.data_channel_id(channel).map_or(-1, i32::from),
    Err(_) => -1,
  }
}

#[op2(fast)]
fn op_webrtc_dc_set_low_threshold(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  #[smi] channel: u32,
  threshold: u32,
) -> Result<(), WebRtcError> {
  peer(state, rid)?.set_buffered_amount_low_threshold(channel, threshold);
  Ok(())
}

#[op2(fast)]
fn op_webrtc_dc_close(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  #[smi] channel: u32,
) -> Result<(), WebRtcError> {
  peer(state, rid)?.close_data_channel(channel);
  Ok(())
}

// --- RTCCertificate --------------------------------------------------------

/// The `RTCCertificate`s of an isolate, by id (`dodo_webrtc_host::CertificateStore`):
/// an entry goes when its `RTCCertificate` is garbage collected (a
/// `FinalizationRegistry` in `01_webrtc.js`); a connection keeps its own
/// copy.
fn certificate_store(state: &mut OpState) -> &mut CertificateStore {
  if state.try_borrow::<CertificateStore>().is_none() {
    state.put(CertificateStore::default());
  }
  state.borrow_mut::<CertificateStore>()
}

#[op2(fast)]
fn op_webrtc_certificate_drop(state: &mut OpState, id: u32) {
  certificate_store(state).remove(id);
}

/// `generateCertificate`: the key is made off the isolate's thread (an RSA
/// key takes a while).
#[op2]
#[serde]
async fn op_webrtc_generate_certificate(
  state: Rc<RefCell<OpState>>,
  #[serde] alg: KeygenArg,
  expires_at_ms: f64,
) -> Result<CertificateInfo, WebRtcError> {
  let cert = tokio::task::spawn_blocking(move || {
    dodo_webrtc_host::generate_certificate(&alg, expires_at_ms)
  })
  .await
  .map_err(|e| WebRtcError::Operation(e.to_string()))??;
  Ok(certificate_store(&mut state.borrow_mut()).insert(cert)?)
}

/// `Deno.webrtc.exportCertificate`: the key and certificate as PEM, with
/// the `expires` time, to keep a server's DTLS fingerprint across restarts.
#[op2]
#[string]
fn op_webrtc_certificate_to_pem(
  state: &mut OpState,
  id: u32,
) -> Result<String, WebRtcError> {
  let cert = certificate_store(state).get(id)?;
  Ok(dodo_webrtc_host::certificate_to_pem(&cert)?)
}

#[op2]
#[serde]
fn op_webrtc_certificate_from_pem(
  state: &mut OpState,
  #[string] pem: String,
) -> Result<CertificateInfo, WebRtcError> {
  let cert = dodo_webrtc_host::certificate_from_pem(&pem)?;
  Ok(certificate_store(state).insert(cert)?)
}

// --- Media -----------------------------------------------------------------

#[op2]
#[serde]
fn op_webrtc_capabilities(
  #[string] kind: String,
  sender: bool,
) -> Result<Option<media_types::Capabilities>, WebRtcError> {
  Ok(media_types::capabilities(&kind, sender)?)
}

#[op2]
fn op_webrtc_pc_add_transceiver(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  #[serde] arg: media_types::TransceiverArg,
) -> Result<u32, WebRtcError> {
  Ok(peer(state, rid)?.add_transceiver(arg)?)
}

#[op2]
fn op_webrtc_pc_attach_track(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
  #[serde] track: media_types::TrackArg,
  #[serde] streams: Vec<String>,
) -> Result<(), WebRtcError> {
  Ok(peer(state, rid)?.attach_track(key, track, streams)?)
}

#[op2]
#[serde]
fn op_webrtc_pc_transceivers(
  state: &mut OpState,
  #[smi] rid: ResourceId,
) -> Result<Vec<media_types::TransceiverInfo>, WebRtcError> {
  Ok(peer(state, rid)?.transceivers()?)
}

#[op2(fast)]
fn op_webrtc_transceiver_set_direction(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
  #[string] direction: String,
) -> Result<(), WebRtcError> {
  Ok(peer(state, rid)?.set_transceiver_direction(key, &direction)?)
}

#[op2(fast)]
fn op_webrtc_transceiver_stop(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
) -> Result<(), WebRtcError> {
  Ok(peer(state, rid)?.stop_transceiver(key)?)
}

#[op2]
fn op_webrtc_transceiver_set_codec_preferences(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
  #[serde] codecs: Vec<media_types::CodecArg>,
) -> Result<(), WebRtcError> {
  Ok(peer(state, rid)?.set_codec_preferences(key, codecs)?)
}

// wpt100:hdrext
#[op2]
fn op_webrtc_transceiver_set_header_extensions(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
  #[serde] uris: Vec<String>,
) -> Result<(), WebRtcError> {
  Ok(peer(state, rid)?.set_header_extensions_to_negotiate(key, uris)?)
}

// wpt100:hdrext
#[op2(fast)]
fn op_webrtc_pc_set_negotiation_options(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  #[string] rtp_header_encryption_policy: String,
  always_negotiate_data_channels: bool,
) -> Result<(), WebRtcError> {
  Ok(peer(state, rid)?.set_negotiation_options(
    &rtp_header_encryption_policy,
    always_negotiate_data_channels,
  )?)
}

/// The sender's new track is an `EncodedMediaTrack` of `codec` (what its
/// frames are in), or `null`: another track or none.
#[op2]
fn op_webrtc_sender_set_track_codec(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
  #[serde] codec: Option<media_types::CodecArg>,
) -> Result<(), WebRtcError> {
  Ok(peer(state, rid)?.set_sender_track_codec(key, codec)?)
}

#[op2(fast)]
fn op_webrtc_sender_set_paused(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
  paused: bool,
) -> Result<(), WebRtcError> {
  Ok(peer(state, rid)?.set_sender_paused(key, paused)?)
}

#[op2]
fn op_webrtc_sender_set_streams(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
  #[serde] streams: Vec<String>,
) -> Result<(), WebRtcError> {
  Ok(peer(state, rid)?.set_sender_streams(key, streams)?)
}

#[op2]
#[serde]
fn op_webrtc_sender_parameters(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
) -> Result<serde_json::Value, WebRtcError> {
  Ok(peer(state, rid)?.sender_parameters(key)?)
}

#[op2]
#[serde]
fn op_webrtc_receiver_parameters(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
) -> Result<serde_json::Value, WebRtcError> {
  Ok(peer(state, rid)?.receiver_parameters(key)?)
}

#[op2]
#[serde]
fn op_webrtc_receiver_sources(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
  contributing: bool,
) -> Result<Vec<serde_json::Value>, WebRtcError> {
  Ok(peer(state, rid)?.receiver_sources(key, contributing)?)
}

#[op2(fast)]
fn op_webrtc_sender_write_rtp(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
  #[buffer] data: &[u8],
) -> Result<bool, WebRtcError> {
  Ok(peer(state, rid)?.write_rtp(key, data)?)
}

#[op2(fast)]
fn op_webrtc_sender_write_frame(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
  #[buffer] data: &[u8],
  duration_ms: f64,
) -> Result<bool, WebRtcError> {
  Ok(peer(state, rid)?.write_frame(key, data, duration_ms)?)
}

#[op2(fast)]
fn op_webrtc_sender_write_fake(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
  stereo: bool,
) -> Result<bool, WebRtcError> {
  Ok(peer(state, rid)?.write_fake(key, stereo)?)
}

/// A fake device's next frame for a sender with an encoded transform (it
/// is written later with `op_webrtc_sender_write_frame_at`).
#[op2]
#[serde]
fn op_webrtc_sender_fake_frame(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
  stereo: bool,
) -> Result<Option<media_types::FakeFrame<ToJsBuffer>>, WebRtcError> {
  Ok(
    peer(state, rid)?
      .fake_frame(key, stereo)?
      .map(|f| f.map_payload(js_buffer)),
  )
}

/// Takes the RTP timestamp of a sender's next frame, for an encoded
/// transform's frame; null before negotiation.
#[op2]
#[serde]
fn op_webrtc_sender_reserve_frame(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
  duration_ms: f64,
) -> Result<Option<media_types::SenderFrameInfo>, WebRtcError> {
  Ok(peer(state, rid)?.reserve_frame(key, duration_ms)?)
}

/// Writes an encoded transform's frame at the RTP timestamp it reserved.
#[op2(fast)]
fn op_webrtc_sender_write_frame_at(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
  #[buffer] data: &[u8],
  duration_ms: f64,
  rtp_timestamp: u32,
) -> Result<bool, WebRtcError> {
  Ok(peer(state, rid)?.write_frame_at(key, data, duration_ms, rtp_timestamp)?)
}

/// `receiver.transform` set or cleared: the receiver's frames are
/// delivered as `encodedframe` events while it is set.
#[op2(fast)]
fn op_webrtc_receiver_transform(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
  on: bool,
) -> Result<(), WebRtcError> {
  Ok(peer(state, rid)?.set_receiver_transform(key, on)?)
}

/// Whether `navigator.mediaDevices` has its fake devices
/// (`DENO_FAKE_MEDIA_DEVICES=1`).
#[op2(fast)]
fn op_webrtc_fake_media_devices() -> bool {
  dodo_webrtc_host::fake_media_devices()
}

#[op2(fast)]
fn op_webrtc_receiver_read_rtp(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
  on: bool,
) -> Result<(), WebRtcError> {
  Ok(peer(state, rid)?.set_receiver_read_rtp(key, on)?)
}

// wpt100:mediasink
/// `Deno.webrtc.readFrames()`: whether a receiver's frames are put together
/// and delivered (`mediaframe` events).
#[op2(fast)]
fn op_webrtc_receiver_read_frames(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
  on: bool,
) -> Result<(), WebRtcError> {
  Ok(peer(state, rid)?.set_receiver_read_frames(key, on)?)
}

/// A receiver's track was muted (its remote side stopped sending): the next
/// RTP packet unmutes it again (`trackunmute`).
#[op2(fast)]
fn op_webrtc_receiver_muted(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
  generation: u32,
) -> Result<(), WebRtcError> {
  Ok(peer(state, rid)?.set_receiver_muted(key, generation)?)
}

/// `RTCDTMFSender`: one telephone event.
#[op2(fast)]
fn op_webrtc_sender_send_dtmf(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
  event: u32,
  duration_ms: u32,
) -> Result<bool, WebRtcError> {
  Ok(peer(state, rid)?.send_dtmf(key, event, duration_ms)?)
}

#[op2(fast)]
fn op_webrtc_receiver_request_key_frame(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  key: u32,
) -> Result<bool, WebRtcError> {
  Ok(peer(state, rid)?.request_key_frame(key)?)
}

/// `setConfiguration`: new ICE servers and policy, for the next gathering
/// (an ICE restart).
#[op2(stack_trace)]
fn op_webrtc_pc_set_ice_servers(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  #[serde] config: ConfigArg,
) -> Result<(), WebRtcError> {
  let specs = ice_server_specs(state, &config.ice_servers)?;
  let tls = tls_for(state, &specs)?;
  peer(state, rid)?.set_ice_servers(specs, config.relay_only(), tls);
  Ok(())
}

/// The selected candidate pair's (local, remote) addresses, once the
/// connection has sent on one.
#[op2]
#[serde]
fn op_webrtc_pc_selected_pair(
  state: &mut OpState,
  #[smi] rid: ResourceId,
) -> Result<Option<(String, String, &'static str)>, WebRtcError> {
  let peer = peer(state, rid)?;
  let protocol = if peer.selected_is_tcp() { "tcp" } else { "udp" };
  Ok(
    peer
      .selected_pair()
      .map(|(l, r)| (l.to_string(), r.to_string(), protocol)),
  )
}

/// The ICE agent's selected candidate pair (W3C webrtc-pc 5.6
/// `getSelectedCandidatePair()`), with each candidate's fields; `None` until
/// ICE has selected one.
#[op2]
#[serde]
fn op_webrtc_pc_ice_selected_pair(
  state: &mut OpState,
  #[smi] rid: ResourceId,
) -> Result<Option<SelectedPair>, WebRtcError> {
  Ok(peer(state, rid)?.ice_selected_pair())
}

// --- RTCIceTransport (W3C webrtc-ice) ---------------------------------------
// wpt100:ice: the standalone transport of `new RTCIceTransport()`.

struct IceTransportResource(Rc<IceTransport>);

impl Resource for IceTransportResource {
  fn name(&self) -> std::borrow::Cow<'_, str> {
    "rtcIceTransport".into()
  }

  fn close(self: Rc<Self>) {
    self.0.stop();
  }
}

fn ice_transport(
  state: &OpState,
  rid: ResourceId,
) -> Result<Rc<IceTransport>, WebRtcError> {
  Ok(
    state
      .resource_table
      .get::<IceTransportResource>(rid)?
      .0
      .clone(),
  )
}

#[op2(fast)]
#[smi]
fn op_webrtc_ice_create(
  state: &mut OpState,
) -> Result<ResourceId, WebRtcError> {
  let transport =
    IceTransport::new(permissions_gate(state), Rc::new(DenoNetIo))?;
  Ok(state.resource_table.add(IceTransportResource(transport)))
}

/// `(usernameFragment, password)`.
#[op2]
#[serde]
fn op_webrtc_ice_local_parameters(
  state: &mut OpState,
  #[smi] rid: ResourceId,
) -> Result<(String, String), WebRtcError> {
  Ok(ice_transport(state, rid)?.local_parameters())
}

/// `gather()`; the ICE servers are validated by `ice_server_specs` (the
/// permission and syntax checks a connection makes) but not used yet.
#[op2]
fn op_webrtc_ice_gather(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  #[serde] ice_servers: Vec<IceServerArg>,
  relay_only: bool,
) -> Result<(), WebRtcError> {
  let transport = ice_transport(state, rid)?;
  ice_server_specs(state, &ice_servers)?;
  Ok(transport.gather(relay_only)?)
}

#[op2(fast)]
fn op_webrtc_ice_start(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  #[string] ufrag: String,
  #[string] pwd: String,
  controlling: bool,
) -> Result<(), WebRtcError> {
  Ok(ice_transport(state, rid)?.start(ufrag, pwd, controlling)?)
}

#[op2(fast)]
fn op_webrtc_ice_add_remote_candidate(
  state: &mut OpState,
  #[smi] rid: ResourceId,
  #[string] candidate: String,
) -> Result<(), WebRtcError> {
  Ok(ice_transport(state, rid)?.add_remote_candidate(&candidate)?)
}

#[op2]
#[serde]
fn op_webrtc_ice_selected_pair(
  state: &mut OpState,
  #[smi] rid: ResourceId,
) -> Result<Option<SelectedPair>, WebRtcError> {
  Ok(ice_transport(state, rid)?.selected_pair())
}

#[op2(fast)]
fn op_webrtc_ice_stop(state: &mut OpState, #[smi] rid: ResourceId) {
  if let Ok(resource) = state.resource_table.take::<IceTransportResource>(rid) {
    resource.0.stop();
  }
}

#[op2]
#[serde]
async fn op_webrtc_ice_next_events(
  state: Rc<RefCell<OpState>>,
  #[smi] rid: ResourceId,
) -> Result<Option<Vec<IceEvent>>, WebRtcError> {
  let transport = {
    let state = state.borrow();
    match state.resource_table.get::<IceTransportResource>(rid) {
      Ok(r) => r.0.clone(),
      Err(_) => return Ok(None),
    }
  };
  Ok(transport.next_events().await)
}

// --- Deno.webrtc.Network ---------------------------------------------------

struct NetworkResource(Rc<Network>);

impl Resource for NetworkResource {
  fn name(&self) -> std::borrow::Cow<'_, str> {
    "rtcNetwork".into()
  }

  fn close(self: Rc<Self>) {
    self.0.close();
  }
}

/// `Deno.webrtc.createNetwork(options)`. A `port` network binds its shared
/// sockets now (each bind needs the listen permission for its address).
/// Synchronous: `Network::new` asks the gate synchronously, which this front
/// end's gate always answers (`Network::create`, its asynchronous form, is
/// for a gate that may answer later).
#[op2(stack_trace)]
#[smi]
fn op_webrtc_network_create(
  state: &mut OpState,
  #[serde] arg: NetworkArg,
) -> Result<ResourceId, WebRtcError> {
  let options = NetworkOptions::parse(arg)?;
  let gate = permissions_gate(state);
  let network = Network::new(options, &*gate, &DenoNetIo)?;
  Ok(state.resource_table.add(NetworkResource(network)))
}

#[op2]
#[serde]
fn op_webrtc_network_addresses(
  state: &mut OpState,
  #[smi] rid: ResourceId,
) -> Result<Vec<String>, WebRtcError> {
  Ok(
    state
      .resource_table
      .get::<NetworkResource>(rid)?
      .0
      .addresses(),
  )
}

#[op2]
#[serde]
fn op_webrtc_network_tcp_addresses(
  state: &mut OpState,
  #[smi] rid: ResourceId,
) -> Result<Vec<String>, WebRtcError> {
  Ok(
    state
      .resource_table
      .get::<NetworkResource>(rid)?
      .0
      .tcp_addresses(),
  )
}

/// `Deno.webrtc.setLogLevel(level)`.
#[op2(fast)]
fn op_webrtc_set_log_level(#[string] level: &str) -> Result<(), WebRtcError> {
  Ok(set_engine_log_level(level)?)
}

#[op2(fast)]
fn op_webrtc_network_close(
  state: &mut OpState,
  #[smi] rid: ResourceId,
) -> Result<(), WebRtcError> {
  if let Ok(resource) = state.resource_table.take::<NetworkResource>(rid) {
    resource.0.close();
  }
  Ok(())
}

#[cfg(test)]
mod tests;
