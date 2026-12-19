// Copyright 2018-2026 the Deno authors. MIT license.
// Copyright 2018-2026 the Deno authors. MIT license.

// WebRTC front end A: the built-in one. 01_webrtc.js to 06_identity.js are
// factories over a `transport` (the WebRTC ops) and an `env` (everything
// else); 01_webrtc.js describes both. This module passes `core.ops` as the
// transport and the runtime's internal modules as the env, and makes each
// factory's instance once, on first use: `module("webrtc")` is what
// `core.loadExtScript("ext:deno_webrtc/01_webrtc.js")` returned before,
// and so on for "mediaDevices", "encodedTransform", "sframe", "transfer"
// and "identity". Nothing runs at load but building the two objects, and
// the env's members load their modules only when a factory reads them, as
// the files' own loads did.

/// <reference path="../../core/internal.d.ts" />

(function () {
const { core, internals, primordials } = __bootstrap;
const {
  op_base64_encode_from_buffer,
  op_message_port_recv_message_sync,
  op_void_async_deferred,
  op_webrtc_capabilities,
  op_webrtc_certificate_drop,
  op_webrtc_certificate_from_pem,
  op_webrtc_certificate_to_pem,
  op_webrtc_dc_close,
  op_webrtc_dc_id,
  op_webrtc_dc_send,
  op_webrtc_dc_set_low_threshold,
  op_webrtc_fake_media_devices,
  op_webrtc_generate_certificate,
  op_webrtc_ice_add_remote_candidate,
  op_webrtc_ice_create,
  op_webrtc_ice_gather,
  op_webrtc_ice_local_parameters,
  op_webrtc_ice_next_events,
  op_webrtc_ice_selected_pair,
  op_webrtc_ice_start,
  op_webrtc_ice_stop,
  op_webrtc_network_addresses,
  op_webrtc_network_close,
  op_webrtc_network_create,
  op_webrtc_network_tcp_addresses,
  op_webrtc_pc_add_ice_candidate,
  op_webrtc_pc_add_transceiver,
  op_webrtc_pc_attach_track,
  op_webrtc_pc_close,
  op_webrtc_pc_create,
  op_webrtc_pc_create_answer,
  op_webrtc_pc_create_data_channel,
  op_webrtc_pc_create_offer,
  op_webrtc_pc_descriptions,
  op_webrtc_pc_get_stats,
  op_webrtc_pc_ice_selected_pair,
  op_webrtc_pc_next_events,
  op_webrtc_pc_selected_pair,
  op_webrtc_pc_set_ice_servers,
  op_webrtc_pc_set_local_description,
  op_webrtc_pc_set_negotiation_options,
  op_webrtc_pc_set_remote_description,
  op_webrtc_pc_transceivers,
  op_webrtc_receiver_muted,
  op_webrtc_receiver_parameters,
  op_webrtc_receiver_read_frames,
  op_webrtc_receiver_read_rtp,
  op_webrtc_receiver_request_key_frame,
  op_webrtc_receiver_sources,
  op_webrtc_receiver_transform,
  op_webrtc_sender_fake_frame,
  op_webrtc_sender_parameters,
  op_webrtc_sender_send_dtmf,
  op_webrtc_sender_set_paused,
  op_webrtc_sender_set_streams,
  op_webrtc_sender_set_track_codec,
  op_webrtc_sender_write_fake,
  op_webrtc_sender_write_frame,
  op_webrtc_sender_write_frame_at,
  op_webrtc_sender_write_rtp,
  op_webrtc_set_log_level,
  op_webrtc_transceiver_set_codec_preferences,
  op_webrtc_transceiver_set_direction,
  op_webrtc_transceiver_set_header_extensions,
  op_webrtc_transceiver_stop,
} = core.ops;
const { ObjectFreeze } = primordials;

const transport = ObjectFreeze({
  __proto__: null,
  op_webrtc_capabilities,
  op_webrtc_certificate_drop,
  op_webrtc_certificate_from_pem,
  op_webrtc_certificate_to_pem,
  op_webrtc_dc_close,
  op_webrtc_dc_id,
  op_webrtc_dc_send,
  op_webrtc_dc_set_low_threshold,
  op_webrtc_fake_media_devices,
  op_webrtc_generate_certificate,
  op_webrtc_ice_add_remote_candidate,
  op_webrtc_ice_create,
  op_webrtc_ice_gather,
  op_webrtc_ice_local_parameters,
  op_webrtc_ice_next_events,
  op_webrtc_ice_selected_pair,
  op_webrtc_ice_start,
  op_webrtc_ice_stop,
  op_webrtc_network_addresses,
  op_webrtc_network_close,
  op_webrtc_network_create,
  op_webrtc_network_tcp_addresses,
  op_webrtc_pc_add_ice_candidate,
  op_webrtc_pc_add_transceiver,
  op_webrtc_pc_attach_track,
  op_webrtc_pc_close,
  op_webrtc_pc_create,
  op_webrtc_pc_create_answer,
  op_webrtc_pc_create_data_channel,
  op_webrtc_pc_create_offer,
  op_webrtc_pc_descriptions,
  op_webrtc_pc_get_stats,
  op_webrtc_pc_ice_selected_pair,
  op_webrtc_pc_next_events,
  op_webrtc_pc_selected_pair,
  op_webrtc_pc_set_ice_servers,
  op_webrtc_pc_set_local_description,
  op_webrtc_pc_set_negotiation_options,
  op_webrtc_pc_set_remote_description,
  op_webrtc_pc_transceivers,
  op_webrtc_receiver_muted,
  op_webrtc_receiver_parameters,
  op_webrtc_receiver_read_frames,
  op_webrtc_receiver_read_rtp,
  op_webrtc_receiver_request_key_frame,
  op_webrtc_receiver_sources,
  op_webrtc_receiver_transform,
  op_webrtc_sender_fake_frame,
  op_webrtc_sender_parameters,
  op_webrtc_sender_send_dtmf,
  op_webrtc_sender_set_paused,
  op_webrtc_sender_set_streams,
  op_webrtc_sender_set_track_codec,
  op_webrtc_sender_write_fake,
  op_webrtc_sender_write_frame,
  op_webrtc_sender_write_frame_at,
  op_webrtc_sender_write_rtp,
  op_webrtc_set_log_level,
  op_webrtc_transceiver_set_codec_preferences,
  op_webrtc_transceiver_set_direction,
  op_webrtc_transceiver_set_header_extensions,
  op_webrtc_transceiver_stop,
});

// `core.loadExtScript` keeps what each module returned, so the getters load
// a module once, when a factory first reads one of its members.
const load = (specifier) => core.loadExtScript(specifier);
const event = () => load("ext:deno_web/02_event.js");
const timers = () => load("ext:deno_web/02_timers.js");
const streams = () => load("ext:deno_web/06_streams.js");
const messagePort = () => load("ext:deno_web/13_message_port.js");
const cryptoMod = () => load("ext:deno_crypto/00_crypto.js");

const env = ObjectFreeze({
  __proto__: null,
  primordials,
  internals,
  core: ObjectFreeze({
    __proto__: null,
    encode: core.encode,
    decode: core.decode,
    isAnyArrayBuffer: core.isAnyArrayBuffer,
    isDataView: core.isDataView,
    hostObjectBrand: core.hostObjectBrand,
    NotCapable: core.NotCapable,
    createSystemTimer: core.createSystemTimer,
    refOpPromise: core.refOpPromise,
    unrefOpPromise: core.unrefOpPromise,
    getTransferableResource: core.getTransferableResource,
  }),
  ops: ObjectFreeze({
    __proto__: null,
    op_base64_encode_from_buffer,
    op_message_port_recv_message_sync,
    op_void_async_deferred,
  }),
  get webidl() {
    return load("ext:deno_webidl/00_webidl.js");
  },
  get DOMException() {
    return load("ext:deno_web/01_dom_exception.js").DOMException;
  },
  get defineEventHandler() {
    return event().defineEventHandler;
  },
  get Event() {
    return event().Event;
  },
  get EventTarget() {
    return event().EventTarget;
  },
  get MessageEvent() {
    return event().MessageEvent;
  },
  get reportException() {
    return event().reportException;
  },
  get setIsTrusted() {
    return event().setIsTrusted;
  },
  get Blob() {
    return load("ext:deno_web/09_file.js").Blob;
  },
  get BlobPrototype() {
    return load("ext:deno_web/09_file.js").BlobPrototype;
  },
  get performance() {
    return load("ext:deno_web/15_performance.js").performance;
  },
  get setTimeout() {
    return timers().setTimeout;
  },
  get clearTimeout() {
    return timers().clearTimeout;
  },
  get setInterval() {
    return timers().setInterval;
  },
  get clearInterval() {
    return timers().clearInterval;
  },
  get unrefTimer() {
    return timers().unrefTimer;
  },
  get ReadableStream() {
    return streams().ReadableStream;
  },
  get WritableStream() {
    return streams().WritableStream;
  },
  get TransformStream() {
    return streams().TransformStream;
  },
  get MessageChannel() {
    return messagePort().MessageChannel;
  },
  get markNotSerializable() {
    return messagePort().markNotSerializable;
  },
  get deserializeJsMessageData() {
    return messagePort().deserializeJsMessageData;
  },
  get getMessagePortId() {
    return messagePort().getMessagePortId;
  },
  get WorkerGlobalScope() {
    return load("ext:deno_web/04_global_interfaces.js").WorkerGlobalScope;
  },
  get crypto() {
    return cryptoMod().crypto;
  },
  get CryptoKey() {
    return cryptoMod().CryptoKey;
  },
  get URL() {
    return load("ext:deno_web/00_url.js").URL;
  },
  get atob() {
    return load("ext:deno_web/05_base64.js").atob;
  },
  get getLocationHref() {
    return load("ext:deno_web/12_location.js").getLocationHref;
  },
  // The runtime's own fetch and Worker (not the globals an application can
  // replace).
  loadFetch: () => load("ext:deno_fetch/26_fetch.js"),
  loadWorkers: () => load("ext:runtime/11_workers.js"),
  module,
});

const FACTORIES = {
  __proto__: null,
  webrtc: ["ext:deno_webrtc/01_webrtc.js", "createWebRtc"],
  mediaDevices: ["ext:deno_webrtc/02_media_devices.js", "createMediaDevices"],
  encodedTransform: [
    "ext:deno_webrtc/03_encoded_transform.js",
    "createEncodedTransform",
  ],
  sframe: ["ext:deno_webrtc/04_sframe.js", "createSFrame"],
  transfer: ["ext:deno_webrtc/05_transfer.js", "createTransfer"],
  identity: ["ext:deno_webrtc/06_identity.js", "createIdentity"],
};
const instances = { __proto__: null };

function module(name) {
  let instance = instances[name];
  if (instance === undefined) {
    const { 0: specifier, 1: factory } = FACTORIES[name];
    instance = load(specifier)[factory](transport, env);
    instances[name] = instance;
  }
  return instance;
}

return { module };
})();
