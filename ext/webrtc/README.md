# deno_webrtc

WebRTC for Deno, as globals (W3C WebRTC 1.0): `RTCPeerConnection`,
`RTCDataChannel`, `RTCRtpTransceiver` / `RTCRtpSender` / `RTCRtpReceiver`,
`MediaStream`, `MediaStreamTrack`, `RTCCertificate`, `RTCDtlsTransport`,
`RTCIceTransport`, `RTCSessionDescription`, `RTCIceCandidate`, their events and
`RTCStatsReport`; and `Deno.webrtc`, the server-side extension (sending encoded
media and RTP, reading received RTP, keeping a DTLS certificate). There is no
capture device or codec: a local track is a `Deno.webrtc.EncodedMediaTrack` the
program feeds.

The protocol stack (ICE, DTLS, SCTP, the data channel protocol, SRTP, RTP / RTCP
and its interceptors) is the sans-I/O `rtci` crates from crates.io
([rtci-dev/rtci](https://github.com/rtci-dev/rtci), our fork of webrtc-rs's
`rtc`, synced with upstream). The host around it is the `rtci-host` crate
([rtci-dev/rtci-host](https://github.com/rtci-dev/rtci-host)): the UDP
sockets, the ICE-TCP connections (RFC 6544, on a
`Deno.webrtc.createNetwork({ tcpPort })` network), the mDNS socket that resolves
(and, with `mdns: true`, publishes) `.local` host candidates, the timers, the
STUN/TURN clients, the networks' shared sockets and the media layer. This crate
is its front end A: `lib.rs` has the ops and their resources, `gate.rs` the
permission gate over the runtime's permissions (every datagram, bind and
interface list goes through it), and `io.rs` the socket factory, resolving addresses through `deno_net`. The W3C
WebIDL JavaScript surface (`01_webrtc.js`–`06_identity.js`) and TypeScript
declarations (`lib.deno_webrtc.d.ts`) come from the zero-dependency
`rtci-webidl` crate on crates.io (maintained alongside `rtci-host` in
[rtci-dev/rtci-host](https://github.com/rtci-dev/rtci-host), together with the
full W3C conformance test suite in `crates/rtci-webidl/tests/w3c/`).
`00_frontend.js` instantiates those factories over Dodo's built-in ops.
`Deno.webrtc.setLogLevel()` shows the engine's own log on stderr (off by
default).

Spec: https://www.w3.org/TR/webrtc/
