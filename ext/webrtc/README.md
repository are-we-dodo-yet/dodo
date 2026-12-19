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
([Brainwires/rtci](https://github.com/Brainwires/rtci), our fork of webrtc-rs's
`rtc`, synced with upstream). The host around it is the `rtci-host` crate
([Brainwires/rtci-host](https://github.com/Brainwires/rtci-host)): the UDP
sockets, the ICE-TCP connections (RFC 6544, on a
`Deno.webrtc.createNetwork({ tcpPort })` network), the mDNS socket that resolves
(and, with `mdns: true`, publishes) `.local` host candidates, the timers, the
STUN/TURN clients, the networks' shared sockets and the media layer. This crate
is its front end A: `lib.rs` has the ops and their resources, `gate.rs` the
permission gate over the runtime's permissions (every datagram, bind and
interface list goes through it), and `io.rs` the socket factory, resolving
addresses through `deno_net`. `01_webrtc.js` is the JavaScript surface, and
`02_media_devices.js` to `06_identity.js` the rest of it: each is a factory over
a transport (the ops) and an env (everything else), described at the top of
`01_webrtc.js`, so the same code can run over another transport;
`00_frontend.js` instantiates them over the built-in ops.
`Deno.webrtc.setLogLevel()` shows the engine's own log on stderr (off by
default).

Spec: https://www.w3.org/TR/webrtc/
