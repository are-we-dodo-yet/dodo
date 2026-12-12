//! Entry points for fuzz targets and benchmarks.
//!
//! Each function drives one encode or decode step over a raw byte slice, so a fuzzer or a
//! benchmark can reach the packet codec without establishing an association first. Gated behind
//! `cfg(fuzzing)` or the `bench` feature; not part of the supported API and not subject to the
//! crate's stability guarantees.
#![allow(missing_docs)] // one-line codec entry points; the module doc covers them
use bytes::Bytes;
use shared::error::Result;

use crate::chunk::Chunk;
use crate::chunk::ErrorCause;
use crate::chunk::chunk_abort::ChunkAbort;
use crate::chunk::chunk_cookie_ack::ChunkCookieAck;
use crate::chunk::chunk_cookie_echo::ChunkCookieEcho;
use crate::chunk::chunk_error::ChunkError;
use crate::chunk::chunk_forward_tsn::ChunkForwardTsn;
use crate::chunk::chunk_forward_tsn::ChunkForwardTsnStream;
use crate::chunk::chunk_header::ChunkHeader;
use crate::chunk::chunk_heartbeat::ChunkHeartbeat;
use crate::chunk::chunk_heartbeat_ack::ChunkHeartbeatAck;
use crate::chunk::chunk_i_forward_tsn::ChunkIForwardTsn;
use crate::chunk::chunk_init::ChunkInit;
use crate::chunk::chunk_payload_data::ChunkPayloadData;
use crate::chunk::chunk_reconfig::ChunkReconfig;
use crate::chunk::chunk_selective_ack::ChunkSelectiveAck;
use crate::chunk::chunk_shutdown::ChunkShutdown;
use crate::chunk::chunk_shutdown_ack::ChunkShutdownAck;
use crate::chunk::chunk_shutdown_complete::ChunkShutdownComplete;
use crate::chunk::chunk_unknown::ChunkUnknown;
use crate::packet::Packet;
use crate::packet::PartialDecode;
use crate::param::Param;
use crate::param::param_add_streams_request::ParamAddStreamsRequest;
use crate::param::param_chunk_list::ParamChunkList;
use crate::param::param_forward_tsn_supported::ParamForwardTsnSupported;
use crate::param::param_header::ParamHeader;
use crate::param::param_heartbeat_info::ParamHeartbeatInfo;
use crate::param::param_incoming_reset_request::ParamIncomingResetRequest;
use crate::param::param_outgoing_reset_request::ParamOutgoingResetRequest;
use crate::param::param_random::ParamRandom;
use crate::param::param_reconfig_response::ParamReconfigResponse;
use crate::param::param_requested_hmac_algorithm::ParamRequestedHmacAlgorithm;
use crate::param::param_ssn_tsn_reset_request::ParamSsnTsnResetRequest;
use crate::param::param_state_cookie::ParamStateCookie;
use crate::param::param_supported_extensions::ParamSupportedExtensions;
use crate::param::param_uknown::ParamUnknown;
use crate::param::param_zero_checksum_acceptable::ParamZeroChecksumAcceptable;

fn to_bytes(data: &[u8]) -> Bytes {
  Bytes::copy_from_slice(data)
}

pub fn packet_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = Packet::unmarshal(&raw)?;
  Ok(())
}

/// Differential/roundtrip helper: unmarshal a raw SCTP packet and marshal it
/// back to the wire. Exposed so fuzzers and benchmarks can exercise the
/// marshalling path (which is otherwise `pub(crate)`).
pub fn packet_marshal(data: &[u8]) -> Result<Vec<u8>> {
  let pkt = Packet::unmarshal(&to_bytes(data))?;
  Ok(pkt.marshal()?.to_vec())
}

/// Build the wire bytes of a representative DATA packet carrying `num_chunks`
/// payload-data chunks of `payload_len` bytes each. Used to seed marshalling
/// micro-benchmarks with a valid (correctly check-summed) packet.
#[doc(hidden)]
pub fn sample_data_packet(payload_len: usize, num_chunks: usize) -> Vec<u8> {
  use crate::chunk::chunk_payload_data::PayloadProtocolIdentifier;
  use crate::packet::CommonHeader;
  use crate::packet::PacketChunk;
  use crate::packet::PacketChunks;

  let chunks: PacketChunks = (0..num_chunks)
    .map(|i| {
      PacketChunk::PayloadData(ChunkPayloadData {
        beginning_fragment: true,
        ending_fragment: true,
        tsn: i as u32 + 1,
        stream_identifier: 0,
        stream_sequence_number: i as u16,
        payload_type: PayloadProtocolIdentifier::Binary,
        user_data: Bytes::from(vec![0x42u8; payload_len]),
        ..Default::default()
      })
    })
    .collect();

  let pkt = Packet {
    common_header: CommonHeader {
      source_port: 5000,
      destination_port: 5000,
      verification_tag: 0x1234_5678,
    },
    chunks,
  };
  pkt.marshal().unwrap().to_vec()
}

/// Marshal a fixed, pre-parsed packet `iterations` times into a fresh buffer.
/// Isolated marshalling micro-benchmark surface for `perf`/`poop` (parsing is
/// done once, outside the timed loop).
#[doc(hidden)]
pub fn bench_packet_marshal(data: &[u8], iterations: u64) -> Result<usize> {
  use bytes::BytesMut;

  use crate::packet::PACKET_HEADER_SIZE;

  let pkt = Packet::unmarshal(&to_bytes(data))?;
  let mut last = 0;
  for _ in 0..iterations {
    let mut buf = BytesMut::with_capacity(data.len() + PACKET_HEADER_SIZE);
    last = pkt.marshal_to(&mut buf)?;
    std::hint::black_box(&buf);
  }
  Ok(last)
}

pub fn packet_partial_decode_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = PartialDecode::unmarshal(&raw)?;
  Ok(())
}

pub fn chunk_chunk_header_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ChunkHeader::unmarshal(&raw)?;
  Ok(())
}

pub fn chunk_chunk_abort_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ChunkAbort::unmarshal(&raw)?;
  Ok(())
}

/// A chunk of a type the engine does not recognize is kept as it arrived (RFC 9260 3.2): it
/// must parse whatever its type and be written back as it was read.
pub fn chunk_chunk_unknown_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let chunk = ChunkUnknown::unmarshal(&raw)?;
  let written = chunk.marshal()?;
  assert_eq!(&raw[..written.len()], &written[..]);
  let _ = (chunk.stops_processing(), chunk.is_reported());
  Ok(())
}

pub fn chunk_chunk_cookie_ack_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ChunkCookieAck::unmarshal(&raw)?;
  Ok(())
}

pub fn chunk_chunk_cookie_echo_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ChunkCookieEcho::unmarshal(&raw)?;
  Ok(())
}

pub fn chunk_chunk_error_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ChunkError::unmarshal(&raw)?;
  Ok(())
}

pub fn chunk_chunk_forward_tsn_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ChunkForwardTsn::unmarshal(&raw)?;
  Ok(())
}

pub fn chunk_chunk_forward_tsn_stream_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ChunkForwardTsnStream::unmarshal(&raw)?;
  Ok(())
}

pub fn chunk_chunk_i_forward_tsn_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ChunkIForwardTsn::unmarshal(&raw)?;
  Ok(())
}

/// An I-DATA chunk (RFC 8260 2.1): the input with the chunk type set to 64.
pub fn chunk_chunk_i_data_unmarshal(data: &[u8]) -> Result<()> {
  let mut raw = data.to_vec();
  if let Some(typ) = raw.first_mut() {
    *typ = 64;
  }
  let chunk = ChunkPayloadData::unmarshal(&Bytes::from(raw))?;
  // What was read is written back as it was read.
  let again = ChunkPayloadData::unmarshal(&chunk.marshal()?)?;
  assert_eq!(
    (chunk.tsn, chunk.mid, chunk.fsn, chunk.ppid()),
    (again.tsn, again.mid, again.fsn, again.ppid())
  );
  Ok(())
}

pub fn chunk_chunk_heartbeat_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ChunkHeartbeat::unmarshal(&raw)?;
  Ok(())
}

pub fn chunk_chunk_heartbeat_ack_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ChunkHeartbeatAck::unmarshal(&raw)?;
  Ok(())
}

pub fn chunk_chunk_init_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ChunkInit::unmarshal(&raw)?;
  Ok(())
}

pub fn chunk_chunk_payload_data_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ChunkPayloadData::unmarshal(&raw)?;
  Ok(())
}

pub fn chunk_chunk_reconfig_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ChunkReconfig::unmarshal(&raw)?;
  Ok(())
}

pub fn chunk_chunk_selective_ack_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ChunkSelectiveAck::unmarshal(&raw)?;
  Ok(())
}

pub fn chunk_chunk_shutdown_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ChunkShutdown::unmarshal(&raw)?;
  Ok(())
}

pub fn chunk_chunk_shutdown_ack_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ChunkShutdownAck::unmarshal(&raw)?;
  Ok(())
}

pub fn chunk_chunk_shutdown_complete_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ChunkShutdownComplete::unmarshal(&raw)?;
  Ok(())
}

pub fn chunk_error_cause_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ErrorCause::unmarshal(&raw)?;
  Ok(())
}

pub fn param_param_header_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ParamHeader::unmarshal(&raw)?;
  Ok(())
}

pub fn param_param_forward_tsn_supported_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ParamForwardTsnSupported::unmarshal(&raw)?;
  Ok(())
}

pub fn param_param_supported_extensions_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ParamSupportedExtensions::unmarshal(&raw)?;
  Ok(())
}

pub fn param_param_random_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ParamRandom::unmarshal(&raw)?;
  Ok(())
}

pub fn param_param_requested_hmac_algorithm_unmarshal(
  data: &[u8],
) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ParamRequestedHmacAlgorithm::unmarshal(&raw)?;
  Ok(())
}

pub fn param_param_chunk_list_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ParamChunkList::unmarshal(&raw)?;
  Ok(())
}

pub fn param_param_state_cookie_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ParamStateCookie::unmarshal(&raw)?;
  Ok(())
}

pub fn param_param_heartbeat_info_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ParamHeartbeatInfo::unmarshal(&raw)?;
  Ok(())
}

pub fn param_param_outgoing_reset_request_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ParamOutgoingResetRequest::unmarshal(&raw)?;
  Ok(())
}

pub fn param_param_reconfig_response_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ParamReconfigResponse::unmarshal(&raw)?;
  Ok(())
}

pub fn param_param_incoming_reset_request_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ParamIncomingResetRequest::unmarshal(&raw)?;
  Ok(())
}

pub fn param_param_ssn_tsn_reset_request_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ParamSsnTsnResetRequest::unmarshal(&raw)?;
  Ok(())
}

pub fn param_param_add_streams_request_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ParamAddStreamsRequest::unmarshal(&raw)?;
  Ok(())
}

pub fn param_param_zero_checksum_acceptable_unmarshal(
  data: &[u8],
) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ParamZeroChecksumAcceptable::unmarshal(&raw)?;
  Ok(())
}

pub fn param_param_unknown_unmarshal(data: &[u8]) -> Result<()> {
  let raw = to_bytes(data);
  let _ = ParamUnknown::unmarshal(&raw)?;
  Ok(())
}

/// Rewrites the CRC-32C field (bytes 8..12) of a raw SCTP packet so it verifies. Without this a
/// fuzzer almost never gets past the checksum to the chunk parsers.
pub fn fix_checksum(data: &[u8]) -> Vec<u8> {
  let mut packet = data.to_vec();
  if packet.len() >= 12 {
    packet[8..12].fill(0);
    let checksum = crc32c::crc32c(&packet);
    packet[8..12].copy_from_slice(&checksum.to_le_bytes());
  }
  packet
}

/// [`packet_unmarshal`] on a packet whose checksum has been made valid.
pub fn packet_unmarshal_fixed_checksum(data: &[u8]) -> Result<()> {
  packet_unmarshal(&fix_checksum(data))
}

/// Stateful target: drives a server endpoint, and the association it accepts, with a sequence of
/// datagrams. The input is split into datagrams by a 2-byte big-endian length prefix; each gets
/// a valid checksum. Every association event, timer and transmit is drained so the whole receive
/// path (INIT handling, DATA, SACK, FORWARD-TSN, RECONFIG, ...) is reachable. `start` is the
/// base instant (sans-I/O: the harness supplies the time).
pub fn endpoint_handle_datagrams(mut data: &[u8], start: std::time::Instant) {
  use std::net::SocketAddr;
  use std::sync::Arc;
  use std::time::Duration;

  use crate::DatagramEvent;
  use crate::Endpoint;
  use crate::EndpointConfig;
  use crate::ServerConfig;

  let local: SocketAddr = "127.0.0.1:5000".parse().unwrap();
  let remote: SocketAddr = "127.0.0.1:5001".parse().unwrap();
  let mut endpoint = Endpoint::new(
    local,
    shared::TransportProtocol::UDP,
    Arc::new(EndpointConfig::default()),
    Some(Arc::new(ServerConfig::default())),
  );
  let mut association = None;
  let mut step = 0u64;

  while data.len() >= 2 {
    let len = u16::from_be_bytes([data[0], data[1]]) as usize;
    data = &data[2..];
    let len = len.min(data.len());
    let datagram = fix_checksum(&data[..len]);
    data = &data[len..];
    step += 1;
    let now = start + Duration::from_millis(step * 10);

    match endpoint.handle(now, remote, None, Bytes::from(datagram)) {
      Some((ch, DatagramEvent::NewAssociation(a))) => {
        association = Some((ch, a))
      }
      Some((_, DatagramEvent::AssociationEvent(event))) => {
        if let Some((_, a)) = association.as_mut() {
          a.handle_event(event);
        }
      }
      None => {}
    }
    // The endpoint's own answers to packets that belong to no association (RFC 9260 8.4).
    while endpoint.poll_transmit().is_some() {}
    if let Some((ch, a)) = association.as_mut() {
      a.handle_timeout(now);
      while a.poll().is_some() {}
      while a.poll_transmit(now).is_some() {}
      // An association that ends gives its place back to the endpoint, which then
      // accepts the next INIT: the fuzzer reaches more than one handshake per input.
      let mut drained = false;
      while let Some(event) = a.poll_endpoint_event() {
        drained |= event.is_drained();
        endpoint.handle_event(*ch, event);
      }
      if drained || a.is_ended() {
        association = None;
      }
    }
  }
}

/// Stateful target: an association that has completed its handshake, fed a sequence of
/// packets as its peer would send them.
///
/// [`endpoint_handle_datagrams`] cannot get past the handshake: the Verification Tag and the
/// State Cookie are random. Here a real client completes it first, then every input datagram
/// (the same framing: a big-endian `u16` length, then the datagram) gets the Verification Tag
/// the association expects and a correct checksum, so its chunks reach the handlers of an
/// established association: DATA, SACK, FORWARD TSN, RE-CONFIG, HEARTBEAT, ERROR, ABORT, the
/// shutdown chunks, and chunks and parameters of types the engine does not know. Time moves
/// with each datagram, by an amount the input chooses, so the timers run too.
pub fn association_handle_chunks(data: &[u8], start: std::time::Instant) {
  association_handle_chunks_with(data, start, false)
}

/// As [`association_handle_chunks`], on an association that negotiated user message
/// interleaving (RFC 8260): the fuzzer reaches the I-DATA reassembly and I-FORWARD-TSN.
pub fn association_handle_chunks_interleaved(
  data: &[u8],
  start: std::time::Instant,
) {
  association_handle_chunks_with(data, start, true)
}

fn association_handle_chunks_with(
  mut data: &[u8],
  start: std::time::Instant,
  interleaving: bool,
) {
  use crate::ClientConfig;
  use crate::DatagramEvent;
  use crate::Endpoint;
  use crate::EndpointConfig;
  use crate::Payload;
  use crate::ServerConfig;
  use crate::TransportConfig;
  let transport =
    || TransportConfig::default().with_message_interleaving(interleaving);
  use std::net::SocketAddr;
  use std::sync::Arc;
  use std::time::Duration;

  let client_addr: SocketAddr = "127.0.0.1:5001".parse().unwrap();
  let server_addr: SocketAddr = "127.0.0.1:5000".parse().unwrap();
  let mut client_endpoint = Endpoint::new(
    client_addr,
    shared::TransportProtocol::UDP,
    Arc::new(EndpointConfig::default()),
    None,
  );
  let mut server_endpoint = Endpoint::new(
    server_addr,
    shared::TransportProtocol::UDP,
    Arc::new(EndpointConfig::default()),
    Some(Arc::new(ServerConfig::new(transport()))),
  );
  let Ok((_, mut client)) =
    client_endpoint.connect(start, ClientConfig::new(transport()), server_addr)
  else {
    return;
  };
  let mut server: Option<(crate::AssociationHandle, crate::Association)> = None;

  fn drain(a: &mut crate::Association, now: std::time::Instant) -> Vec<Bytes> {
    let mut out = vec![];
    while let Some(transmit) = a.poll_transmit(now) {
      if let Payload::RawEncode(datagrams) = transmit.message {
        out.extend(datagrams);
      }
    }
    out
  }

  // INIT, INIT ACK, COOKIE ECHO, COOKIE ACK.
  for _ in 0..4 {
    for datagram in drain(&mut client, start) {
      match server_endpoint.handle(start, client_addr, None, datagram) {
        Some((ch, DatagramEvent::NewAssociation(a))) => server = Some((ch, a)),
        Some((_, DatagramEvent::AssociationEvent(event))) => {
          if let Some((_, a)) = server.as_mut() {
            a.handle_event(event);
          }
        }
        None => {}
      }
    }
    let Some((_, a)) = server.as_mut() else {
      return;
    };
    for datagram in drain(a, start) {
      if let Some((_, DatagramEvent::AssociationEvent(event))) =
        client_endpoint.handle(start, server_addr, None, datagram)
      {
        client.handle_event(event);
      }
    }
  }
  let Some((ch, mut association)) = server else {
    return;
  };
  if association.is_handshaking() {
    return;
  }
  let tag = association.verification_tag();
  // A stream with something to send, so SACKs and resets have state to act on.
  if let Ok(mut stream) =
    association.open_stream(1, crate::PayloadProtocolIdentifier::Binary)
  {
    let _ = stream.write_sctp(
      start,
      &Bytes::from_static(&[0x5a; 3000]),
      crate::PayloadProtocolIdentifier::Binary,
    );
  }

  let mut now = start;
  while data.len() >= 3 {
    let len = u16::from_be_bytes([data[0], data[1]]) as usize;
    // 0 to 255 steps of 250 ms: up to about a minute, enough for any timer to expire.
    now += Duration::from_millis(u64::from(data[2]) * 250);
    data = &data[3..];
    let len = len.min(data.len());
    let mut datagram = data[..len].to_vec();
    data = &data[len..];
    if datagram.len() >= 12 {
      datagram[4..8].copy_from_slice(&tag.to_be_bytes());
    }
    let datagram = fix_checksum(&datagram);

    if let Some((_, DatagramEvent::AssociationEvent(event))) =
      server_endpoint.handle(now, client_addr, None, Bytes::from(datagram))
    {
      association.handle_event(event);
    }
    while server_endpoint.poll_transmit().is_some() {}
    association.handle_timeout(now);
    while let Some(event) = association.poll() {
      if let crate::Event::Stream(crate::StreamEvent::Readable { id }) = event
        && let Ok(mut stream) = association.stream(id)
      {
        while let Ok(Some(_)) = stream.read_sctp() {}
      }
    }
    while association.poll_transmit(now).is_some() {}
    while let Some(event) = association.poll_endpoint_event() {
      server_endpoint.handle_event(ch, event);
    }
  }
}

/// An association with `count` messages in flight at `now`, for `bench_recovery_flushes`.
pub fn bench_recovery_setup(
  count: u32,
  now: std::time::Instant,
) -> Result<crate::Association> {
  crate::association::recovery_bench::recovery_setup(count, now)
}

/// Runs `count` one-chunk SCTP recovery flushes on an association from `bench_recovery_setup`
/// (T3-rtx retransmissions, or fast retransmissions with `fast`). The caller times it.
pub fn bench_recovery_flushes(
  association: &mut crate::Association,
  count: u32,
  fast: bool,
  now: std::time::Instant,
) {
  crate::association::recovery_bench::recovery_flushes(
    association,
    count,
    fast,
    now,
  )
}

/// Benchmarks (perf-1, review item S1): `n` one-byte middle fragments of one DATA message (neither
/// B nor E), unordered or ordered, put in a fresh reassembly queue in descending TSN order, as a
/// peer may send them. Returns the bytes held.
pub fn reassembly_reverse_fragments(n: u32, unordered: bool) -> usize {
  let mut queue = crate::queue::reassembly_queue::ReassemblyQueue::new(0);
  for i in (1..=n).rev() {
    queue.push(ChunkPayloadData {
      tsn: 1000u32.wrapping_add(i),
      stream_identifier: 0,
      unordered,
      user_data: Bytes::from_static(b"x"),
      ..Default::default()
    });
  }
  queue.get_num_bytes()
}

/// Benchmarks (perf-1): `n` one-byte chunks put in a fresh reassembly queue, each followed by
/// the question the association asks after every DATA chunk, which message can start
/// delivering in parts at `threshold` bytes (the partial delivery point; one byte with the
/// window closed). `many`: first fragments of `n` messages (with gaps between their TSNs);
/// otherwise one message, its first fragment then middle fragments in order. `kind`:
/// `"ordered"`, `"unordered"` (DATA) or `"idata"` (unordered I-DATA). Returns the bytes held.
pub fn reassembly_part_candidate(
  n: u32,
  kind: &str,
  many: bool,
  threshold: usize,
) -> usize {
  let interleaved = kind == "idata";
  let mut queue = crate::queue::reassembly_queue::ReassemblyQueue::new(0);
  queue.set_interleaved(interleaved);
  for i in 0..n {
    let (tsn, sequence, position) = if many {
      (1000u32.wrapping_add(2 * i), i, 0)
    } else {
      (1000u32.wrapping_add(i), 0, i)
    };
    queue.push(ChunkPayloadData {
      tsn,
      stream_identifier: 0,
      stream_sequence_number: if interleaved { 0 } else { sequence as u16 },
      i_data: interleaved,
      mid: if interleaved { sequence } else { 0 },
      fsn: if interleaved { position } else { 0 },
      unordered: kind != "ordered",
      beginning_fragment: position == 0,
      user_data: Bytes::from_static(b"x"),
      ..Default::default()
    });
    queue.part_readable(threshold);
  }
  queue.get_num_bytes()
}

/// Benchmarks (perf-1, Batch C): `in_flight` one-byte messages in flight, then `sacks` SACKs:
/// `"repeat"` repeats a Gap Ack Block over the first half; `"top-down"` acknowledges one TSN
/// more each time from the top. Returns the TSNs still outstanding.
pub fn sack_pattern(
  kind: &str,
  in_flight: u32,
  sacks: u32,
  now: std::time::Instant,
) -> Result<usize> {
  crate::Association::bench_sack_pattern(kind, in_flight, sacks, now)
}

/// Benchmarks (perf-1, item 3): `streams` streams each holding an ordered message waiting for
/// its predecessor, then `forwards` FORWARD TSNs moving the cumulative TSN by one each. Returns
/// the stream visits of the FORWARD TSNs (0: none changes a stream).
pub fn forward_tsns_over_streams(
  streams: u16,
  forwards: u32,
  now: std::time::Instant,
) -> Result<usize> {
  crate::Association::bench_forward_tsns(streams, forwards, now)
}

/// Benchmarks (perf-1, Batch B): `held` DATA chunks held back on a stream for a peer's reset
/// whose TSN is not reached, then `performed` requests for that stream performed at once.
/// Returns the chunks still held (`held`).
pub fn reconfig_performed_with_held(
  held: u32,
  performed: u32,
  now: std::time::Instant,
) -> Result<usize> {
  crate::Association::bench_reset_requests_with_held(held, performed, now)
}

/// Benchmarks (perf-1, Batch B): `requests` stored reset requests of the peer naming `named`
/// streams each, then `n` DATA chunks past their TSN on another stream. Returns the requests
/// stored.
pub fn reconfig_data_past_stored_requests(
  requests: u32,
  named: u16,
  n: u32,
  now: std::time::Instant,
) -> Result<usize> {
  crate::Association::bench_data_past_stored_requests(requests, named, n, now)
}

/// Benchmarks (S4 a): `streams` streams each holding a message the application has not read,
/// then `requests` requests of the peer for the reset of every stream, each kept for the
/// streams still to drain. Returns the requests kept.
pub fn reconfig_every_stream_requests_kept(
  streams: u16,
  requests: u32,
  now: std::time::Instant,
) -> Result<usize> {
  crate::Association::bench_every_stream_requests_kept(streams, requests, now)
}

/// Benchmarks (S4 b): `streams` streams, then `rounds` rounds of: one stream sends, the peer
/// asks for the reset of every stream of this side's, and answers this side's reset of every
/// stream at once. Returns the answers taken.
pub fn reconfig_every_stream_reset_answers(
  streams: u16,
  rounds: u32,
  now: std::time::Instant,
) -> Result<usize> {
  crate::Association::bench_every_stream_reset_answers(streams, rounds, now)
}

/// Benchmarks (perf-1, Batch A): `n` received TSNs put in a fresh payload queue above a gap at
/// the cumulative TSN plus one, each followed by the Gap Ack Blocks of the SACK that answers it
/// (at most `room`). `alternate`: every other TSN, ascending (as many runs as TSNs); otherwise
/// each TSN in the middle of those held (two runs). Returns the blocks reported in all.
pub fn payload_queue_gap_blocks(n: u32, alternate: bool, room: usize) -> usize {
  let mut queue = crate::queue::payload_queue::PayloadQueue::new();
  let cumulative = 1000u32;
  let offsets: Vec<u32> = if alternate {
    (1..=n).map(|i| 2 * i).collect()
  } else {
    let (mut lo, mut hi) = (2, n + 1);
    let mut out = Vec::with_capacity(n as usize);
    while lo <= hi {
      out.push(lo);
      if lo != hi {
        out.push(hi);
      }
      lo += 1;
      hi -= 1;
    }
    out
  };
  let mut blocks = 0;
  for offset in offsets {
    queue.push(
      ChunkPayloadData {
        tsn: cumulative.wrapping_add(offset),
        user_data: Bytes::from_static(b"x"),
        ..Default::default()
      },
      cumulative,
    );
    blocks += queue.get_gap_ack_blocks(cumulative, room).len();
  }
  blocks
}

/// Benchmarks (perf-1): `n` middle fragments of `n` ordered messages held far above the
/// cumulative TSN, then `n` looks for orphans as a cumulative TSN jump makes (none found).
/// Returns the fragments dropped (0).
pub fn reassembly_orphan_looks(n: u32) -> usize {
  let mut queue = crate::queue::reassembly_queue::ReassemblyQueue::new(0);
  for i in 0..n {
    queue.push(ChunkPayloadData {
      tsn: 100_000u32.wrapping_add(2 * i),
      stream_identifier: 0,
      stream_sequence_number: i as u16,
      user_data: Bytes::from_static(b"x"),
      ..Default::default()
    });
  }
  (0..n).map(|cum| queue.discard_orphans(1000 + cum)).sum()
}

/// Benchmarks (perf-1): `n` ordered messages of one middle fragment each, then the largest TSN
/// held for reordering found and dropped `n` times, as the zero window renege does. Returns the
/// bytes dropped.
pub fn reassembly_renege_largest(n: u32) -> usize {
  let mut queue = crate::queue::reassembly_queue::ReassemblyQueue::new(0);
  for i in 0..n {
    queue.push(ChunkPayloadData {
      tsn: 1000u32.wrapping_add(2 * i),
      stream_identifier: 0,
      stream_sequence_number: (i + 1) as u16,
      user_data: Bytes::from_static(b"x"),
      ..Default::default()
    });
  }
  let mut dropped = 0;
  while let Some(tsn) = queue.max_held_tsn() {
    dropped += queue.remove_held(tsn).unwrap_or(0);
  }
  dropped
}

/// Benchmarks (perf-1, review item S2): an established association with TSNs in flight and a
/// SACK whose Gap Ack Blocks each cover every one of them, handled again and again (the same
/// SACK changes nothing the second time).
pub struct SackGapBlocks {
  association: crate::Association,
  sack: ChunkSelectiveAck,
  now: std::time::Instant,
}

impl SackGapBlocks {
  /// `in_flight` one-byte messages sent at `now`, and a SACK of `blocks` blocks over all of
  /// them.
  pub fn new(
    in_flight: u32,
    blocks: usize,
    now: std::time::Instant,
  ) -> Result<Self> {
    Self::with_duplicates(in_flight, blocks, 0, now)
  }

  /// As [`new`](Self::new), the SACK also listing `duplicates` Duplicate TSNs (TSNs in
  /// flight, each looked up among the TSNs remembered as acknowledged or retransmitted).
  pub fn with_duplicates(
    in_flight: u32,
    blocks: usize,
    duplicates: usize,
    now: std::time::Instant,
  ) -> Result<Self> {
    use crate::chunk::chunk_selective_ack::GapAckBlock;
    let (association, first) =
      crate::Association::bench_with_in_flight(in_flight, now)?;
    let every = GapAckBlock {
      start: 1,
      end: in_flight.min(u32::from(u16::MAX)) as u16,
    };
    let sack = ChunkSelectiveAck {
      cumulative_tsn_ack: first.wrapping_sub(1),
      advertised_receiver_window_credit: 1 << 24,
      gap_ack_blocks: vec![every; blocks],
      duplicate_tsn: (0..duplicates)
        .map(|i| first.wrapping_add(i as u32 % in_flight.max(1)))
        .collect(),
    };
    Ok(SackGapBlocks {
      association,
      sack,
      now,
    })
  }

  /// Handles the SACK once.
  pub fn handle(&mut self) -> Result<()> {
    self.association.bench_handle_sack(&self.sack, self.now)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn test_sample_data_packet_roundtrips() {
    // sample_data_packet builds a valid, check-summed packet; packet_marshal
    // unmarshals then re-marshals it, so the bytes must round-trip exactly.
    let pkt = sample_data_packet(1200, 2);
    assert_eq!(packet_marshal(&pkt).unwrap(), pkt);
    // exercise the perf-harness entry point as well.
    assert!(bench_packet_marshal(&pkt, 3).is_ok());
  }
}
