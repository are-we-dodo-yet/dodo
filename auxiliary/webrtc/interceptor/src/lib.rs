//! RTC Interceptor - Sans-IO interceptor framework for RTP/RTCP processing.
//!
//! This crate provides a composable interceptor framework built on top of the
//! [`sansio::Protocol`] trait. Interceptors can process, modify, or generate
//! RTP/RTCP packets as they flow through the pipeline.
//!
//! # Available Interceptors
//!
//! ## RTCP
//!
//! | Interceptor | Description |
//! |-------------|-------------|
//! | [`RtcpSessionInterceptor`] | The endpoint's RTCP session: one CNAME and reporting identity, SR / RR / SDES / BYE, the timing of RFC 3550 6.3 and RFC 4585 3.5, every outbound RTCP packet in a compound packet (RFC 8108, RFC 5506) |
//! | [`SenderReportInterceptor`] | Sender Reports (SR) for local streams on a fixed timer, for a chain built without the session |
//! | [`ReceiverReportInterceptor`] | Receiver Reports (RR) on a fixed timer, for a chain built without the session |
//! | [`KeyFrameRequestInterceptor`] | Delivers inbound PLI and FIR (each FIR command once; optionally at most one per media SSRC within a minimum interval) to the application |
//!
//! ## NACK (Negative Acknowledgement)
//!
//! | Interceptor | Description |
//! |-------------|-------------|
//! | [`NackGeneratorInterceptor`] | Detects missing RTP packets and generates NACK requests (RFC 4585) |
//! | [`NackResponderInterceptor`] | Buffers sent packets and retransmits on NACK, with optional RTX support (RFC 4588) |
//!
//! ## TWCC (Transport Wide Congestion Control)
//!
//! | Interceptor | Description |
//! |-------------|-------------|
//! | [`TwccSenderInterceptor`] | Adds transport-wide sequence numbers to outgoing RTP packets |
//! | [`TwccReceiverInterceptor`] | Tracks incoming packets and generates TransportLayerCC feedback |
//!
//! ## Congestion control
//!
//! | Interceptor | Description |
//! |-------------|-------------|
//! | [`PacerInterceptor`] | Releases outgoing packets at a target rate rather than in bursts |
//! | [`Rfc8888Interceptor`] | Reports per-packet arrival times back to the sender (RFC 8888) |
//!
//! ## Utility
//!
//! | Interceptor | Description |
//! |-------------|-------------|
//! | [`NoopInterceptor`] | Ends the inbound RTCP path; the last interceptor in a chain |
//!
//! # Design
//!
//! A chain is a flat list of interceptors driven over a shared belt. Each one can:
//! - transform a packet passing through, or swallow it to drop or delay it
//! - emit packets it generated or was holding, which rejoin the belt and carry on
//! - act on timeouts, for periodic work like report generation
//! - track stream statistics and state
//!
//! All interceptors work with [`TaggedPacket`] — an RTP or RTCP packet with transport metadata,
//! carrying [`Attribute`]s that say what happened to it on the way. No interceptor holds a
//! reference to another; [`Registry`] assembles the list and walks it. [`Registry::build`] appends
//! [`NoopInterceptor`] last, so inbound RTCP stops before the application — control traffic the
//! interceptors act on is not media the caller asked for. An interceptor that wants a particular
//! packet delivered anyway attaches [`Attribute::DeliverToApplication`] to it.
//!
//! # Direction
//!
//! A chain is a flat list ordered by **distance from the wire**: the first interceptor is closest to the
//! network, the last closest to the application. Direction is a property of the walk, not of the
//! structure:
//!
//! ```text
//! read   (network → application)   forward:  first → … → last
//! write  (application → network)   reverse:  last  → … → first
//! ```
//!
//! Each interceptor is fed from a shared belt and its output is collected back onto it, so **what a
//! interceptor emits is seen by every interceptor still ahead of it in the walk**. A retransmission emitted
//! mid-chain still gets paced, numbered and recorded, because there is no way out of the chain
//! except through the interceptors that follow.
//!
//! One list serves both directions, so "closest to the wire" means one thing rather than opposite
//! things per direction — which is why the send history and the FEC decoder sit next to each
//! other, one being the last thing on the way out and the other the first on the way in.
//!
//! # Quick Start
//!
//! ```
//! use rtci_interceptor::{
//!     NackGeneratorBuilder, NackResponderBuilder, ReceiverReportBuilder,
//!     Registry, SenderReportBuilder, Slot, TwccReceiverBuilder, TwccSenderBuilder,
//! };
//! use std::time::Duration;
//!
//! // The slot decides the position, not the order of these calls; they are listed
//! // wire-to-application here only because that reads the way the chain runs — forwards on the
//! // read path, and in reverse on the write path.
//! let chain = Registry::new()
//!     .with(Slot::TwccSender, TwccSenderBuilder::new().build())
//!     .with(Slot::NackResponder, NackResponderBuilder::new().build())
//!     .with(Slot::NackGenerator, NackGeneratorBuilder::new().build())
//!     .with(Slot::TwccReceiver, TwccReceiverBuilder::new().build())
//!     .with(Slot::ReceiverReport, ReceiverReportBuilder::new().build())
//!     .with(Slot::SenderReport, SenderReportBuilder::new().with_interval(Duration::from_secs(1)).build())
//!     .build();
//!
//! // `build` appends [`NoopInterceptor`] last, so inbound RTCP — control traffic the interceptors
//! // above act on — stops there rather than arriving mixed in with the application's media. To
//! // receive some of it, add an interceptor that marks those packets `DeliverToApplication`.
//! # let _ = chain;
//! ```
//!
//! # One chain type
//!
//! [`Registry::build`] returns a single concrete type whatever it was built from, so a struct can
//! hold one without a type parameter and two connections with different chains share a collection:
//!
//! ```
//! use rtci_interceptor::{Slot, NackGeneratorBuilder, Registry, SenderReportBuilder};
//!
//! # let nack_enabled = true; // e.g. from configuration, negotiated SDP, …
//! let chain = if nack_enabled {
//!     Registry::new().with(Slot::NackGenerator, NackGeneratorBuilder::new().build()).build()
//! } else {
//!     Registry::new().with(Slot::SenderReport, SenderReportBuilder::new().build()).build()
//! };
//! ```
//!
//! The cost is one virtual call per interceptor per packet, which is nothing beside SRTP.
//!
//! # Stream Binding
//!
//! Before interceptors can process packets for a stream, the stream must be bound:
//!
//! ```
//! use rtci_interceptor::{Slot, Interceptor, RTCPFeedback, RTPHeaderExtension, Registry, StreamInfo};
//!
//! let mut chain = Registry::new().build();
//!
//! // Create stream info with NACK and TWCC support
//! let stream_info = StreamInfo {
//!     ssrc: 0x12345678,
//!     clock_rate: 90000,
//!     mime_type: "video/VP8".to_string(),
//!     payload_type: 96,
//!     rtcp_feedback: vec![RTCPFeedback {
//!         typ: "nack".to_string(),
//!         parameter: String::new(),
//!     }],
//!     rtp_header_extensions: vec![RTPHeaderExtension {
//!         uri: "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01".to_string(),
//!         id: 5,
//!     }],
//!     ..Default::default()
//! };
//!
//! // Bind for outgoing streams (sender side)
//! chain.bind_local_stream(&stream_info);
//!
//! // Bind for incoming streams (receiver side)
//! chain.bind_remote_stream(&stream_info);
//! ```
//!
//! # Writing your own
//!
//! Implement [`sansio::Protocol`] and [`Interceptor`], then add it wherever it belongs in the
//! list. What `handle_*` takes in, `poll_*` gives back — so even a pass-through needs a queue,
//! because the queue is what the next interceptor is fed from:
//!
//! ```
//! use rtci_interceptor::{Slot, Interceptor, Registry, StreamInfo, TaggedPacket};
//! use sansio::Protocol;
//! use std::collections::VecDeque;
//! use std::time::Instant;
//!
//! /// Counts packets on their way out.
//! #[derive(Default)]
//! struct Counter {
//!     sent: u64,
//!     read_queue: VecDeque<TaggedPacket>,
//!     write_queue: VecDeque<TaggedPacket>,
//! }
//!
//! impl Protocol<TaggedPacket, TaggedPacket, ()> for Counter {
//!     type Rout = TaggedPacket;
//!     type Wout = TaggedPacket;
//!     type Eout = ();
//!     type Error = shared::error::Error;
//!     type Time = Instant;
//!
//!     fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
//!         self.read_queue.push_back(msg);
//!         Ok(())
//!     }
//!
//!     fn poll_read(&mut self) -> Option<Self::Rout> {
//!         self.read_queue.pop_front()
//!     }
//!
//!     fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
//!         self.sent += 1;
//!         self.write_queue.push_back(msg); // queueing nothing would swallow it
//!         Ok(())
//!     }
//!
//!     fn poll_write(&mut self) -> Option<Self::Wout> {
//!         self.write_queue.pop_front()
//!     }
//! }
//!
//! impl Interceptor for Counter {
//!     fn bind_local_stream(&mut self, _info: &StreamInfo) {}
//!     fn unbind_local_stream(&mut self, _info: &StreamInfo) {}
//!     fn bind_remote_stream(&mut self, _info: &StreamInfo) {}
//!     fn unbind_remote_stream(&mut self, _info: &StreamInfo) {}
//! }
//!
//! let chain = Registry::new().with(Slot::NackGenerator, Counter::default()).build();
//! # let _ = chain;
//! ```
//!
//! Queue nothing to drop or delay a packet, and queue delayed or generated ones whenever they are
//! ready — from [`handle_timeout`](sansio::Protocol::handle_timeout), say. They leave through
//! `poll_*` and continue through every interceptor ahead.

#![warn(rust_2018_idioms)]
#![warn(missing_docs)]
#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::time::Instant;

/// Queues `item` on an interceptor's queue. An empty queue's first place is made alone: the
/// chain hands an interceptor one packet at a time, and a queue growing from nothing takes four
/// places (about 900 bytes of packets), which every queue a control message passed through
/// would then keep for the life of the connection. A queue that holds more grows as before.
pub(crate) fn enqueue<T>(queue: &mut std::collections::VecDeque<T>, item: T) {
  if queue.capacity() == 0 {
    queue.reserve_exact(1);
  }
  queue.push_back(item);
}

pub(crate) mod chain;
pub(crate) mod default_chain;
pub(crate) mod noop;
pub(crate) mod pass_through;
pub(crate) mod registry;

pub(crate) mod adaptive_jitter_buffer;
pub(crate) mod audio_red;
pub(crate) mod cc;
pub(crate) mod circuit_breaker;
pub(crate) mod fec_layer;
pub(crate) mod fec_sent;
pub(crate) mod fec_session;
pub(crate) mod first_transmission;
pub(crate) mod flexfec;
pub(crate) mod gcc;
pub(crate) mod intervalpli;
pub(crate) mod jitterbuffer;
pub(crate) mod keyframe;
pub(crate) mod nack;
pub(crate) mod never_sent;
pub(crate) mod ntp_timestamp;
pub(crate) mod pacing;
pub(crate) mod packet;
pub(crate) mod pause_resume;
pub(crate) mod remote_bitrate_limit;
pub(crate) mod report;
pub(crate) mod rfc8888;
pub(crate) mod rtcp_session;
/// Internal zero-allocation wire-level RTCP compound parser and classifier.
#[doc(hidden)]
pub mod rtcp_wire;
pub(crate) mod rtp_session;
pub(crate) mod rtpfb;
pub(crate) mod stream_info;
pub(crate) mod tst;
pub(crate) mod twcc;
pub(crate) mod ulpfec;
pub(crate) mod wire_image;
pub(crate) mod xr;

// Fork additions kept over upstream (see FORK.md): the TWCC-driven GCC interceptor with its
// shared bitrate handle, and the adaptive (RFC 3550 jitter + playout-delay extension) jitter buffer.
pub use adaptive_jitter_buffer::JitterBufferBuilder as AdaptiveJitterBufferBuilder;
pub use adaptive_jitter_buffer::JitterBufferControl;
pub use adaptive_jitter_buffer::JitterBufferInterceptor as AdaptiveJitterBufferInterceptor;
pub use audio_red::AudioRedundancy;
pub use audio_red::RED_AUDIO_DEFAULT_MAX_PAYLOAD_SIZE;
pub use audio_red::RED_AUDIO_DEFAULT_REDUNDANCY;
pub use audio_red::RED_AUDIO_LOSS_ON;
pub use audio_red::RedAudioBuilder;
pub use audio_red::RedAudioInterceptor;
pub use audio_red::RedundantEncoding;
pub use cc::estimator::BandwidthEstimator;
pub use cc::estimator::ConstantBitrate;
pub use cc::estimator::EstimatorStats;
pub use cc::estimator::FlowCodepoints;
pub use cc::fec_rate::FEC_DEFAULT_LATENCY_BUDGET;
pub use cc::fec_rate::FecRate;
pub use cc::fec_rate::LossPattern as FecLossPattern;
pub use cc::fec_rate::MIN_LOSS as FEC_MIN_LOSS;
pub use cc::feedback::CongestionFeedbackFormat;
pub use cc::feedback::negotiated_congestion_feedback;
pub use cc::feedback_cadence::CongestionFeedbackCadence;
pub use cc::feedback_cadence::PER_FRAME_INTERVAL;
pub use cc::feedback_cadence::PER_FRAME_MAX_INTERVAL;
pub use cc::feedback_cadence::STABLE_JITTER as STABLE_FEEDBACK_JITTER;
pub use cc::feedback_cadence::STABLE_MAX_INTERVAL as STABLE_FEEDBACK_MAX_INTERVAL;
pub use cc::feedback_cadence::STABLE_QUEUE as STABLE_FEEDBACK_QUEUE;
pub use cc::feedback_cadence::STABLE_REPORTS as STABLE_FEEDBACK_REPORTS;
pub use cc::feedback_cadence::STABLE_STRETCH as STABLE_FEEDBACK_STRETCH;
pub use cc::interceptor::CongestionControlBuilder;
pub use cc::interceptor::CongestionControlHandle;
pub use cc::interceptor::CongestionControlInterceptor;
pub use cc::interceptor::DEFAULT_PRUNE_HORIZON as CONGESTION_CONTROL_DEFAULT_PRUNE_HORIZON;
pub use cc::interceptor::REMB_TIMEOUT;
pub use cc::interceptor::SendEstimate;
pub use cc::probe::AfterDropProbe;
pub use cc::probe::PROBE_AFTER_DROP_TIMEOUT;
pub use cc::probe::PROBE_APPLICATION_LIMITED_INTERVAL;
pub use cc::probe::PROBE_DROP_MEMORY;
pub use cc::probe::PROBE_MAX_OCTETS;
pub use cc::probe::PROBE_MIN_DURATION;
pub use cc::probe::PROBE_MIN_PACKETS;
pub use cc::probe::PROBE_RECOVERY_INTERVAL;
pub use cc::probe::PROBE_RESULT_TIMEOUT;
pub use cc::probe::ProbeController;
pub use cc::probe::ProbeFill;
pub use cc::probe::ProbePacket;
pub use cc::probe::ProbeRequest;
pub use cc::probe::burst_estimate;
pub use cc::probe::probe_estimate;
pub use cc::tmmbr::TMMBR_OWNER_TIMEOUT;
pub use cc::tmmbr::TmmbEntry;
pub use cc::tmmbr_request::TMMBR_REPEAT_INTERVAL;
pub use cc::tmmbr_request::TmmbrControl;
pub use circuit_breaker::CircuitBreakerBuilder;
pub use circuit_breaker::CircuitBreakerHandle;
pub use circuit_breaker::CircuitBreakerInterceptor;
pub use circuit_breaker::CircuitBreakerNotice;
pub use circuit_breaker::CircuitBreakerReason;
pub use circuit_breaker::CircuitBreakerState;
pub use circuit_breaker::DEFAULT_NON_REPORTING_THRESHOLD as CIRCUIT_BREAKER_NON_REPORTING_THRESHOLD;
pub use circuit_breaker::DEFAULT_RTCP_INTERVAL as CIRCUIT_BREAKER_RTCP_INTERVAL;
pub use circuit_breaker::MediaUsability;
pub use circuit_breaker::PacketSize as CircuitBreakerPacketSize;
pub use default_chain::DefaultChainHandles;
pub use default_chain::DefaultMediaChainConfig;
pub use default_chain::DefaultMediaChainOptions;
pub use default_chain::DefaultRedAudioConfig;
pub use fec_sent::FecSent;
pub use fec_session::FecSessionSsrcMap;
pub use flexfec::bit_array::BitArray;
pub use flexfec::coverage::MAX_FEC_PACKETS;
pub use flexfec::coverage::MAX_MEDIA_PACKETS;
pub use flexfec::coverage::ProtectionCoverage;
pub use flexfec::draft03::decoder::FlexFec03Decoder;
pub use flexfec::draft03::decoder::ParseError as FlexFecParseError;
pub use flexfec::draft03::encoder::DRAFT03_MAX_MEDIA_PACKETS as FLEXFEC03_MAX_MEDIA_PACKETS;
pub use flexfec::draft03::encoder::DRAFT03_MAX_REPAIR_PACKET_SIZE as FLEXFEC03_MAX_REPAIR_PACKET_SIZE;
pub use flexfec::draft03::encoder::FlexFec03Encoder;
pub use flexfec::draft03::receiver::FlexFec03ReceiveBuilder;
pub use flexfec::draft03::receiver::FlexFec03ReceiveInterceptor;
pub use flexfec::draft03::sender::DEFAULT_NUM_FEC_PACKETS;
pub use flexfec::draft03::sender::DEFAULT_NUM_MEDIA_PACKETS;
pub use flexfec::draft03::sender::FlexFec03SendBuilder;
pub use flexfec::draft03::sender::FlexFec03SendInterceptor;
pub use flexfec::rfc8627::decoder::FLEXFEC_DEFAULT_REPAIR_WINDOW;
pub use flexfec::rfc8627::decoder::FlexFecDecoder;
pub use flexfec::rfc8627::decoder::FlexFecDecoderConfig;
pub use flexfec::rfc8627::decoder::FlexFecDecoderStats;
pub use flexfec::rfc8627::encoder::FlexFecEncodeError;
pub use flexfec::rfc8627::encoder::FlexFecEncoder;
pub use flexfec::rfc8627::encoder::FlexFecLayout;
pub use flexfec::rfc8627::encoder::FlexFecProtection;
pub use flexfec::rfc8627::header::FLEXFEC_MAX_MASK_BITS;
pub use flexfec::rfc8627::header::FLEXFEC_MAX_PROTECTED_SSRCS;
pub use flexfec::rfc8627::header::FLEXFEC_RECOVERY_SIZE;
pub use flexfec::rfc8627::header::FlexFecBlock;
pub use flexfec::rfc8627::header::FlexFecHeader;
pub use flexfec::rfc8627::header::FlexFecHeaderError;
pub use flexfec::rfc8627::header::FlexFecProtected;
pub use flexfec::rfc8627::params::FlexFecParameters;
pub use flexfec::rfc8627::receiver::FLEXFEC_MAX_REPAIR_WINDOW;
pub use flexfec::rfc8627::receiver::FlexFecReceiveBuilder;
pub use flexfec::rfc8627::receiver::FlexFecReceiveInterceptor;
pub use flexfec::rfc8627::sender::FLEXFEC_DEFAULT_PROTECTION;
pub use flexfec::rfc8627::sender::FlexFecSendBuilder;
pub use flexfec::rfc8627::sender::FlexFecSendInterceptor;
pub use gcc::arrival_group::ArrivalGroup;
pub use gcc::arrival_group::ArrivalGroupAccumulator;
pub use gcc::arrival_group::DEFAULT_BURST_INTERVAL as GCC_DEFAULT_BURST_INTERVAL;
pub use gcc::arrival_group::InterGroupDelay;
pub use gcc::estimator::APPLICATION_LIMITED_SHARE as GCC_APPLICATION_LIMITED_SHARE;
pub use gcc::estimator::DEFAULT_INITIAL_BITRATE as GCC_INITIAL_BITRATE;
pub use gcc::estimator::DEFAULT_MAX_BITRATE as GCC_MAX_BITRATE;
pub use gcc::estimator::DEFAULT_MIN_BITRATE as GCC_MIN_BITRATE;
pub use gcc::estimator::Gcc;
pub use gcc::kalman::Kalman;
pub use gcc::l4s::EcnReaction;
pub use gcc::l4s::PragueEcnConfig;
pub use gcc::l4s::PragueEcnController;
pub use gcc::loss::DEFAULT_HIGH_LOSS as GCC_HIGH_LOSS;
pub use gcc::loss::DEFAULT_LOSS_INTERVAL as GCC_LOSS_INTERVAL;
pub use gcc::loss::DEFAULT_LOW_LOSS as GCC_LOW_LOSS;
pub use gcc::loss::LossController;
pub use gcc::loss_based_v2::LossBasedBweV2;
pub use gcc::loss_based_v2::LossBasedBweV2Config;
pub use gcc::loss_based_v2::LossBasedEstimator;
pub use gcc::loss_based_v2::LossBasedState;
pub use gcc::overuse::DEFAULT_OVERUSE_TIME as GCC_DEFAULT_OVERUSE_TIME;
pub use gcc::overuse::OveruseDetector;
pub use gcc::overuse::Usage;
pub use gcc::queue_limit::QUEUE_AT_LIMIT_MIN_DELAY;
pub use gcc::queue_limit::QUEUE_AT_LIMIT_SHARE;
pub use gcc::queue_limit::QUEUE_BASE_WINDOW;
pub use gcc::queue_limit::QUEUE_HIGH_WINDOW;
pub use gcc::queue_limit::QueueLimitDetector;
pub use gcc::rate_calc::DEFAULT_WINDOW as GCC_RATE_WINDOW;
pub use gcc::rate_calc::RateCalculator;
pub use gcc::rate_control::DEFAULT_DECREASE_FACTOR as GCC_DECREASE_FACTOR;
pub use gcc::rate_control::DEFAULT_INCREASE_FACTOR as GCC_INCREASE_FACTOR;
pub use gcc::rate_control::DEFAULT_RATE_CONTROL_INTERVAL as GCC_RATE_CONTROL_INTERVAL;
pub use gcc::rate_control::RateController;
pub use gcc::rate_control::ReceivedRateBound;
pub use gcc::remb::ABS_SEND_TIME_SLOT;
pub use gcc::remb::ABS_SEND_TIME_URI;
pub use gcc::remb::AbsSendTimeInterceptor;
pub use gcc::remb::GOOG_REMB;
pub use gcc::remb::REMB_DECREASE_TRIGGER;
pub use gcc::remb::REMB_GENERATOR_SLOT;
pub use gcc::remb::REMB_INITIALIZATION_TIME;
pub use gcc::remb::REMB_MAX_INTERVAL;
pub use gcc::remb::REMB_UPDATE_INTERVAL;
pub use gcc::remb::RembGeneratorBuilder;
pub use gcc::remb::RembGeneratorInterceptor;
pub use gcc::slope::DelayTrend;
pub use gcc::slope::SlopeEstimator;
pub use gcc::state::RateControlState;
pub use gcc::threshold::AdaptiveThreshold;
pub use gcc::threshold::DEFAULT_INITIAL_MS as GCC_THRESHOLD_INITIAL_MS;
pub use gcc::threshold::ThresholdTimeBase;
pub use gcc::trendline::DelayEstimator;
pub use gcc::trendline::TrendlineConfig;
pub use gcc::trendline::TrendlineEstimator;
pub use gcc::twcc_gcc::GccHandle;
pub use gcc::twcc_gcc::GccInterceptor;
pub use gcc::twcc_gcc::GccInterceptorBuilder;
pub use gcc::twcc_gcc::GccShared;
/// Derive macros for nested (`#[next]`-field) interceptors.
pub use interceptor_derive::Interceptor;
/// Derive macros for nested (`#[next]`-field) interceptors.
pub use interceptor_derive::interceptor;
pub use intervalpli::generator::DEFAULT_INTERVAL as INTERVAL_PLI_DEFAULT_INTERVAL;
pub use intervalpli::generator::IntervalPliInterceptor;
pub use jitterbuffer::buffer::JitterBuffer;
pub use jitterbuffer::buffer::JitterBufferStats;
pub use jitterbuffer::buffer::Rejected;
pub use jitterbuffer::buffer::State as JitterBufferState;
pub use jitterbuffer::discards::JitterBufferDiscards;
pub use jitterbuffer::receiver::DEFAULT_CAPACITY as JITTER_BUFFER_DEFAULT_CAPACITY;
pub use jitterbuffer::receiver::DEFAULT_DEPTH as JITTER_BUFFER_DEFAULT_DEPTH;
pub use jitterbuffer::receiver::JitterBufferBuilder;
pub use jitterbuffer::receiver::JitterBufferInterceptor;
pub use keyframe::FirCommands;
pub use keyframe::KeyFrameRequestInterceptor;
pub use keyframe::LocalKeyFrameRequest;
pub use nack::NackControl;
pub use nack::generator::DEFAULT_INTERVAL as NACK_DEFAULT_INTERVAL;
pub use nack::generator::DEFAULT_REPEAT_INTERVAL as NACK_DEFAULT_REPEAT_INTERVAL;
pub use nack::generator::DEFAULT_ROUND_TRIP_TIME as NACK_DEFAULT_ROUND_TRIP_TIME;
pub use nack::generator::NackGeneratorBuilder;
pub use nack::generator::NackGeneratorInterceptor;
pub use nack::generator::SUGGESTED_MAX_NACKS_PER_PACKET as NACK_SUGGESTED_MAX_NACKS_PER_PACKET;
pub use nack::generator::SUGGESTED_MAX_PACKET_AGE as NACK_SUGGESTED_MAX_PACKET_AGE;
pub use nack::responder::MAX_REPAIR_AGE as NACK_MAX_REPAIR_AGE;
pub use nack::responder::MAX_RETRANSMISSION_RESERVE;
pub use nack::responder::MinimumTarget;
pub use nack::responder::NackResponderBuilder;
pub use nack::responder::NackResponderInterceptor;
pub use nack::responder::PENDING_REQUEST_LIFETIME;
pub use nack::responder::PROBE_PADDING_OCTETS;
pub use nack::responder::REPAIR_BACKLOG_BOUND as NACK_REPAIR_BACKLOG_BOUND;
pub use nack::responder::RETRANSMISSION_RATE_WINDOW;
pub use nack::responder::RetransmissionRateLimit;
pub use nack::responder::RetransmissionReserve;
pub use noop::NoopInterceptor;
pub use ntp_timestamp::NTP_TIMESTAMP_INITIAL_WINDOW;
pub use ntp_timestamp::NTP_TIMESTAMP_INTERVAL;
pub use ntp_timestamp::NTP_TIMESTAMP_SLOT;
pub use ntp_timestamp::NtpTimestampBuilder;
pub use ntp_timestamp::NtpTimestampInterceptor;
pub use pacing::pacer::BURST_TIME as PACER_BURST_TIME;
pub use pacing::pacer::MIN_BURST_BITS as PACER_MIN_BURST_BITS;
pub use pacing::pacer::Pacer;
pub use pacing::sender::Backlog as PacerBacklog;
pub use pacing::sender::DEFAULT_BITRATE as PACER_DEFAULT_BITRATE;
pub use pacing::sender::DEFAULT_QUEUE_LIMIT as PACER_DEFAULT_QUEUE_LIMIT;
pub use pacing::sender::DEFAULT_QUEUE_TIME_LIMIT as PACER_DEFAULT_QUEUE_TIME_LIMIT;
pub use pacing::sender::PacerBuilder;
pub use pacing::sender::PacerDiscard;
pub use pacing::sender::PacerFlush;
pub use pacing::sender::PacerInterceptor;
pub use pacing::sender::PacerPause;
pub use pacing::sender::PacerPriorities;
pub use pacing::sender::QueueOverflow as PacerQueueOverflow;
pub use pacing::sender::RetransmissionsLeft;
pub use pacing::sender::StreamsNotSending;
pub use packet::Attribute;
pub use packet::AttributedPacket;
pub use packet::Packet;
pub use packet::TaggedPacket;
pub use pass_through::PassThroughInterceptor;
pub use pause_resume::PAUSE_DEFAULT_REPORT_INTERVAL;
pub use pause_resume::PAUSE_DEFAULT_ROUND_TRIP_TIME;
pub use pause_resume::PAUSE_MEDIA_BOUNDARY_MAX_WAIT;
pub use pause_resume::PAUSED_REPETITIONS;
pub use pause_resume::PauseCapability;
pub use pause_resume::PauseResumeBuilder;
pub use pause_resume::PauseResumeControl;
pub use pause_resume::PauseResumeHandle;
pub use pause_resume::PauseResumeInterceptor;
pub use pause_resume::PauseState;
pub use pause_resume::RTCP_FB_CCM_PAUSE;
pub use pause_resume::RemotePauseState;
pub use pause_resume::pause_config_answer;
pub use registry::Registry;
pub use registry::Slot;
pub use remote_bitrate_limit::REMOTE_BITRATE_LIMIT_SLOT;
pub use remote_bitrate_limit::RemoteBitrateLimit;
pub use remote_bitrate_limit::RemoteBitrateLimitInterceptor;
pub use report::receiver::RTCP_FB_RRTR;
pub use report::receiver::ReceiverReportBuilder;
pub use report::receiver::ReceiverReportInterceptor;
pub use report::sender::SenderReportBuilder;
pub use report::sender::SenderReportInterceptor;
pub use rfc8888::ecn::CONFIRMATIONS as ECN_CONFIRMATIONS;
pub use rfc8888::ecn::DEFAULT_RETRY_AFTER as ECN_DEFAULT_RETRY_AFTER;
pub use rfc8888::ecn::EcnFailure;
pub use rfc8888::ecn::EcnInitiation;
pub use rfc8888::ecn::EcnMarking;
pub use rfc8888::ecn::EcnState;
pub use rfc8888::ecn::EcnValidation;
pub use rfc8888::ecn::EctPreference;
pub use rfc8888::ecn::PROBE_INTERVAL as ECN_PROBE_INTERVAL;
pub use rfc8888::ecn::PROBE_SPACING as ECN_PROBE_SPACING;
pub use rfc8888::recorder::CcFeedbackRecorder;
pub use rfc8888::sender::DEFAULT_INTERVAL as RFC8888_DEFAULT_INTERVAL;
pub use rfc8888::sender::DEFAULT_MAX_REPORT_SIZE as RFC8888_DEFAULT_MAX_REPORT_SIZE;
pub use rfc8888::sender::Rfc8888Builder;
pub use rfc8888::sender::Rfc8888Interceptor;
pub use rtcp_session::RTCP_SESSION_DEFAULT_MTU;
pub use rtcp_session::RTCP_SESSION_DEFAULT_T_RR_INTERVAL;
pub use rtcp_session::RTCP_SESSION_MIN_BANDWIDTH;
pub use rtcp_session::RTCP_SESSION_NOMINAL_AUDIO_BANDWIDTH;
pub use rtcp_session::RTCP_SESSION_NOMINAL_VIDEO_BANDWIDTH;
pub use rtcp_session::RepeatInRegularReports;
pub use rtcp_session::RtcpBandwidth;
pub use rtcp_session::RtcpBandwidthShare;
pub use rtcp_session::RtcpProfile;
pub use rtcp_session::RtcpReportingInterval;
pub use rtcp_session::RtcpSessionBuilder;
pub use rtcp_session::RtcpSessionControl;
pub use rtcp_session::RtcpSessionEvent;
pub use rtcp_session::RtcpSessionInterceptor;
pub use rtcp_session::identity::RtcpRandom;
pub use rtcp_session::identity::generate_rtcp_cname;
pub use rtp_session::PathChanged;
pub use rtp_session::PerRtpSession;
pub use rtp_session::RtpSession;
pub use rtp_session::RtpSessionAssignment;
pub use rtpfb::acknowledgement::Acknowledgement;
pub use rtpfb::acknowledgement::PacketReport;
pub use rtpfb::acknowledgement::Report;
pub use rtpfb::convert::FeedbackTimeline;
pub use rtpfb::convert::convert_ccfb;
pub use rtpfb::convert::convert_twcc;
pub use rtpfb::history::History;
pub use stream_info::FecSessionStream;
pub use stream_info::RTCPFeedback;
pub use stream_info::RTPHeaderExtension;
pub use stream_info::StreamInfo;
pub use tst::TstnResponderBuilder;
pub use tst::TstnResponderInterceptor;
pub use tst::TstrCommands;
pub use tst::VbcmCommands;
pub use twcc::receiver::TwccReceiverBuilder;
pub use twcc::receiver::TwccReceiverInterceptor;
pub use twcc::sender::RETRANSMISSION_REPORT_HORIZON;
pub use twcc::sender::ReportedRetransmission;
pub use twcc::sender::RetransmissionsReported;
pub use twcc::sender::TwccSenderBuilder;
pub use twcc::sender::TwccSenderInterceptor;
pub use ulpfec::FEC_HEADER_LENGTH as ULPFEC_HEADER_LENGTH;
pub use ulpfec::FecSessionPacket;
pub use ulpfec::LONG_MASK_BITS as ULPFEC_LONG_MASK_BITS;
pub use ulpfec::MAX_LEVELS as ULPFEC_MAX_LEVELS;
pub use ulpfec::ProtectionLevel as UlpfecProtectionLevel;
pub use ulpfec::RedFecPayload;
pub use ulpfec::RedPlacement;
pub use ulpfec::SHORT_MASK_BITS as ULPFEC_SHORT_MASK_BITS;
pub use ulpfec::UlpfecDecoder;
pub use ulpfec::UlpfecDecoderStats;
pub use ulpfec::UlpfecEncoder;
pub use ulpfec::UlpfecError;
pub use ulpfec::UlpfecLevel;
pub use ulpfec::UlpfecPacket;
pub use ulpfec::UlpfecReceiveBuilder;
pub use ulpfec::UlpfecReceiveInterceptor;
pub use ulpfec::UlpfecReceiveStats;
pub use ulpfec::UlpfecRepair;
pub use ulpfec::UlpfecSendBuilder;
pub use ulpfec::UlpfecSendInterceptor;
pub use ulpfec::UlpfecStreamPacketizer;
pub use ulpfec::decoder::ULPFEC_MAX_HELD_FEC;
pub use ulpfec::decoder::ULPFEC_MEDIA_WINDOW;
pub use ulpfec::depacketize_red as depacketize_red_for_ulpfec;
pub use ulpfec::one_level_only_from_fmtp as ulpfec_one_level_only_from_fmtp;
pub use ulpfec::sender::ULPFEC_DEFAULT_NUM_FEC_PACKETS;
pub use ulpfec::sender::ULPFEC_DEFAULT_NUM_MEDIA_PACKETS;
pub use ulpfec::sender::ULPFEC_MAX_HELD_FEC_PACKETS;
pub use ulpfec::validate_scheme as validate_ulpfec_scheme;
pub use wire_image::MAX_HELD_WIRE_IMAGES;
pub use wire_image::WireImageTap;
pub use wire_image::WireImages;
pub use wire_image::wire_image_tap;
pub use xr::CallQuality;
pub use xr::DEFAULT_GMIN as XR_DEFAULT_GMIN;
pub use xr::DEFAULT_INTERVAL as XR_DEFAULT_INTERVAL;
pub use xr::DEFAULT_MAX_BLOCK_SIZE as XR_DEFAULT_MAX_BLOCK_SIZE;
pub use xr::JitterBufferMetrics;
pub use xr::RTCP_FB_NACK_ECN;
pub use xr::RTCP_FB_XR;
pub use xr::RTCP_XR_ECN_SUMMARY;
pub use xr::XrReportBuilder;
pub use xr::XrReportHandle;
pub use xr::XrReportInterceptor;

/// One interceptor of packet processing.
///
/// An interceptor is a [`sansio::Protocol`] like everything else in this stack: packets arrive
/// through `handle_read`/`handle_write` and leave through `poll_read`/`poll_write`. What is
/// different is that nothing is wired to anything — an interceptor does not know what is on either
/// side of it. [`Registry`] builds a flat list and the chain it returns moves packets along it.
///
/// # The contract
///
/// **What `handle_*` takes in, `poll_*` gives back.** The chain hands you a packet, then asks what
/// you have ready; whatever you return is what the next interceptor receives. So an interceptor
/// that passes packets through still needs a queue — take the packet in `handle_read`, hand it
/// back from `poll_read`.
///
/// | To | Do |
/// |---|---|
/// | pass a packet through | queue it in `handle_*`, return it from `poll_*` |
/// | transform it | queue the modified packet |
/// | drop or delay it | queue nothing; a delayed one is queued later, from `handle_timeout` |
/// | generate one | queue it whenever you like; it joins the walk from `poll_*` |
/// | act on a timer | `handle_timeout`, and report the deadline from `poll_timeout` |
///
/// # What you emit continues
///
/// A packet returned from `poll_write` is handed to the next interceptor in the walk and passes
/// through every one still ahead of it. Nothing can bypass an interceptor by being generated past
/// it — which is the class of bug the previous, nested design allowed, and why a retransmission
/// used to escape the pacer, the transport-wide numbering and the send history.
///
/// The same is true in reverse: it also means **nothing reaches the wire or the application except
/// by passing through the interceptors that follow it**. An interceptor that keeps a packet to
/// itself keeps it from everything downstream, deliberately.
///
/// # Direction
///
/// Read walks the list forwards, write walks it in reverse, so one ordering serves both: the first
/// interceptor is closest to the network in both directions.
///
pub trait Interceptor:
  sansio::Protocol<
    TaggedPacket,
    TaggedPacket,
    (),
    Rout = TaggedPacket,
    Wout = TaggedPacket,
    Eout = (),
    Time = Instant,
    Error = shared::error::Error,
  > + Send
  + Sync
{
  /// Wraps this interceptor in an outer one built by `f`, for nested (`#[next]`-field)
  /// interceptors written with the [`Interceptor`](derive@Interceptor) derive. The result is an
  /// ordinary interceptor and can be placed in a [`Registry`] slot.
  ///
  /// Kept by the Brainwires fork: upstream removed it with the list-based chain.
  fn with<O, F>(self, f: F) -> O
  where
    Self: Sized,
    F: FnOnce(Self) -> O,
    O: Interceptor,
  {
    f(self)
  }

  /// bind_local_stream lets you modify any outgoing RTP packets. It is called once for per LocalStream. The returned method
  /// will be called once per rtp packet.
  fn bind_local_stream(&mut self, info: &StreamInfo);

  /// unbind_local_stream is called when the Stream is removed. It can be used to clean up any data related to that track.
  fn unbind_local_stream(&mut self, info: &StreamInfo);

  /// The local stream `info` moves to another RTP session (its m= section moved to another
  /// transport, as a bundling answer does): it leaves this one without ending, so nothing
  /// says it left (no RTCP BYE, RFC 3550 section 6.6). Unbinds it by default.
  fn move_local_stream_out(&mut self, info: &StreamInfo) {
    self.unbind_local_stream(info);
  }

  /// bind_remote_stream lets you modify any incoming RTP packets. It is called once for per RemoteStream. The returned method
  /// will be called once per rtp packet.
  fn bind_remote_stream(&mut self, info: &StreamInfo);

  /// unbind_remote_stream is called when the Stream is removed. It can be used to clean up any data related to that track.
  fn unbind_remote_stream(&mut self, info: &StreamInfo);

  /// Whether everything `poll_read` and `poll_write` hand out was queued by a call the chain
  /// made (`handle_read`, `handle_write`, `handle_timeout`, `close`, a stream bound or
  /// unbound), into this interceptor or into another of the same chain it shares state with
  /// (as a FEC encoder reads the packets the wire-image tap saw leave): once both return
  /// `None` on a pass that moved nothing through the chain, they keep returning `None` until
  /// the chain is next handed something. `false` by default: an interceptor whose output can
  /// appear from outside the chain (a channel or a handle the application feeds) is polled on
  /// every pass.
  ///
  /// A chain whose interceptors all say `true` skips the pass over them that a `poll_read` or
  /// `poll_write` would make while nothing has been handed to it since a pass that found
  /// nothing: what it hands out, and when, is the same.
  fn idle_until_called(&self) -> bool {
    false
  }

  /// Whether a `poll_read` now would return `None` and change nothing, so that a caller
  /// with nothing to hand in may leave it uncalled. `false` (the default) when it cannot
  /// tell: then the caller polls.
  fn read_quiescent(&self) -> bool {
    false
  }

  /// Whether a `poll_write` now would return `None` and change nothing, as
  /// [`Interceptor::read_quiescent`] for the write leg.
  fn write_quiescent(&self) -> bool {
    false
  }

  /// Like [`Protocol::handle_read`](sansio::Protocol::handle_read), carrying the RTP session
  /// index out of band so chains that route sessions natively avoid allocating a per-packet
  /// [`RtpSession`] attribute.
  fn handle_read_session(
    &mut self,
    session: Option<usize>,
    mut msg: TaggedPacket,
  ) -> Result<(), shared::error::Error> {
    if let Some(session) = session {
      msg.message.add(RtpSession(session).attribute());
    }
    self.handle_read(msg)
  }

  /// Whether this interceptor chain supports the direct raw-RTCP read fast path for
  /// single-session compound packets (`SR | RR | SDES | XR(RRTR/DLRR)`).
  #[doc(hidden)]
  fn supports_raw_rtcp_read(&self) -> bool {
    false
  }

  /// Process a validated, decrypted compound RTCP wire buffer directly without unmarshalling
  /// into `Vec<Box<dyn rtcp::Packet>>`. Only called when [`Self::supports_raw_rtcp_read`] is
  /// `true` and [`rtcp_wire::is_fast_path_rtcp`] returned `true`.
  #[doc(hidden)]
  fn handle_read_raw_rtcp(
    &mut self,
    _now: Instant,
    _transport: shared::TransportContext,
    _raw: &[u8],
  ) -> Result<(), shared::error::Error> {
    Ok(())
  }

  /// Poll the next outbound item from the chain, allowing raw RTCP compound wire buffers to
  /// bypass `Vec<Box<dyn rtcp::Packet>>` construction and marshalling.
  #[doc(hidden)]
  fn poll_write_raw(&mut self) -> Option<WritePoll> {
    self.poll_write().map(WritePoll::Packet)
  }
}

/// Outbound item emitted by [`Interceptor::poll_write_raw`].
#[doc(hidden)]
#[allow(clippy::large_enum_variant)]
pub enum WritePoll {
  /// A normal RTP or RTCP packet.
  Packet(TaggedPacket),
  /// A complete compound RTCP packet already serialized in wire format, typically with spare
  /// tail capacity for in-place SRTCP encryption.
  RawRtcp {
    /// Timestamp when the compound packet was produced.
    now: Instant,
    /// Transport context for the compound packet.
    transport: shared::TransportContext,
    /// Serialized compound RTCP bytes.
    bytes: bytes::BytesMut,
  },
}

/// An interceptor whose concrete type has been erased.
///
/// `Interceptor` is object safe, which is what lets a chain be a flat list of these rather than a
/// tower of nested types.
pub type BoxedInterceptor = Box<dyn Interceptor>;

impl<P: Interceptor + ?Sized> Interceptor for Box<P> {
  fn bind_local_stream(&mut self, info: &StreamInfo) {
    (**self).bind_local_stream(info)
  }

  fn unbind_local_stream(&mut self, info: &StreamInfo) {
    (**self).unbind_local_stream(info)
  }

  fn move_local_stream_out(&mut self, info: &StreamInfo) {
    (**self).move_local_stream_out(info)
  }

  fn bind_remote_stream(&mut self, info: &StreamInfo) {
    (**self).bind_remote_stream(info)
  }

  fn unbind_remote_stream(&mut self, info: &StreamInfo) {
    (**self).unbind_remote_stream(info)
  }

  fn idle_until_called(&self) -> bool {
    (**self).idle_until_called()
  }

  fn read_quiescent(&self) -> bool {
    (**self).read_quiescent()
  }

  fn write_quiescent(&self) -> bool {
    (**self).write_quiescent()
  }

  fn handle_read_session(
    &mut self,
    session: Option<usize>,
    msg: TaggedPacket,
  ) -> Result<(), shared::error::Error> {
    (**self).handle_read_session(session, msg)
  }

  fn supports_raw_rtcp_read(&self) -> bool {
    (**self).supports_raw_rtcp_read()
  }

  fn handle_read_raw_rtcp(
    &mut self,
    now: Instant,
    transport: shared::TransportContext,
    raw: &[u8],
  ) -> Result<(), shared::error::Error> {
    (**self).handle_read_raw_rtcp(now, transport, raw)
  }

  fn poll_write_raw(&mut self) -> Option<WritePoll> {
    (**self).poll_write_raw()
  }
}

/// Blanket implementation for mutable references.
///
/// This lets a borrowed chain satisfy an `Interceptor` bound, so a function taking
/// `I: Interceptor` by value can be called with `&mut chain` and leave ownership with the
/// caller. It mirrors [`sansio::Protocol`]'s own `&mut P` implementation, and the same idiom
/// in `std` (`impl Read for &mut R`, `impl Iterator for &mut I`).
///
/// This is only expressible because [`Interceptor`] does not require `'static`: `&'a mut P`
/// outlives only `'a`. [`Registry::with`] is where the `'static` bound is asked for instead —
/// locally, by the one method that has to box what it is given.
impl<P: Interceptor + ?Sized> Interceptor for &mut P {
  fn bind_local_stream(&mut self, info: &StreamInfo) {
    (**self).bind_local_stream(info)
  }

  fn unbind_local_stream(&mut self, info: &StreamInfo) {
    (**self).unbind_local_stream(info)
  }

  fn move_local_stream_out(&mut self, info: &StreamInfo) {
    (**self).move_local_stream_out(info)
  }

  fn bind_remote_stream(&mut self, info: &StreamInfo) {
    (**self).bind_remote_stream(info)
  }

  fn unbind_remote_stream(&mut self, info: &StreamInfo) {
    (**self).unbind_remote_stream(info)
  }

  fn idle_until_called(&self) -> bool {
    (**self).idle_until_called()
  }

  fn read_quiescent(&self) -> bool {
    (**self).read_quiescent()
  }

  fn write_quiescent(&self) -> bool {
    (**self).write_quiescent()
  }

  fn handle_read_session(
    &mut self,
    session: Option<usize>,
    msg: TaggedPacket,
  ) -> Result<(), shared::error::Error> {
    (**self).handle_read_session(session, msg)
  }

  fn supports_raw_rtcp_read(&self) -> bool {
    (**self).supports_raw_rtcp_read()
  }

  fn handle_read_raw_rtcp(
    &mut self,
    now: Instant,
    transport: shared::TransportContext,
    raw: &[u8],
  ) -> Result<(), shared::error::Error> {
    (**self).handle_read_raw_rtcp(now, transport, raw)
  }

  fn poll_write_raw(&mut self) -> Option<WritePoll> {
    (**self).poll_write_raw()
  }
}

#[cfg(test)]
mod forward_test {
  use super::*;

  /// Records which stream calls it received; a move must not arrive as an unbind.
  #[derive(Default)]
  struct Calls {
    moved: usize,
    unbound: usize,
  }

  impl sansio::Protocol<TaggedPacket, TaggedPacket, ()> for Calls {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = shared::error::Error;
    type Time = std::time::Instant;
    fn handle_read(&mut self, _msg: TaggedPacket) -> Result<(), Self::Error> {
      Ok(())
    }
    fn poll_read(&mut self) -> Option<Self::Rout> {
      None
    }
    fn handle_write(&mut self, _msg: TaggedPacket) -> Result<(), Self::Error> {
      Ok(())
    }
    fn poll_write(&mut self) -> Option<Self::Wout> {
      None
    }
  }

  impl Interceptor for Calls {
    fn bind_local_stream(&mut self, _info: &StreamInfo) {}
    fn unbind_local_stream(&mut self, _info: &StreamInfo) {
      self.unbound += 1;
    }
    fn move_local_stream_out(&mut self, _info: &StreamInfo) {
      self.moved += 1;
    }
    fn bind_remote_stream(&mut self, _info: &StreamInfo) {}
    fn unbind_remote_stream(&mut self, _info: &StreamInfo) {}
  }

  /// A stream moving out reaches the interceptor as a move through a `Box` and a `&mut`, not
  /// as the default unbind (which would send an RTCP BYE for a stream that did not end).
  #[test]
  fn a_move_reaches_the_interceptor_through_box_and_reference() {
    let info = StreamInfo::default();
    let mut boxed: Box<Calls> = Box::default();
    boxed.move_local_stream_out(&info);
    assert_eq!((boxed.moved, boxed.unbound), (1, 0));
    let mut inner = Calls::default();
    {
      let mut by_ref = &mut inner;
      Interceptor::move_local_stream_out(&mut by_ref, &info);
    }
    assert_eq!((inner.moved, inner.unbound), (1, 0));
  }
}

#[cfg(test)]
mod enqueue_test {
  use std::collections::VecDeque;

  use super::*;

  /// A queue that hands on one packet at a time keeps one place (a packet's worth, about
  /// 220 bytes), not the four a growing queue starts with; one that holds more grows.
  #[test]
  fn a_queue_of_one_packet_at_a_time_keeps_one_place() {
    let packet = || TaggedPacket {
      now: Instant::now(),
      transport: shared::TransportContext::default(),
      message: AttributedPacket::new(Packet::Rtcp(vec![])),
    };
    let mut queue = VecDeque::new();
    for _ in 0..3 {
      enqueue(&mut queue, packet());
      assert!(queue.pop_front().is_some());
    }
    assert_eq!(queue.capacity(), 1);
    for _ in 0..5 {
      enqueue(&mut queue, packet());
    }
    assert_eq!(queue.len(), 5, "a queue that holds more grows as before");
  }
}
