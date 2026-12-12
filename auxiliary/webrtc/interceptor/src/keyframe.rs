//! Lets inbound key-frame requests reach the application.

use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::time::Duration;
use std::time::Instant;

use rtcp::payload_feedbacks::full_intra_request::FirEntry;
use rtcp::payload_feedbacks::full_intra_request::FullIntraRequest;
use rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use sansio::Protocol;
use shared::error::Error;

use crate::Attribute;
use crate::Interceptor;
use crate::Packet;
use crate::TaggedPacket;
use crate::stream_info::StreamInfo;

/// Marks inbound RTCP that asks for a key frame — a Picture Loss Indication (RFC 4585 §6.3.1) or
/// a Full Intra Request (RFC 5104 §4.3.1) — [`Attribute::DeliverToApplication`], so it passes the
/// chain's terminus ([`NoopInterceptor`](crate::NoopInterceptor)) instead of ending there.
///
/// # Why
///
/// The terminus ends every inbound RTCP packet no interceptor vouches for, which is right for
/// reports and feedback the chain itself acts on. A key-frame request is the exception: no
/// interceptor can act on it, because only the encoder can produce a key frame, and the encoder
/// is the application (or sits behind it). Swallowed, a receiver that lost its reference picture
/// asks again and again while the sender never hears it, and the picture stays broken until the
/// next scheduled key frame. So the requests are delivered: the application reads them as
/// `RTCMessage::RtcpPacket` (the whole compound packet the request arrived in).
///
/// # Repeated full intra requests
///
/// A FIR is a command with a sequence number (RFC 5104 section 4.3.1): the requester repeats
/// it, with the same number, until it sees the key frame, and "the encoder ... does not need
/// to act on a repetition". An FCI entry whose command sequence number is the one last seen
/// from that requester for that stream is a repetition and is not delivered again; a FIR left
/// with no entry is taken out of the compound packet. A PLI has no sequence number and is
/// always delivered.
///
/// # A minimum interval (optional)
///
/// By default every PLI and every new FIR command is delivered. RFC 4585 section 6.3.1.1
/// ("the sender MUST consider congestion control ..., which MAY restrict its ability to send
/// an intra frame") and RFC 5104 section 4.3.1.2 put the reaction on the sender's encoder,
/// which is the application's, and section 4.3.1.2 asks that encoder to answer a FIR "as soon
/// as possible": neither asks the transport to thin the requests out, so the engine does not
/// by default. [`with_min_interval`](Self::with_min_interval) does it for an application that
/// wants it: a PLI or FIR command for a media SSRC that comes less than the interval after
/// the last one delivered for that SSRC is taken out of the compound packet, as libwebrtc's
/// `EncoderRtcpFeedback` drops a request within 300 ms of the last one it passed on
/// (video/encoder_rtcp_feedback.cc @ a222406d, `kMinKeyframeSendIntervalMs`). The key frame
/// sent for the delivered request answers the dropped ones. The requests the engine's own
/// interceptors make ([`LocalKeyFrameRequest`]) are never held back.
///
/// # Where it goes
///
/// [`Slot::KeyFrameRequests`](crate::Slot::KeyFrameRequests), application-ward of every default
/// interceptor, so each of them has seen the packet first. It only marks packets; it never holds,
/// drops or generates one, so its position constrains nothing else. Marking an already marked
/// packet does nothing, so an application interceptor that marks the same packets can stay.
///
/// # Example
///
/// ```
/// use rtci_interceptor::{KeyFrameRequestInterceptor, Registry, Slot};
///
/// let chain = Registry::new()
///     .with(Slot::KeyFrameRequests, KeyFrameRequestInterceptor::new())
///     .build();
/// # let _ = chain;
/// ```
#[derive(Default)]
pub struct KeyFrameRequestInterceptor {
  /// The last FIR command sequence number seen, by (requester SSRC, target SSRC).
  fir_commands: BTreeMap<(u32, u32), u8>,
  /// See [`Self::with_min_interval`]; zero: every request is delivered.
  min_interval: Duration,
  /// When a key-frame request for each media SSRC was last delivered, while
  /// `min_interval` is set.
  last_delivered: BTreeMap<u32, Instant>,
  reads: VecDeque<TaggedPacket>,
  writes: VecDeque<TaggedPacket>,
}

/// The most (requester, target) pairs whose last FIR command is remembered.
const MAX_FIR_COMMANDS: usize = 1024;

/// The most media SSRCs whose last delivered request is remembered.
const MAX_LAST_DELIVERED: usize = 1024;

impl KeyFrameRequestInterceptor {
  /// An interceptor that delivers inbound PLI and FIR.
  pub fn new() -> Self {
    Self::default()
  }

  /// Delivers at most one key-frame request (PLI or FIR command) per media SSRC within
  /// `interval`: one that comes sooner after the last delivered one for that SSRC is taken
  /// out of its compound packet (see "A minimum interval" above). `Duration::ZERO`, the
  /// default, delivers every request. libwebrtc's encoder takes one per 300 ms.
  ///
  /// ```
  /// use rtci_interceptor::{KeyFrameRequestInterceptor, Registry, Slot};
  /// use std::time::Duration;
  ///
  /// let chain = Registry::new()
  ///     .with(
  ///         Slot::KeyFrameRequests,
  ///         KeyFrameRequestInterceptor::new().with_min_interval(Duration::from_millis(300)),
  ///     )
  ///     .build();
  /// # let _ = chain;
  /// ```
  pub fn with_min_interval(mut self, interval: Duration) -> Self {
    self.min_interval = interval;
    self
  }
}

/// Why an interceptor of this crate asked the application for a key frame itself: the
/// Picture Loss Indication it puts on the read leg (sender SSRC 0, marked
/// [`Attribute::DeliverToApplication`]) carries this as [`Attribute::Custom`], so whoever
/// reads it can tell it from a request the remote peer sent. Read it with
/// [`AttributedPacket::custom`](crate::AttributedPacket::custom); a PLI or FIR without it came
/// from the network.
///
/// The origin rides with the packet from where it is made, rather than being guessed from the
/// sender SSRC: an SSRC is a random 32-bit number (RFC 3550 section 8.1), 0 included, so a
/// remote peer may send a PLI with sender SSRC 0, and that one is still the peer's. The peer connection reads it into
/// `RTCPeerConnectionEvent::OnKeyFrameRequestOrigin`.
///
/// ```
/// use rtci_interceptor::{Attribute, AttributedPacket, LocalKeyFrameRequest, Packet};
/// use std::sync::Arc;
///
/// let notice = AttributedPacket::new(Packet::Rtcp(vec![]))
///     .with(Attribute::Custom(Arc::new(LocalKeyFrameRequest::PacerDiscard)));
/// assert_eq!(
///     Some(&LocalKeyFrameRequest::PacerDiscard),
///     notice.custom::<LocalKeyFrameRequest>()
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LocalKeyFrameRequest {
  /// The pacer discarded a frame of the stream (`PacerDiscard`, outside a flush): the
  /// receiver will miss it, and the next picture it can decode is a key frame.
  PacerDiscard,
  /// The pacer gave its queue up at a collapse of the target (`PacerFlush`): for every
  /// video stream, whether it had media queued (then a `PacerDiscard` came first) or not
  /// (its repairs were dropped all the same).
  PacerFlush,
  /// The NACK responder gave the repair of the stream up (a request for a packet too old
  /// to be useful, or a repair backlog after a fall of the target): what was sent before is
  /// no longer repaired.
  RepairGivenUp,
}

/// Whether a compound RTCP packet carries a request only the encoder can answer: a PLI or a
/// FIR, and also an SLI or an RPSI (RFC 4585 sections 6.3.2, 6.3.3; RFC 8834 sections 5.1.3,
/// 5.1.4: a sender "SHOULD" try to repair the slice, and act on a reference picture
/// selection), which the encoder needs as much as a key-frame request.
///
/// The other codec control messages that only the encoder can act on go with them: a TSTR
/// (RFC 5104 section 4.3.2.2: "the encoder SHOULD take [it] into account" when it chooses its
/// trade-off; the TSTN that acknowledges it is the engine's), a VBCM (section 4.3.4, a
/// payload for the codec) and an LRR (RFC 9627, a layer refresh).
fn asks_for_key_frame(packets: &[Box<dyn rtcp::Packet>]) -> bool {
  use rtcp::payload_feedbacks::layer_refresh_request::LayerRefreshRequest;
  use rtcp::payload_feedbacks::reference_picture_selection_indication::ReferencePictureSelectionIndication;
  use rtcp::payload_feedbacks::slice_loss_indication::SliceLossIndication;
  use rtcp::payload_feedbacks::temporal_spatial_tradeoff::TemporalSpatialTradeoffRequest;
  use rtcp::payload_feedbacks::video_back_channel_message::VideoBackChannelMessage;
  packets.iter().any(|p| {
    let p = p.as_any();
    p.is::<PictureLossIndication>()
      || p.is::<FullIntraRequest>()
      || p.is::<SliceLossIndication>()
      || p.is::<ReferencePictureSelectionIndication>()
      || p.is::<TemporalSpatialTradeoffRequest>()
      || p.is::<VideoBackChannelMessage>()
      || p.is::<LayerRefreshRequest>()
  })
}

impl KeyFrameRequestInterceptor {
  /// Takes the repetitions out of the FIRs of a compound packet (RFC 5104 4.3.1.2): an
  /// entry is new when its command sequence number differs from the last one this
  /// requester sent for that stream.
  fn drop_repeated_firs(&mut self, packets: &mut Vec<Box<dyn rtcp::Packet>>) {
    if !packets
      .iter()
      .any(|packet| packet.as_any().is::<FullIntraRequest>())
    {
      return;
    }
    let mut kept: Vec<Box<dyn rtcp::Packet>> =
      Vec::with_capacity(packets.len());
    for packet in packets.drain(..) {
      let Some(fir) = packet.as_any().downcast_ref::<FullIntraRequest>() else {
        kept.push(packet);
        continue;
      };
      if fir.fir.is_empty() {
        // Nothing to tell a repetition by; the application gets it as it is.
        kept.push(packet);
        continue;
      }
      let new_commands: Vec<FirEntry> = fir
        .fir
        .iter()
        .filter(|entry| {
          let key = (fir.sender_ssrc, entry.ssrc);
          if self.fir_commands.get(&key) == Some(&entry.sequence_number) {
            return false;
          }
          if self.fir_commands.len() >= MAX_FIR_COMMANDS
            && !self.fir_commands.contains_key(&key)
          {
            self.fir_commands.clear();
          }
          self.fir_commands.insert(key, entry.sequence_number);
          true
        })
        .cloned()
        .collect();
      if new_commands.len() == fir.fir.len() {
        kept.push(packet);
      } else if !new_commands.is_empty() {
        kept.push(Box::new(FullIntraRequest {
          sender_ssrc: fir.sender_ssrc,
          media_ssrc: fir.media_ssrc,
          fir: new_commands,
        }));
      }
    }
    *packets = kept;
  }

  /// Whether a request for `ssrc` at `now` is delivered under the minimum interval, and if
  /// so records it.
  fn admit(&mut self, ssrc: u32, now: Instant) -> bool {
    if self.last_delivered.get(&ssrc).is_some_and(|last| {
      now.saturating_duration_since(*last) < self.min_interval
    }) {
      return false;
    }
    if self.last_delivered.len() >= MAX_LAST_DELIVERED
      && !self.last_delivered.contains_key(&ssrc)
    {
      self.last_delivered.clear();
    }
    self.last_delivered.insert(ssrc, now);
    true
  }

  /// Takes out of a compound packet the PLIs and FIR commands that come within the minimum
  /// interval of the last request delivered for their media SSRC
  /// ([`Self::with_min_interval`]).
  fn drop_requests_within_interval(
    &mut self,
    packets: &mut Vec<Box<dyn rtcp::Packet>>,
    now: Instant,
  ) {
    if self.min_interval.is_zero()
      || !packets.iter().any(|packet| {
        packet.as_any().is::<PictureLossIndication>()
          || packet.as_any().is::<FullIntraRequest>()
      })
    {
      return;
    }
    let mut kept: Vec<Box<dyn rtcp::Packet>> =
      Vec::with_capacity(packets.len());
    for packet in packets.drain(..) {
      if let Some(pli) = packet.as_any().downcast_ref::<PictureLossIndication>()
      {
        if self.admit(pli.media_ssrc, now) {
          kept.push(packet);
        }
        continue;
      }
      let Some(fir) = packet.as_any().downcast_ref::<FullIntraRequest>() else {
        kept.push(packet);
        continue;
      };
      if fir.fir.is_empty() {
        kept.push(packet);
        continue;
      }
      let admitted: Vec<FirEntry> = fir
        .fir
        .iter()
        .filter(|entry| self.admit(entry.ssrc, now))
        .cloned()
        .collect();
      if admitted.len() == fir.fir.len() {
        kept.push(packet);
      } else if !admitted.is_empty() {
        kept.push(Box::new(FullIntraRequest {
          sender_ssrc: fir.sender_ssrc,
          media_ssrc: fir.media_ssrc,
          fir: admitted,
        }));
      }
    }
    *packets = kept;
  }
}

/// The FIR commands an endpoint sends (RFC 5104 section 4.3.1): each new command for a media
/// sender takes the next command sequence number (modulo 256), a repetition keeps it, and
/// the "SSRC of media source" field of the packet is zero, the target being in the FCI.
///
/// The application decides when a request is new (it needs another key frame) and when it is
/// repeating one that has not been answered; this keeps the numbers.
///
/// ```
/// use rtci_interceptor::FirCommands;
///
/// let mut commands = FirCommands::new();
/// let first = commands.request(0x1111, 0x2222);
/// let again = commands.repeat(0x1111, 0x2222).unwrap();
/// let next = commands.request(0x1111, 0x2222);
///
/// assert_eq!(first.fir[0].sequence_number, again.fir[0].sequence_number);
/// assert_eq!(
///     first.fir[0].sequence_number.wrapping_add(1),
///     next.fir[0].sequence_number
/// );
/// assert_eq!(0, first.media_ssrc);
/// ```
#[derive(Debug, Default, Clone)]
pub struct FirCommands {
  /// The sequence number of the last command sent to each media sender.
  last: BTreeMap<u32, u8>,
}

impl FirCommands {
  /// No command sent yet.
  pub fn new() -> Self {
    Self::default()
  }

  /// A new command for the media sender `media_ssrc`, from `sender_ssrc`.
  pub fn request(
    &mut self,
    sender_ssrc: u32,
    media_ssrc: u32,
  ) -> FullIntraRequest {
    let sequence_number = match self.last.get(&media_ssrc) {
      Some(last) => last.wrapping_add(1),
      None => 0,
    };
    self.last.insert(media_ssrc, sequence_number);
    Self::packet(sender_ssrc, media_ssrc, sequence_number)
  }

  /// The last command for `media_ssrc` again, or `None` when none was sent.
  pub fn repeat(
    &self,
    sender_ssrc: u32,
    media_ssrc: u32,
  ) -> Option<FullIntraRequest> {
    self.last.get(&media_ssrc).map(|&sequence_number| {
      Self::packet(sender_ssrc, media_ssrc, sequence_number)
    })
  }

  fn packet(
    sender_ssrc: u32,
    media_ssrc: u32,
    sequence_number: u8,
  ) -> FullIntraRequest {
    FullIntraRequest {
      sender_ssrc,
      // RFC 5104 4.3.1.2: "SSRC of media source ... SHALL be set to 0".
      media_ssrc: 0,
      fir: vec![FirEntry {
        ssrc: media_ssrc,
        sequence_number,
      }],
    }
  }
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for KeyFrameRequestInterceptor {
  type Rout = TaggedPacket;
  type Wout = TaggedPacket;
  type Eout = ();
  type Error = Error;
  type Time = Instant;

  fn handle_read(&mut self, mut msg: TaggedPacket) -> Result<(), Self::Error> {
    let local = msg.message.custom::<LocalKeyFrameRequest>().is_some();
    if let Packet::Rtcp(packets) = &mut msg.message.packet
      && !packets.is_empty()
    {
      self.drop_repeated_firs(packets);
      if !local {
        self.drop_requests_within_interval(packets, msg.now);
      }
      if packets.is_empty() && msg.message.attributes.is_empty() {
        // The compound packet was repeated or too early requests and nothing else.
        return Ok(());
      }
    }
    if let Packet::Rtcp(packets) = &msg.message.packet
      && asks_for_key_frame(packets)
      && !msg.message.has(&Attribute::DeliverToApplication)
    {
      msg.message.attributes.push(Attribute::DeliverToApplication);
    }
    crate::enqueue(&mut self.reads, msg);
    Ok(())
  }

  fn poll_read(&mut self) -> Option<Self::Rout> {
    self.reads.pop_front()
  }

  fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
    crate::enqueue(&mut self.writes, msg);
    Ok(())
  }

  fn poll_write(&mut self) -> Option<Self::Wout> {
    self.writes.pop_front()
  }
}

impl Interceptor for KeyFrameRequestInterceptor {
  /// Its output is queued by the calls into it.
  fn idle_until_called(&self) -> bool {
    true
  }

  fn read_quiescent(&self) -> bool {
    self.reads.is_empty()
  }

  fn write_quiescent(&self) -> bool {
    self.writes.is_empty()
  }

  fn bind_local_stream(&mut self, _info: &StreamInfo) {}
  fn unbind_local_stream(&mut self, _info: &StreamInfo) {}
  fn bind_remote_stream(&mut self, _info: &StreamInfo) {}
  fn unbind_remote_stream(&mut self, _info: &StreamInfo) {}
}

#[cfg(test)]
mod tests {
  use rtcp::receiver_report::ReceiverReport;
  use shared::TransportContext;

  use super::*;
  use crate::AttributedPacket;
  use crate::Registry;
  use crate::Slot;

  fn rtcp(packets: Vec<Box<dyn rtcp::Packet>>) -> TaggedPacket {
    TaggedPacket {
      now: Instant::now(),
      transport: TransportContext::default(),
      message: AttributedPacket::new(Packet::Rtcp(packets)),
    }
  }

  fn pli() -> Box<dyn rtcp::Packet> {
    Box::new(PictureLossIndication {
      sender_ssrc: 1,
      media_ssrc: 2,
    })
  }

  fn fir() -> Box<dyn rtcp::Packet> {
    Box::new(FullIntraRequest {
      sender_ssrc: 1,
      media_ssrc: 2,
      fir: vec![],
    })
  }

  fn rr() -> Box<dyn rtcp::Packet> {
    Box::new(ReceiverReport {
      ssrc: 1,
      ..Default::default()
    })
  }

  /// What the application gets from a whole chain: the terminus is appended by `build`.
  fn delivered(
    with_interceptor: bool,
    packets: Vec<Box<dyn rtcp::Packet>>,
  ) -> usize {
    let registry = if with_interceptor {
      Registry::new()
        .with(Slot::KeyFrameRequests, KeyFrameRequestInterceptor::new())
    } else {
      Registry::new()
    };
    let mut chain = registry.build();
    chain.handle_read(rtcp(packets)).unwrap();
    std::iter::from_fn(|| chain.poll_read())
      .filter(|p| match &p.message.packet {
        Packet::Rtcp(packets) => !packets.is_empty(),
        Packet::Rtp(_) => true,
      })
      .count()
  }

  #[test]
  fn pli_and_fir_reach_the_application() {
    assert_eq!(delivered(true, vec![pli()]), 1);
    assert_eq!(delivered(true, vec![fir()]), 1);
    // In a compound packet beside a report.
    assert_eq!(delivered(true, vec![rr(), pli()]), 1);
  }

  /// RFC 4585 sections 6.3.2 and 6.3.3, RFC 8834 sections 5.1.3 and 5.1.4: SLI and RPSI
  /// reach the application, whose encoder repairs the slice or switches reference.
  #[test]
  fn sli_and_rpsi_reach_the_application() {
    use rtcp::payload_feedbacks::reference_picture_selection_indication::ReferencePictureSelectionIndication;
    use rtcp::payload_feedbacks::slice_loss_indication::SliceLossIndication;
    let sli: Box<dyn rtcp::Packet> = Box::new(SliceLossIndication {
      sender_ssrc: 1,
      media_ssrc: 2,
      ..Default::default()
    });
    let rpsi: Box<dyn rtcp::Packet> =
      Box::new(ReferencePictureSelectionIndication {
        sender_ssrc: 1,
        media_ssrc: 2,
        ..Default::default()
      });
    assert_eq!(delivered(true, vec![rr(), sli]), 1);
    assert_eq!(delivered(true, vec![rpsi]), 1);
  }

  /// RFC 5104 section 4.3.2.2 (the encoder "SHOULD take [a TSTR] into account"), section
  /// 4.3.4 (a VBCM is a message for the codec) and RFC 9627 (a layer refresh): the requests
  /// only the encoder can act on reach the application, which owns it; without the
  /// interceptor the terminus would end them.
  #[test]
  fn tstr_vbcm_and_lrr_reach_the_application() {
    use rtcp::payload_feedbacks::layer_refresh_request::LayerRefreshRequest;
    use rtcp::payload_feedbacks::layer_refresh_request::LrrEntry;
    use rtcp::payload_feedbacks::temporal_spatial_tradeoff::TemporalSpatialTradeoffRequest;
    use rtcp::payload_feedbacks::temporal_spatial_tradeoff::TstEntry;
    use rtcp::payload_feedbacks::video_back_channel_message::VbcmEntry;
    use rtcp::payload_feedbacks::video_back_channel_message::VideoBackChannelMessage;
    let tstr = || -> Box<dyn rtcp::Packet> {
      Box::new(TemporalSpatialTradeoffRequest {
        sender_ssrc: 1,
        entries: vec![TstEntry {
          ssrc: 2,
          sequence_number: 0,
          index: 31,
        }],
      })
    };
    let vbcm = || -> Box<dyn rtcp::Packet> {
      Box::new(VideoBackChannelMessage {
        sender_ssrc: 1,
        entries: vec![VbcmEntry {
          ssrc: 2,
          sequence_number: 0,
          payload_type: 96,
          octet_string: bytes::Bytes::from_static(&[1, 2]),
        }],
      })
    };
    let lrr = || -> Box<dyn rtcp::Packet> {
      Box::new(LayerRefreshRequest {
        sender_ssrc: 1,
        entries: vec![LrrEntry {
          ssrc: 2,
          sequence_number: 0,
          payload_type: 96,
          target_temporal_layer_id: 0,
          target_layer_id: 1,
          ..Default::default()
        }],
      })
    };
    for packet in [tstr, vbcm, lrr] {
      assert_eq!(delivered(true, vec![rr(), packet()]), 1);
      assert_eq!(delivered(false, vec![rr(), packet()]), 0);
    }
  }

  #[test]
  fn other_rtcp_still_ends_at_the_terminus() {
    assert_eq!(delivered(true, vec![rr()]), 0);
  }

  #[test]
  fn without_it_the_terminus_swallows_them() {
    assert_eq!(delivered(false, vec![pli()]), 0);
  }

  fn fir_command(
    requester: u32,
    target: u32,
    sequence_number: u8,
  ) -> Box<dyn rtcp::Packet> {
    Box::new(FullIntraRequest {
      sender_ssrc: requester,
      media_ssrc: 0,
      fir: vec![FirEntry {
        ssrc: target,
        sequence_number,
      }],
    })
  }

  /// What the application gets from one chain as `compounds` arrive in turn.
  fn delivered_in_turn(
    compounds: Vec<Vec<Box<dyn rtcp::Packet>>>,
  ) -> Vec<Vec<Box<dyn rtcp::Packet>>> {
    let mut chain = Registry::new()
      .with(Slot::KeyFrameRequests, KeyFrameRequestInterceptor::new())
      .build();
    let mut out = vec![];
    for compound in compounds {
      chain.handle_read(rtcp(compound)).unwrap();
      let mut got = vec![];
      while let Some(tagged) = chain.poll_read() {
        if let Packet::Rtcp(packets) = tagged.message.packet {
          got.extend(packets);
        }
      }
      out.push(got);
    }
    out
  }

  /// RFC 5104 4.3.1: a FIR repeated with the same command sequence number is one command.
  #[test]
  fn a_repeated_fir_is_delivered_once() {
    let out = delivered_in_turn(vec![
      vec![fir_command(1, 2, 7)],
      vec![fir_command(1, 2, 7)],
      vec![fir_command(1, 2, 7)],
      // The next command.
      vec![fir_command(1, 2, 8)],
    ]);
    assert_eq!(
      vec![1, 0, 0, 1],
      out.iter().map(Vec::len).collect::<Vec<_>>()
    );
  }

  /// The sequence numbers are per requester and per target.
  #[test]
  fn fir_commands_are_told_apart_by_requester_and_target() {
    let out = delivered_in_turn(vec![
      vec![fir_command(1, 2, 7)],
      vec![fir_command(9, 2, 7)],
      vec![fir_command(1, 3, 7)],
      vec![fir_command(1, 2, 7)],
    ]);
    assert_eq!(
      vec![1, 1, 1, 0],
      out.iter().map(Vec::len).collect::<Vec<_>>()
    );
  }

  /// A repetition is taken out of the compound packet; what stands beside it stays, and a
  /// FIR that repeats one command and gives another keeps the new one.
  #[test]
  fn only_the_repeated_entries_are_dropped() {
    let both: Box<dyn rtcp::Packet> = Box::new(FullIntraRequest {
      sender_ssrc: 1,
      media_ssrc: 0,
      fir: vec![
        FirEntry {
          ssrc: 2,
          sequence_number: 7,
        },
        FirEntry {
          ssrc: 3,
          sequence_number: 1,
        },
      ],
    });
    let out = delivered_in_turn(vec![
      vec![fir_command(1, 2, 7)],
      vec![rr(), fir_command(1, 2, 7), pli()],
      vec![both],
    ]);
    // The PLI keeps the second compound packet deliverable, without the FIR.
    assert_eq!(2, out[1].len());
    assert!(out[1].iter().all(|p| !p.as_any().is::<FullIntraRequest>()));
    let fir = out[2][0]
      .as_any()
      .downcast_ref::<FullIntraRequest>()
      .unwrap();
    assert_eq!(
      vec![FirEntry {
        ssrc: 3,
        sequence_number: 1
      }],
      fir.fir
    );
  }

  /// RFC 5104 4.3.1.1: the command sequence number goes up by one, modulo 256, per new
  /// command, and stays for a repetition.
  #[test]
  fn fir_command_numbers_count_new_commands_modulo_256() {
    let mut commands = FirCommands::new();
    assert!(commands.repeat(1, 2).is_none());
    let mut last = commands.request(1, 2).fir[0].sequence_number;
    for _ in 0..300 {
      assert_eq!(last, commands.repeat(1, 2).unwrap().fir[0].sequence_number);
      let next = commands.request(1, 2);
      assert_eq!(last.wrapping_add(1), next.fir[0].sequence_number);
      assert_eq!(0, next.media_ssrc);
      assert_eq!(1, next.sender_ssrc);
      assert_eq!(2, next.fir[0].ssrc);
      last = next.fir[0].sequence_number;
    }
    // Another stream has its own count.
    assert_eq!(0, commands.request(1, 3).fir[0].sequence_number);
  }

  fn pli_for(media_ssrc: u32) -> Box<dyn rtcp::Packet> {
    Box::new(PictureLossIndication {
      sender_ssrc: 1,
      media_ssrc,
    })
  }

  /// A compound packet arriving this many milliseconds after the start, and whether it is
  /// a request of the engine's own.
  type Arrival = (u64, Vec<Box<dyn rtcp::Packet>>, bool);

  /// The number of key-frame requests (PLIs and FIR commands) the application gets from a
  /// chain with `interceptor` as each compound packet arrives `at` its offset, marked as a
  /// request of the engine's own when `local`.
  fn requests_delivered_at(
    interceptor: KeyFrameRequestInterceptor,
    arrivals: Vec<Arrival>,
  ) -> Vec<usize> {
    let start = Instant::now();
    let mut chain = Registry::new()
      .with(Slot::KeyFrameRequests, interceptor)
      .build();
    let mut out = vec![];
    for (at, packets, local) in arrivals {
      let mut tagged = rtcp(packets);
      tagged.now = start + Duration::from_millis(at);
      if local {
        tagged.message = tagged.message.with(Attribute::Custom(
          std::sync::Arc::new(LocalKeyFrameRequest::PacerDiscard),
        ));
      }
      chain.handle_read(tagged).unwrap();
      let mut requests = 0;
      while let Some(read) = chain.poll_read() {
        if let Packet::Rtcp(packets) = read.message.packet {
          for packet in packets {
            if packet.as_any().is::<PictureLossIndication>() {
              requests += 1;
            } else if let Some(fir) =
              packet.as_any().downcast_ref::<FullIntraRequest>()
            {
              requests += fir.fir.len();
            }
          }
        }
      }
      out.push(requests);
    }
    out
  }

  /// RFC 4585 6.3.1.1 and RFC 5104 4.3.1.2 leave the reaction to the encoder: by default
  /// every PLI is delivered, however close together.
  #[test]
  fn every_request_is_delivered_by_default() {
    let out = requests_delivered_at(
      KeyFrameRequestInterceptor::new(),
      vec![
        (0, vec![pli_for(2)], false),
        (10, vec![pli_for(2)], false),
        (20, vec![pli_for(2), fir_command(1, 2, 0)], false),
      ],
    );
    assert_eq!(vec![1, 1, 2], out);
  }

  /// `with_min_interval`: at most one request per media SSRC within the interval, PLI and
  /// FIR alike (libwebrtc's `EncoderRtcpFeedback`, 300 ms); another SSRC has its own; what
  /// stands beside a dropped request stays; the engine's own requests always pass.
  #[test]
  fn a_minimum_interval_delivers_one_request_per_ssrc_within_it() {
    let out = requests_delivered_at(
      KeyFrameRequestInterceptor::new()
        .with_min_interval(Duration::from_millis(300)),
      vec![
        (0, vec![pli_for(2)], false),
        // Within 300 ms of it: neither a PLI nor a new FIR command for SSRC 2.
        (100, vec![pli_for(2)], false),
        (150, vec![fir_command(1, 2, 0)], false),
        // SSRC 3 is another stream.
        (150, vec![pli_for(3)], false),
        // Two requests for SSRC 2 in one compound packet, once the interval is over:
        // one is delivered.
        (300, vec![pli_for(2), pli_for(2)], false),
        // A request of the engine's own within the interval.
        (310, vec![pli_for(2)], true),
        (650, vec![fir_command(1, 2, 1)], false),
      ],
    );
    assert_eq!(vec![1, 0, 0, 1, 1, 1, 1], out);

    // A report beside a dropped request still goes on, no longer marked for delivery.
    let mut interceptor = KeyFrameRequestInterceptor::new()
      .with_min_interval(Duration::from_millis(300));
    let now = Instant::now();
    let mut first = rtcp(vec![pli_for(2)]);
    first.now = now;
    interceptor.handle_read(first).unwrap();
    assert!(interceptor.poll_read().is_some());
    let mut second = rtcp(vec![rr(), pli_for(2)]);
    second.now = now + Duration::from_millis(10);
    interceptor.handle_read(second).unwrap();
    let read = interceptor.poll_read().expect("the report stays");
    match &read.message.packet {
      Packet::Rtcp(packets) => {
        assert_eq!(1, packets.len());
        assert!(packets[0].as_any().is::<ReceiverReport>());
      }
      Packet::Rtp(_) => panic!("RTCP expected"),
    }
    assert!(!read.message.has(&Attribute::DeliverToApplication));
  }

  #[test]
  fn marking_is_idempotent() {
    let mut i = KeyFrameRequestInterceptor::new();
    let mut msg = rtcp(vec![pli()]);
    msg.message.attributes.push(Attribute::DeliverToApplication);
    i.handle_read(msg).unwrap();
    let out = i.poll_read().unwrap();
    assert_eq!(
      out
        .message
        .attributes
        .iter()
        .filter(|a| matches!(a, Attribute::DeliverToApplication))
        .count(),
      1
    );
  }
}
