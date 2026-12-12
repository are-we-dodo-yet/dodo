//! One interceptor instance per RTP session.
//!
//! A peer connection whose m= sections are not all in one BUNDLE group runs several RTP
//! sessions, each on a transport of its own (RFC 8834 section 4.4, RFC 9429 section 5.2.1).
//! What is kept per session must then be kept per transport: the RTCP session's members,
//! bandwidth and reduced-size use (RFC 3550 section 6, RFC 5506), the transport-wide sequence
//! numbers and the feedback about them, the congestion controller's estimate and the pacer's
//! budget (each path has its own capacity, RFC 8836 section 2).
//!
//! [`PerRtpSession`] holds one instance of an interceptor per session and routes to it:
//!
//! - a stream (bind / unbind) goes to the session its SSRCs were assigned to
//!   ([`RtpSessionAssignment`]), or to the first session while none is known;
//! - a packet carrying [`RtpSession`] goes to that session (the peer connection tags what
//!   it reads with the transport it arrived on), an RTP packet without one to the session of
//!   its SSRC, an RTCP packet to that of the first SSRC it names that has one;
//! - an empty RTCP packet without a tag (a control message for the chain) goes to every
//!   session, and leaves the wrapper once; a session started later is given the ones it
//!   missed.
//!
//! What an instance writes or reads out is tagged with its session, so the interceptors
//! further along and the peer connection route it to that session's transport. With one
//! session (every section bundled) the wrapper holds one instance and changes nothing.

use std::any::Any;
use std::any::TypeId;
use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;

use sansio::Protocol;
use shared::TransportContext;
use shared::error::Error;

use crate::Attribute;
use crate::AttributedPacket;
use crate::Interceptor;
use crate::Packet;
use crate::TaggedPacket;
use crate::enqueue;
use crate::stream_info::StreamInfo;

/// Names the RTP session (the transport) a packet belongs to. Carried as an
/// [`Attribute::Custom`]; read it with [`RtpSession::of`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RtpSession(pub usize);

impl RtpSession {
  /// The session `packet` is tagged with.
  pub fn of(packet: &AttributedPacket) -> Option<usize> {
    packet.custom::<RtpSession>().map(|session| session.0)
  }

  /// The attribute that tags a packet with this session.
  pub fn attribute(self) -> Attribute {
    Attribute::Custom(Arc::new(self))
  }
}

/// A control message: the SSRCs (local and remote, media and repair) of the m= sections that
/// run in RTP session `session`. Written into the chain as an empty RTCP packet
/// ([`RtpSessionAssignment::into_packet`]); every [`PerRtpSession`] on the way takes note and
/// moves a stream it holds in another session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtpSessionAssignment {
  /// The session.
  pub session: usize,
  /// The SSRCs that belong to it.
  pub ssrcs: Vec<u32>,
}

impl RtpSessionAssignment {
  /// The packet that carries this into the chain at `now`.
  pub fn into_packet(self, now: Instant) -> TaggedPacket {
    TaggedPacket {
      now,
      transport: TransportContext::default(),
      message: AttributedPacket::new(Packet::Rtcp(vec![]))
        .with(Attribute::Custom(Arc::new(self))),
    }
  }
}

/// A control message: the transport moved to another selected candidate pair (an ICE restart,
/// a switch to another pair, a move to another network), after its first one. The peer
/// connection reads it into the chain on the read leg, as an empty RTCP packet
/// ([`PathChanged::into_packet`]), so it passes the congestion controllers first: they sit
/// wire-most. Each starts its estimate over and forgets what it sent before (RFC 8836
/// section 2, requirement 1: a congestion controller reacts to a change of the path; as
/// libwebrtc's `RtpTransportControllerSend::OnNetworkRouteChanged` restarts the bandwidth
/// estimate and has its feedback adapter report only the packets sent on the new route).
///
/// The congestion controllers also follow the addresses inbound packets arrive between, which
/// shows most changes; this one is told also when the addresses do not change (a TURN relay
/// that keeps them, or an application that hands every datagram over with one placeholder
/// address pair). With several transports it is tagged with the session ([`RtpSession`]) of
/// the transport whose pair changed, and reaches only that session's instances.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathChanged;

impl PathChanged {
  /// The packet that carries this into the chain's read leg at `now`, tagged with
  /// `session` when the peer connection runs several transports.
  pub fn into_packet(
    self,
    now: Instant,
    session: Option<usize>,
  ) -> TaggedPacket {
    let mut message = AttributedPacket::new(Packet::Rtcp(vec![]))
      .with(Attribute::Custom(Arc::new(self)));
    if let Some(session) = session {
      message.add(RtpSession(session).attribute());
    }
    TaggedPacket {
      now,
      transport: TransportContext::default(),
      message,
    }
  }
}

/// Marks a copy of a broadcast control message given to a session other than the first:
/// whatever of it comes out again is dropped, so the message leaves the wrapper once. The
/// mark goes on last: what an instance attaches after it is its own and leaves on a carrier
/// tagged with its session.
#[derive(Debug)]
struct BroadcastCopy;

/// Marks the copy of a broadcast control message given to the first session: it leaves the
/// wrapper as it came, untagged; what an instance attaches to it leaves as for
/// [`BroadcastCopy`].
#[derive(Debug)]
struct Passthrough;

/// The most broadcast control messages kept for a session that starts later.
const MAX_REPLAYED_CONTROLS: usize = 512;

/// The most SSRCs whose session is learned from the reports they send.
const MAX_LEARNED_SSRCS: usize = 4096;

/// The SSRC that sent a sender or receiver report.
fn rtcp_sender_ssrc(packet: &dyn rtcp::Packet) -> Option<u32> {
  let any = packet.as_any();
  any
    .downcast_ref::<rtcp::receiver_report::ReceiverReport>()
    .map(|rr| rr.ssrc)
    .or_else(|| {
      any
        .downcast_ref::<rtcp::sender_report::SenderReport>()
        .map(|sr| sr.ssrc)
    })
}

/// A broadcast control message kept for a session that starts later. A control message is an
/// empty RTCP packet: what is kept is what makes it one message rather than another, not the
/// place of a whole packet (about 220 bytes, the room an RTP packet needs).
struct KeptControl {
  now: Instant,
  transport: TransportContext,
  attributes: Vec<Attribute>,
}

impl KeptControl {
  /// `msg` kept, if it is a control message (an empty RTCP packet).
  fn of(msg: &TaggedPacket) -> Option<Self> {
    matches!(&msg.message.packet, Packet::Rtcp(packets) if packets.is_empty())
      .then(|| Self {
        now: msg.now,
        transport: msg.transport,
        attributes: msg.message.attributes.clone(),
      })
  }

  /// The control message again, as it was handed to the wrapper.
  fn message(&self) -> TaggedPacket {
    let mut message = AttributedPacket::new(Packet::Rtcp(vec![]));
    message.attributes = self.attributes.clone();
    TaggedPacket {
      now: self.now,
      transport: self.transport,
      message,
    }
  }
}

fn duplicate(msg: &TaggedPacket) -> TaggedPacket {
  TaggedPacket {
    now: msg.now,
    transport: msg.transport,
    message: msg.message.clone(),
  }
}

type Factory<T> = Box<dyn FnMut(usize) -> T + Send + Sync>;

/// An interceptor instance per RTP session; see the `rtp_session` module's source documentation.
pub struct PerRtpSession<T: Interceptor> {
  factory: Factory<T>,
  /// Each instance behind a pointer: a B-tree node holds room for eleven values whatever
  /// the count, and an instance is up to a few KB (the congestion controller's about 2.7 KB),
  /// so the one-session map of a bundled connection would otherwise be eleven times that.
  instances: BTreeMap<usize, Box<T>>,
  /// The session of each SSRC, from assignments and tagged reads.
  sessions: BTreeMap<u32, usize>,
  /// The streams bound, by media SSRC and direction (`true`: local), with the session
  /// each is bound in.
  streams: BTreeMap<(bool, u32), (StreamInfo, usize)>,
  /// Broadcast control messages, for a session that starts later.
  controls: VecDeque<KeptControl>,
  read_queue: VecDeque<TaggedPacket>,
  write_queue: VecDeque<TaggedPacket>,
  /// The tag of each session an instance handed something on in ([`RtpSession`]).
  tags: BTreeMap<usize, Attribute>,
  /// What [`Interceptor::idle_until_called`] reports before any session exists (only used by
  /// [`Self::lazy`] / [`Self::lazy_for_sessions`]).
  idle_when_empty: bool,
  /// `true` once [`Self::drain`] has emptied all instances and [`Self::idle_until_called`] is
  /// `true`; cleared whenever an instance is mutated without draining.
  drained: bool,
}

impl<T: Interceptor> PerRtpSession<T> {
  /// A wrapper whose sessions are each given an instance `factory` makes. The first is
  /// made now, for session 0.
  pub fn new(mut factory: impl FnMut() -> T + Send + Sync + 'static) -> Self {
    let first = factory();
    Self::with_first(first, factory)
  }

  /// A wrapper whose session 0 is `first` and whose other sessions each get an instance
  /// `factory` makes.
  pub fn with_first(
    first: T,
    mut factory: impl FnMut() -> T + Send + Sync + 'static,
  ) -> Self {
    Self::with_first_for_sessions(first, move |_| factory())
  }

  /// A wrapper whose session 0 is `first` and whose other sessions each get the instance
  /// `factory` makes for the session's number (to hand out a per-session handle).
  pub fn with_first_for_sessions(
    first: T,
    factory: impl FnMut(usize) -> T + Send + Sync + 'static,
  ) -> Self {
    let idle_when_empty = first.idle_until_called();
    Self {
      factory: Box::new(factory),
      instances: BTreeMap::from([(0, Box::new(first))]),
      sessions: BTreeMap::new(),
      streams: BTreeMap::new(),
      controls: VecDeque::new(),
      read_queue: VecDeque::new(),
      write_queue: VecDeque::new(),
      tags: BTreeMap::new(),
      idle_when_empty,
      drained: false,
    }
  }

  /// A wrapper whose sessions — including session 0 — are each made by `factory` on first
  /// use (a bound stream, an RTP/RTCP packet, or a session-tagged control message).
  /// Broadcast control messages that arrive before any session exists are kept and replayed
  /// when a session starts, and pass through unchanged.
  pub fn lazy(mut factory: impl FnMut() -> T + Send + Sync + 'static) -> Self {
    Self::lazy_for_sessions(move |_| factory())
  }

  /// Like [`Self::lazy`], passing the session number to `factory`.
  pub fn lazy_for_sessions(
    factory: impl FnMut(usize) -> T + Send + Sync + 'static,
  ) -> Self {
    Self {
      factory: Box::new(factory),
      instances: BTreeMap::new(),
      sessions: BTreeMap::new(),
      streams: BTreeMap::new(),
      controls: VecDeque::new(),
      read_queue: VecDeque::new(),
      write_queue: VecDeque::new(),
      tags: BTreeMap::new(),
      idle_when_empty: false,
      drained: false,
    }
  }

  /// Sets what [`Interceptor::idle_until_called`] returns while no session has been created
  /// yet. Callers wrapping a built-in interceptor that is always idle until called pass
  /// `true` so the enclosing chain can skip idle walks before media starts.
  pub fn with_idle_until_called(mut self, idle: bool) -> Self {
    self.idle_when_empty = idle;
    self
  }

  /// The sessions that have an instance, in order.
  pub fn sessions(&self) -> Vec<usize> {
    self.instances.keys().copied().collect()
  }

  /// The instance of `session`, if it has one.
  pub fn instance(&self, session: usize) -> Option<&T> {
    self.instances.get(&session).map(|instance| &**instance)
  }

  /// The first session's instance (the only one while every section is bundled).
  pub fn first(&self) -> &T {
    self
      .instances
      .values()
      .next()
      .expect("a wrapper always holds an instance")
  }

  fn home(&self) -> usize {
    self.instances.keys().next().copied().unwrap_or(0)
  }

  /// The instance of `session`, made (and given the control messages it missed) when it
  /// has none yet.
  fn ensure(&mut self, session: usize) -> &mut T {
    if !self.instances.contains_key(&session) {
      let mut instance = (self.factory)(session);
      for control in &self.controls {
        let mut copy = control.message();
        copy.message.add(Attribute::Custom(Arc::new(BroadcastCopy)));
        let _ = instance.handle_write(copy);
      }
      self.instances.insert(session, Box::new(instance));
      self.drained = false;
    }
    self
      .instances
      .get_mut(&session)
      .expect("the instance was just made")
  }

  fn session_of_info(&self, info: &StreamInfo) -> usize {
    std::iter::once(info.ssrc)
      .chain(info.ssrc_rtx)
      .chain(info.ssrc_fec)
      .find_map(|ssrc| self.sessions.get(&ssrc).copied())
      .unwrap_or_else(|| self.home())
  }

  fn bind(&mut self, local: bool, info: &StreamInfo, session: usize) {
    self.drained = false;
    let instance = self.ensure(session);
    if local {
      instance.bind_local_stream(info);
    } else {
      instance.bind_remote_stream(info);
    }
    self
      .streams
      .insert((local, info.ssrc), (info.clone(), session));
  }

  fn unbind(&mut self, local: bool, ssrc: u32) -> Option<StreamInfo> {
    self.drained = false;
    let (info, session) = self.streams.remove(&(local, ssrc))?;
    if let Some(instance) = self.instances.get_mut(&session) {
      if local {
        instance.unbind_local_stream(&info);
      } else {
        instance.unbind_remote_stream(&info);
      }
    }
    self.drop_if_empty(session);
    Some(info)
  }

  /// A session left with no stream goes, unless it is the only one: its transport is gone
  /// or its sections moved to another.
  fn drop_if_empty(&mut self, session: usize) {
    if self.instances.len() > 1
      && !self.streams.values().any(|(_, s)| *s == session)
      && let Some(mut instance) = self.instances.remove(&session)
    {
      self.drain_instance(session, &mut instance);
    }
  }

  /// Moves every stream with an SSRC in `ssrcs` that is bound in another session to
  /// `session`.
  fn reassign(&mut self, session: usize, ssrcs: &[u32]) {
    self.drained = false;
    for ssrc in ssrcs {
      self.sessions.insert(*ssrc, session);
    }
    let moving: Vec<(bool, u32)> = self
      .streams
      .iter()
      .filter(|(_, (info, bound))| {
        *bound != session
          && std::iter::once(info.ssrc)
            .chain(info.ssrc_rtx)
            .chain(info.ssrc_fec)
            .any(|ssrc| ssrcs.contains(&ssrc))
      })
      .map(|(key, _)| *key)
      .collect();
    // Bound in the new session first, so the old one is not the last and kept.
    for (local, ssrc) in moving {
      if let Some((info, from)) = self.streams.get(&(local, ssrc)).cloned() {
        let instance = self.ensure(session);
        if local {
          instance.bind_local_stream(&info);
        } else {
          instance.bind_remote_stream(&info);
        }
        self.streams.insert((local, ssrc), (info.clone(), session));
        if let Some(old) = self.instances.get_mut(&from) {
          if local {
            // The stream goes on in the other session: it moves, it does not
            // leave (no BYE on the old transport, RFC 3550 6.6).
            old.move_local_stream_out(&info);
          } else {
            old.unbind_remote_stream(&info);
          }
        }
        self.drop_if_empty(from);
      }
    }
  }

  /// The session a packet without a tag belongs to; `None` for a broadcast control message.
  fn session_of_packet(&self, packet: &Packet) -> Option<usize> {
    match packet {
      Packet::Rtp(rtp) => Some(
        self
          .sessions
          .get(&rtp.header.ssrc)
          .copied()
          .or_else(|| self.stream_session(rtp.header.ssrc))
          .unwrap_or_else(|| self.home()),
      ),
      Packet::Rtcp(packets) if packets.is_empty() => None,
      // The session of the first SSRC the compound packet is about, else that of its
      // sender (a receiver report without blocks names no stream, only who sent it), else
      // the first session.
      Packet::Rtcp(packets) => Some(
        packets
          .iter()
          .flat_map(|packet| packet.destination_ssrc())
          .chain(
            packets
              .iter()
              .filter_map(|packet| rtcp_sender_ssrc(packet.as_ref())),
          )
          .find_map(|ssrc| {
            self
              .sessions
              .get(&ssrc)
              .copied()
              .or_else(|| self.stream_session(ssrc))
          })
          .unwrap_or_else(|| self.home()),
      ),
      #[allow(unreachable_patterns)]
      _ => Some(self.home()),
    }
  }

  fn stream_session(&self, ssrc: u32) -> Option<usize> {
    self.streams.values().find_map(|(info, session)| {
      std::iter::once(info.ssrc)
        .chain(info.ssrc_rtx)
        .chain(info.ssrc_fec)
        .any(|s| s == ssrc)
        .then_some(*session)
    })
  }

  /// What an instance hands on, tagged with its session (or, for a broadcast control
  /// message, as it came, once). `tags` keeps the tag of each session, so a packet is not
  /// given a new one each time.
  fn emit(
    session: usize,
    mut packet: TaggedPacket,
    queue: &mut VecDeque<TaggedPacket>,
    tags: &mut BTreeMap<usize, Attribute>,
  ) {
    // One pass over the attributes, one type check each: the first mark (a broadcast
    // copy's or the first session's), and whether a session tag comes before it.
    let mut mark = None;
    let mut tagged = false;
    for (index, attribute) in packet.message.attributes.iter().enumerate() {
      if let Attribute::Custom(value) = attribute {
        // As `<dyn Any>::is` reads it: the concrete type, through the vtable.
        let any: &dyn Any = value.as_ref();
        let kind = any.type_id();
        if kind == TypeId::of::<BroadcastCopy>() {
          mark = Some((index, true));
          break;
        } else if kind == TypeId::of::<Passthrough>() {
          mark = Some((index, false));
          break;
        } else if kind == TypeId::of::<RtpSession>() {
          tagged = true;
        }
      }
    }
    let Some((mark, copy)) = mark else {
      if !tagged {
        packet.message.attributes.push(
          tags
            .entry(session)
            .or_insert_with(|| RtpSession(session).attribute())
            .clone(),
        );
      }
      enqueue(queue, packet);
      return;
    };
    // What an instance attached to a broadcast copy (an estimate riding on a carrier
    // that every session was given) is that session's: it leaves on a carrier of its own,
    // tagged with the session, whatever becomes of the copy.
    // The mark goes on last, so what follows it was attached by the instance.
    if packet.message.attributes.len() > mark + 1 {
      let added = packet.message.attributes.split_off(mark + 1);
      let mut carrier = AttributedPacket::new(Packet::Rtcp(vec![]));
      for attribute in added {
        carrier.add(attribute);
      }
      carrier.add(RtpSession(session).attribute());
      enqueue(
        queue,
        TaggedPacket {
          now: packet.now,
          transport: packet.transport,
          message: carrier,
        },
      );
    }
    // A copy given to another session leaves no more; the first session's leaves as it
    // came, its mark (now the last attribute, the first of either mark) taken off.
    if copy {
      return;
    }
    packet.message.attributes.truncate(mark);
    enqueue(queue, packet);
  }

  fn drain_instance(&mut self, session: usize, instance: &mut T) {
    while let Some(packet) = instance.poll_read() {
      Self::emit(session, packet, &mut self.read_queue, &mut self.tags);
    }
    while let Some(packet) = instance.poll_write() {
      Self::emit(session, packet, &mut self.write_queue, &mut self.tags);
    }
  }

  fn drain(&mut self) {
    for (session, instance) in self.instances.iter_mut() {
      while let Some(packet) = instance.poll_read() {
        Self::emit(*session, packet, &mut self.read_queue, &mut self.tags);
      }
      while let Some(packet) = instance.poll_write() {
        Self::emit(*session, packet, &mut self.write_queue, &mut self.tags);
      }
    }
    self.drained = self.idle_until_called();
  }

  /// Hands `msg` to its session, or to all of them.
  fn dispatch(&mut self, msg: TaggedPacket, write: bool) -> Result<(), Error> {
    // One pass over the attributes: the session tag, and whether it is an assignment.
    let mut tag = None;
    let mut assignment = None;
    for attribute in &msg.message.attributes {
      if let Attribute::Custom(value) = attribute {
        let value: &dyn Any = value.as_ref();
        let kind = value.type_id();
        if kind == TypeId::of::<RtpSession>() {
          if tag.is_none() {
            tag = value.downcast_ref::<RtpSession>().map(|session| session.0);
          }
        } else if kind == TypeId::of::<RtpSessionAssignment>()
          && assignment.is_none()
        {
          assignment = value.downcast_ref::<RtpSessionAssignment>();
        }
      }
    }
    if let Some(assignment) = assignment {
      let assignment = assignment.clone();
      self.reassign(assignment.session, &assignment.ssrcs);
      // Every wrapper on the way takes note: it goes on as it came.
      if write {
        enqueue(&mut self.write_queue, msg);
      } else {
        enqueue(&mut self.read_queue, msg);
      }
      return Ok(());
    }
    let session = tag.or_else(|| self.session_of_packet(&msg.message.packet));
    let handle = |instance: &mut T, msg: TaggedPacket| {
      if write {
        instance.handle_write(msg)
      } else {
        instance.handle_read(msg)
      }
    };
    match session {
      Some(session) => {
        // A read names the transport it arrived on: its media SSRC belongs to that
        // session from now on.
        if !write
          && tag.is_some()
          && let Packet::Rtp(rtp) = &msg.message.packet
          && self.sessions.get(&rtp.header.ssrc) != Some(&session)
        {
          let ssrc = rtp.header.ssrc;
          self.reassign(session, &[ssrc]);
        }
        // The sender of a report read on a transport is in that transport's session,
        // so a later report from it routes there without a tag.
        if !write
          && tag.is_some()
          && let Packet::Rtcp(packets) = &msg.message.packet
        {
          for ssrc in
            packets.iter().filter_map(|p| rtcp_sender_ssrc(p.as_ref()))
          {
            if !self.sessions.contains_key(&ssrc)
              && self.sessions.len() < MAX_LEARNED_SSRCS
            {
              self.sessions.insert(ssrc, session);
            }
          }
        }
        let was_drained = self.drained;
        handle(self.ensure(session), msg)?;
        if was_drained && self.drained {
          if let Some(instance) = self.instances.get_mut(&session) {
            while let Some(packet) = instance.poll_read() {
              Self::emit(session, packet, &mut self.read_queue, &mut self.tags);
            }
            while let Some(packet) = instance.poll_write() {
              Self::emit(
                session,
                packet,
                &mut self.write_queue,
                &mut self.tags,
              );
            }
          }
          return Ok(());
        }
      }
      None => {
        if write && let Some(control) = KeptControl::of(&msg) {
          if self.controls.len() == MAX_REPLAYED_CONTROLS {
            self.controls.pop_front();
          }
          self.controls.push_back(control);
        }
        if self.instances.is_empty() {
          if write {
            enqueue(&mut self.write_queue, msg);
          } else {
            enqueue(&mut self.read_queue, msg);
          }
        } else {
          let home = self.home();
          for (session, instance) in self.instances.iter_mut() {
            let mut copy = duplicate(&msg);
            copy.message.add(Attribute::Custom(if *session == home {
              Arc::new(Passthrough) as Arc<dyn std::any::Any + Send + Sync>
            } else {
              Arc::new(BroadcastCopy)
            }));
            handle(instance, copy)?;
          }
        }
      }
    }
    self.drain();
    Ok(())
  }
}

impl<T: Interceptor> Protocol<TaggedPacket, TaggedPacket, ()>
  for PerRtpSession<T>
{
  type Rout = TaggedPacket;
  type Wout = TaggedPacket;
  type Eout = ();
  type Error = Error;
  type Time = Instant;

  fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
    self.dispatch(msg, false)
  }

  fn poll_read(&mut self) -> Option<Self::Rout> {
    if self.read_queue.is_empty() && !self.drained {
      self.drain();
    }
    self.read_queue.pop_front()
  }

  fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
    self.dispatch(msg, true)
  }

  fn poll_write(&mut self) -> Option<Self::Wout> {
    if self.write_queue.is_empty() && !self.drained {
      self.drain();
    }
    self.write_queue.pop_front()
  }

  fn handle_timeout(&mut self, now: Self::Time) -> Result<(), Self::Error> {
    for instance in self.instances.values_mut() {
      instance.handle_timeout(now)?;
    }
    self.drain();
    Ok(())
  }

  fn poll_timeout(&mut self) -> Option<Self::Time> {
    self
      .instances
      .values_mut()
      .filter_map(|instance| instance.poll_timeout())
      .min()
  }

  fn close(&mut self) -> Result<(), Self::Error> {
    for instance in self.instances.values_mut() {
      instance.close()?;
    }
    self.drain();
    Ok(())
  }
}

impl<T: Interceptor> Interceptor for PerRtpSession<T> {
  /// As the instances are: the wrapper queues what they hand out, and only on a call.
  fn idle_until_called(&self) -> bool {
    self
      .instances
      .values()
      .next()
      .map_or(self.idle_when_empty, |instance| {
        instance.idle_until_called()
      })
  }

  fn read_quiescent(&self) -> bool {
    self.read_queue.is_empty()
      && (self.drained
        || self
          .instances
          .values()
          .all(|instance| instance.read_quiescent()))
  }

  fn write_quiescent(&self) -> bool {
    self.write_queue.is_empty()
      && (self.drained
        || self
          .instances
          .values()
          .all(|instance| instance.write_quiescent()))
  }

  fn bind_local_stream(&mut self, info: &StreamInfo) {
    let session = match self.streams.get(&(true, info.ssrc)) {
      Some((_, bound)) => *bound,
      None => self.session_of_info(info),
    };
    self.bind(true, info, session);
  }

  fn unbind_local_stream(&mut self, info: &StreamInfo) {
    self.unbind(true, info.ssrc);
  }

  fn bind_remote_stream(&mut self, info: &StreamInfo) {
    let session = match self.streams.get(&(false, info.ssrc)) {
      Some((_, bound)) => *bound,
      None => self.session_of_info(info),
    };
    self.bind(false, info, session);
  }

  fn unbind_remote_stream(&mut self, info: &StreamInfo) {
    self.unbind(false, info.ssrc);
  }
}

#[cfg(test)]
mod tests {
  use std::collections::BTreeSet;
  use std::sync::Mutex;
  use std::time::Duration;

  use super::*;
  use crate::RtcpSessionBuilder;
  use crate::RtcpSessionControl;

  /// What each instance was given: (instance number, SSRC or `None` for a control).
  type Log = Arc<Mutex<Vec<(usize, Option<u32>)>>>;

  struct Recorder {
    number: usize,
    log: Log,
    queue: VecDeque<TaggedPacket>,
    read: VecDeque<TaggedPacket>,
  }

  impl Protocol<TaggedPacket, TaggedPacket, ()> for Recorder {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = Error;
    type Time = Instant;
    fn handle_read(&mut self, mut msg: TaggedPacket) -> Result<(), Error> {
      // An estimate riding on a carrier, as a congestion controller attaches one.
      if matches!(&msg.message.packet, Packet::Rtcp(packets) if packets.is_empty())
      {
        msg.message.add(Attribute::TargetBitrateChanged {
          bits_per_second: self.number as f64,
        });
      }
      self.read.push_back(msg);
      Ok(())
    }
    fn poll_read(&mut self) -> Option<TaggedPacket> {
      self.read.pop_front()
    }
    fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Error> {
      let ssrc = match &msg.message.packet {
        Packet::Rtp(rtp) => Some(rtp.header.ssrc),
        _ => None,
      };
      self.log.lock().unwrap().push((self.number, ssrc));
      self.queue.push_back(msg);
      Ok(())
    }
    fn poll_write(&mut self) -> Option<TaggedPacket> {
      self.queue.pop_front()
    }
  }

  impl Interceptor for Recorder {
    fn bind_local_stream(&mut self, _: &StreamInfo) {}
    fn unbind_local_stream(&mut self, _: &StreamInfo) {}
    fn bind_remote_stream(&mut self, _: &StreamInfo) {}
    fn unbind_remote_stream(&mut self, _: &StreamInfo) {}
  }

  fn recorders(log: &Log) -> PerRtpSession<Recorder> {
    let log = log.clone();
    let mut number = 0;
    PerRtpSession::new(move || {
      number += 1;
      Recorder {
        number,
        log: log.clone(),
        queue: VecDeque::new(),
        read: VecDeque::new(),
      }
    })
  }

  fn rtp(now: Instant, ssrc: u32, sequence_number: u16) -> TaggedPacket {
    TaggedPacket {
      now,
      transport: TransportContext::default(),
      message: AttributedPacket::new(Packet::Rtp(rtp::Packet {
        header: rtp::header::Header {
          version: 2,
          ssrc,
          sequence_number,
          payload_type: 111,
          ..Default::default()
        },
        payload: vec![0u8; 100].into(),
      })),
    }
  }

  fn stream(ssrc: u32) -> StreamInfo {
    StreamInfo {
      ssrc,
      clock_rate: 48_000,
      mime_type: "audio/opus".to_owned(),
      payload_type: 111,
      ..Default::default()
    }
  }

  #[test]
  fn packets_reach_the_instance_of_their_session_and_leave_tagged_with_it() {
    let log = Log::default();
    let mut wrapper = recorders(&log);
    let now = Instant::now();
    for (session, ssrc) in [(0, 1), (1, 2)] {
      wrapper
        .handle_write(
          RtpSessionAssignment {
            session,
            ssrcs: vec![ssrc],
          }
          .into_packet(now),
        )
        .unwrap();
    }
    wrapper.bind_local_stream(&stream(1));
    wrapper.bind_local_stream(&stream(2));
    for n in 0..3 {
      wrapper.handle_write(rtp(now, 1, n)).unwrap();
      wrapper.handle_write(rtp(now, 2, n)).unwrap();
    }
    assert_eq!(wrapper.sessions(), vec![0, 1]);
    let got = log.lock().unwrap().clone();
    assert!(
      got
        .iter()
        .filter(|(_, s)| s.is_some())
        .all(|(n, s)| *s == Some(*n as u32)),
      "{got:?}"
    );
    let mut out = vec![];
    while let Some(packet) = wrapper.poll_write() {
      if let Packet::Rtp(rtp) = &packet.message.packet {
        out.push((rtp.header.ssrc, RtpSession::of(&packet.message)));
      }
    }
    assert_eq!(out.len(), 6);
    assert!(
      out
        .iter()
        .all(|(ssrc, session)| *session == Some(*ssrc as usize - 1)),
      "{out:?}"
    );
  }

  /// RFC 5109 section 14.1: a stream's FEC in an RTP session of its own. The media stream
  /// names the FEC stream ([`StreamInfo::fec_session`]) and stays in its own session; the
  /// FEC stream is a stream of the other one.
  #[test]
  fn a_stream_stays_in_its_session_when_its_fec_runs_in_another() {
    let log = Log::default();
    let mut wrapper = recorders(&log);
    let now = Instant::now();
    let (media, fec) = (1, 0x0FEC_0001);
    let mut info = stream(media);
    info.fec_session = Some(crate::FecSessionStream {
      ssrc: fec,
      payload_type: 127,
      one_level_only: false,
    });
    wrapper.bind_local_stream(&info);
    wrapper.bind_local_stream(&stream(fec));
    for (session, ssrc) in [(0, media), (1, fec)] {
      wrapper
        .handle_write(
          RtpSessionAssignment {
            session,
            ssrcs: vec![ssrc],
          }
          .into_packet(now),
        )
        .unwrap();
    }
    wrapper.handle_write(rtp(now, media, 1)).unwrap();
    wrapper.handle_write(rtp(now, fec, 1)).unwrap();
    // A read of the FEC stream on its transport does not move the media stream either.
    let mut read = rtp(now, fec, 2);
    read.message.add(RtpSession(1).attribute());
    wrapper.handle_read(read).unwrap();
    wrapper.handle_write(rtp(now, media, 2)).unwrap();

    assert_eq!(wrapper.streams[&(true, media)].1, 0);
    assert_eq!(wrapper.streams[&(true, fec)].1, 1);
    let got: Vec<_> = log
      .lock()
      .unwrap()
      .iter()
      .filter(|(_, ssrc)| ssrc.is_some())
      .cloned()
      .collect();
    assert_eq!(
      got,
      vec![(1, Some(media)), (2, Some(fec)), (1, Some(media))],
      "the media stream's packets stay with the first session's instance"
    );
  }

  #[test]
  fn a_control_message_reaches_every_session_and_leaves_once() {
    let log = Log::default();
    let mut wrapper = recorders(&log);
    let now = Instant::now();
    wrapper
      .handle_write(
        RtpSessionAssignment {
          session: 1,
          ssrcs: vec![2],
        }
        .into_packet(now),
      )
      .unwrap();
    wrapper.bind_local_stream(&stream(1));
    wrapper.bind_local_stream(&stream(2));
    while wrapper.poll_write().is_some() {}
    log.lock().unwrap().clear();
    wrapper
      .handle_write(RtcpSessionControl::Start.into_packet(now))
      .unwrap();
    let got = log.lock().unwrap().clone();
    assert_eq!(got, vec![(1, None), (2, None)]);
    let out: Vec<_> = std::iter::from_fn(|| wrapper.poll_write()).collect();
    assert_eq!(out.len(), 1, "the control leaves the wrapper once");
    assert_eq!(
      RtpSession::of(&out[0].message),
      None,
      "as it came, untagged"
    );
    assert!(out[0].message.custom::<RtcpSessionControl>().is_some());
    assert!(out[0].message.custom::<Passthrough>().is_none());
  }

  #[test]
  fn a_session_made_later_is_given_the_control_messages_it_missed() {
    let log = Log::default();
    let mut wrapper = recorders(&log);
    let now = Instant::now();
    wrapper
      .handle_write(RtcpSessionControl::Start.into_packet(now))
      .unwrap();
    while wrapper.poll_write().is_some() {}
    wrapper
      .handle_write(
        RtpSessionAssignment {
          session: 4,
          ssrcs: vec![9],
        }
        .into_packet(now),
      )
      .unwrap();
    wrapper.bind_local_stream(&stream(9));
    let got = log.lock().unwrap().clone();
    assert_eq!(
      got,
      vec![(1, None), (2, None)],
      "the new instance got the Start it missed"
    );
    let out: Vec<_> = std::iter::from_fn(|| wrapper.poll_write()).collect();
    assert!(
      out
        .iter()
        .all(|p| p.message.custom::<RtcpSessionControl>().is_none()),
      "a replayed control does not leave the wrapper again"
    );
    // The first session lost its last stream to none: it stays while it is not empty.
    assert_eq!(wrapper.sessions(), vec![0, 4]);
  }

  #[test]
  fn a_read_moves_a_remote_stream_to_the_transport_it_arrived_on() {
    let log = Log::default();
    let mut wrapper = recorders(&log);
    let now = Instant::now();
    wrapper.bind_remote_stream(&stream(7));
    wrapper.bind_local_stream(&stream(1));
    let mut packet = rtp(now, 7, 0);
    packet.message.add(RtpSession(3).attribute());
    wrapper.handle_read(packet).unwrap();
    assert_eq!(wrapper.sessions(), vec![0, 3]);
    assert_eq!(wrapper.stream_session(7), Some(3));
    let out = wrapper.poll_read().expect("the packet goes on");
    assert_eq!(RtpSession::of(&out.message), Some(3));
  }

  /// RFC 3550 section 6 and RFC 8834 section 4.4: each RTP session has its own RTCP
  /// session. With the sections of two transports, each compound packet reports on the
  /// streams of one transport only and is tagged with it.
  #[test]
  fn each_rtcp_session_reports_on_the_streams_of_its_own_transport() {
    let mut wrapper = RtcpSessionBuilder::new()
      .with_t_rr_interval(Duration::ZERO)
      .build_per_rtp_session();
    let mut now = Instant::now();
    // Session 0: local 0x10, remote 0x20; session 1: local 0x11, remote 0x21.
    let sessions = [(0usize, [0x10u32, 0x20u32]), (1, [0x11, 0x21])];
    for (session, ssrcs) in sessions {
      wrapper
        .handle_write(
          RtpSessionAssignment {
            session,
            ssrcs: ssrcs.to_vec(),
          }
          .into_packet(now),
        )
        .unwrap();
      wrapper.bind_local_stream(&stream(ssrcs[0]));
      wrapper.bind_remote_stream(&stream(ssrcs[1]));
    }
    wrapper
      .handle_write(RtcpSessionControl::Start.into_packet(now))
      .unwrap();
    let mut reports = vec![];
    for step in 0..400u16 {
      now += Duration::from_millis(20);
      for (session, ssrcs) in sessions {
        wrapper.handle_write(rtp(now, ssrcs[0], step)).unwrap();
        let mut arrival = rtp(now, ssrcs[1], step);
        arrival.message.add(RtpSession(session).attribute());
        wrapper.handle_read(arrival).unwrap();
      }
      wrapper.handle_timeout(now).unwrap();
      while wrapper.poll_read().is_some() {}
      while let Some(packet) = wrapper.poll_write() {
        if let Packet::Rtcp(packets) = &packet.message.packet
          && !packets.is_empty()
        {
          let named: BTreeSet<u32> =
            packets.iter().flat_map(|p| p.destination_ssrc()).collect();
          reports.push((RtpSession::of(&packet.message), named));
        }
      }
    }
    assert!(reports.len() > 10, "{}", reports.len());
    for (tag, named) in &reports {
      let session = tag.expect("tagged with its session");
      let own: BTreeSet<u32> = sessions[session].1.into_iter().collect();
      assert!(named.is_subset(&own), "session {session} named {named:x?}");
    }
    for session in [0, 1] {
      assert!(reports.iter().any(|(tag, _)| *tag == Some(session)));
    }
  }

  /// A receiver report without report blocks names no stream: it is routed by its sender,
  /// to the session the sender's stream is bound in (not to the first session).
  #[test]
  fn a_receiver_report_without_blocks_goes_to_its_senders_session() {
    let log = Log::default();
    let mut wrapper = recorders(&log);
    let now = Instant::now();
    wrapper
      .handle_write(
        RtpSessionAssignment {
          session: 1,
          ssrcs: vec![0x21],
        }
        .into_packet(now),
      )
      .unwrap();
    wrapper.bind_remote_stream(&stream(0x21));
    wrapper.bind_local_stream(&stream(0x10));
    while wrapper.poll_write().is_some() {}
    while wrapper.poll_read().is_some() {}
    let report = TaggedPacket {
      now,
      transport: TransportContext::default(),
      message: AttributedPacket::new(Packet::Rtcp(vec![Box::new(
        rtcp::receiver_report::ReceiverReport {
          ssrc: 0x21,
          ..Default::default()
        },
      )])),
    };
    wrapper.handle_read(report).unwrap();
    let out = wrapper.poll_read().expect("the report goes on");
    assert_eq!(RtpSession::of(&out.message), Some(1));
  }

  /// RFC 3550 section 6.6: BYE is for a source leaving the session. A stream whose section
  /// moves to another transport (a bundling answer) carries on in that session: the session
  /// it leaves, which keeps another section, says no BYE for it, and the session it joins
  /// reports on it.
  #[test]
  fn a_stream_moving_to_another_session_says_no_goodbye() {
    let mut wrapper = RtcpSessionBuilder::new()
      .with_t_rr_interval(Duration::ZERO)
      .build_per_rtp_session();
    let mut now = Instant::now();
    let sections =
      [(0usize, 0x10u32, 0x20u32), (1, 0x11, 0x21), (1, 0x12, 0x22)];
    for (session, local, remote) in sections {
      wrapper
        .handle_write(
          RtpSessionAssignment {
            session,
            ssrcs: vec![local, remote],
          }
          .into_packet(now),
        )
        .unwrap();
      wrapper.bind_local_stream(&stream(local));
      wrapper.bind_remote_stream(&stream(remote));
    }
    wrapper
      .handle_write(RtcpSessionControl::Start.into_packet(now))
      .unwrap();
    let mut goodbyes = vec![];
    let mut reported_in_zero = false;
    for step in 0..600u16 {
      now += Duration::from_millis(20);
      if step == 200 {
        // The section of 0x11 moves to the first transport; 0x12's stays.
        wrapper
          .handle_write(
            RtpSessionAssignment {
              session: 0,
              ssrcs: vec![0x10, 0x20, 0x11, 0x21],
            }
            .into_packet(now),
          )
          .unwrap();
      }
      for (_, local, remote) in sections {
        wrapper.handle_write(rtp(now, local, step)).unwrap();
        wrapper.handle_read(rtp(now, remote, step)).unwrap();
      }
      wrapper.handle_timeout(now).unwrap();
      while wrapper.poll_read().is_some() {}
      while let Some(packet) = wrapper.poll_write() {
        if let Packet::Rtcp(packets) = &packet.message.packet {
          for p in packets {
            if let Some(bye) =
              p.as_any().downcast_ref::<rtcp::goodbye::Goodbye>()
            {
              goodbyes.extend(bye.sources.iter().copied());
            }
            if step > 300
              && RtpSession::of(&packet.message) == Some(0)
              && p
                .as_any()
                .downcast_ref::<rtcp::sender_report::SenderReport>()
                .is_some_and(|sr| sr.ssrc == 0x11)
            {
              reported_in_zero = true;
            }
          }
        }
      }
    }
    assert!(
      !goodbyes.contains(&0x11),
      "no BYE for the stream that moved: {goodbyes:x?}"
    );
    assert!(
      reported_in_zero,
      "the session it moved to sends its sender report"
    );
    assert_eq!(
      wrapper.sessions(),
      vec![0, 1],
      "the second session keeps its section"
    );
  }

  /// A carrier read without a tag goes to every session. What each session's instance
  /// attaches to it (a congestion controller's estimate) leaves tagged with that session, the
  /// first session's included: it is that transport's, not the transport the connection
  /// happens to be working on.
  #[test]
  fn what_a_session_attaches_to_a_broadcast_leaves_tagged_with_it() {
    let log = Log::default();
    let mut wrapper = recorders(&log);
    let now = Instant::now();
    wrapper
      .handle_write(
        RtpSessionAssignment {
          session: 1,
          ssrcs: vec![2],
        }
        .into_packet(now),
      )
      .unwrap();
    wrapper.bind_local_stream(&stream(1));
    wrapper.bind_local_stream(&stream(2));
    while wrapper.poll_read().is_some() {}
    let carrier = TaggedPacket {
      now,
      transport: TransportContext::default(),
      message: AttributedPacket::new(Packet::Rtcp(vec![])),
    };
    wrapper.handle_read(carrier).unwrap();
    let mut estimates = vec![];
    while let Some(packet) = wrapper.poll_read() {
      for attribute in &packet.message.attributes {
        if let Attribute::TargetBitrateChanged { bits_per_second } = attribute {
          estimates.push((RtpSession::of(&packet.message), *bits_per_second));
        }
      }
    }
    estimates.sort_by(|a, b| a.partial_cmp(b).unwrap());
    // Instance 1 serves session 0, instance 2 session 1.
    assert_eq!(estimates, vec![(Some(0), 1.0), (Some(1), 2.0)]);
  }

  /// A B-tree node holds room for eleven values however few there are: the instances are
  /// held behind a pointer, so the one-session map of a bundled connection is a small node
  /// and not eleven instances wide (30 KB for the congestion controller's).
  #[test]
  fn the_instances_are_held_behind_a_pointer() {
    let log = Log::default();
    let wrapper = recorders(&log);
    let held = wrapper.instances.values().next().unwrap();
    assert_eq!(
      std::mem::size_of_val(held),
      std::mem::size_of::<usize>(),
      "an instance in the map is a pointer"
    );
  }

  /// A control message kept for a later session is kept without the room of a whole packet,
  /// and the wrapper's queues, which hand on one packet at a time here, keep one place.
  #[test]
  fn a_kept_control_is_small_and_the_queues_keep_one_place() {
    assert!(
      std::mem::size_of::<KeptControl>() <= 128,
      "a kept control is {} bytes (a packet is {})",
      std::mem::size_of::<KeptControl>(),
      std::mem::size_of::<TaggedPacket>()
    );
    let log = Log::default();
    let mut wrapper = recorders(&log);
    let now = Instant::now();
    assert_eq!(wrapper.write_queue.capacity(), 0, "nothing queued yet");
    for _ in 0..3 {
      wrapper
        .handle_write(RtcpSessionControl::Start.into_packet(now))
        .unwrap();
      while wrapper.poll_write().is_some() {}
    }
    assert_eq!(
      wrapper.controls.len(),
      3,
      "each control is kept for a later session"
    );
    assert_eq!(
      wrapper.write_queue.capacity(),
      1,
      "one control at a time: one place"
    );
    // The kept controls replay as they came.
    let replayed = wrapper.controls[0].message();
    assert!(replayed.message.custom::<RtcpSessionControl>().is_some());
    assert!(
      matches!(&replayed.message.packet, Packet::Rtcp(packets) if packets.is_empty())
    );
  }
}
