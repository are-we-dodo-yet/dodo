//! The interceptor chain: a flat list walked directionally over a shared belt.
//!
//! # The model
//!
//! Interceptors are held in one list ordered by **distance from the wire** — index 0 is closest to
//! the network, the last index closest to the application. Direction is a property of the walk,
//! not of the structure:
//!
//! ```text
//! read   (network → application)   walk forward:  0 → 1 → 2 → … → N
//! write  (application → network)   walk reverse:  N → … → 2 → 1 → 0
//! ```
//!
//! Each interceptor is fed from a belt and its output is collected back onto it, so **what an
//! interceptor emits is seen by every interceptor still ahead of it in the walk**. That is the
//! whole point: a retransmission emitted mid-chain still gets paced, tagged and recorded, because
//! there is no way out of the chain except through the interceptors that follow.
//!
//! The same list serves both directions, so "closest to the wire" means one thing rather than
//! opposite things per direction — the send history and FEC decode both sit near index 0, one
//! being the last thing on the way out and the other the first on the way in.
//!
//! # Ordering
//!
//! | # | Interceptor | Why there |
//! |---|---|---|
//! | wire | RTCP session | counts what left and arrived per SSRC; every RTCP packet written above leaves in its compound packets |
//! | 0 | congestion control — send history, feedback ingest | records what actually left, after everything |
//! | 1 | FEC wire-image tap | copies departing media as it leaves, below the last thing that edits it |
//! | 2 | TWCC sender | tags every departing packet, before the history keys on it |
//! | 3 | pacer | gates departures; everything that generates a packet sits above it |
//! | 4 | NACK responder | its retransmissions reach 3, 2, 1, 0 |
//! | 5 | FEC encoder | its repair packets reach 4, 3, 2, 1, 0; it reads the media from the tap at 1 |
//! | 6–8 | TWCC receiver, RFC 8888, RTCP receiver reports | **arrival recorders — must precede the FEC decoder and the jitter buffer** |
//! | 9 | FEC decoder | recovery after the recorders saw what arrived, before anything else inspects sequence numbers |
//! | 10 | NACK generator | loss detected from arrivals, after recovery, not from released packets |
//! | 11–12 | RTCP sender reports, interval PLI | generators with no read-side ordering constraint |
//! | 13 | jitter buffer | delays and re-stamps; releases toward the application |
//!
//! TWCC receiver and RFC 8888 do the same job in different formats — a chain carries one or the
//! other — so they are listed together; the receiver reports beside them are RFC 3550 reception
//! quality, not congestion-control feedback. Their order relative to each other does not matter.
//!
//! Arrival recorders precede the FEC decoder because they report what the path delivered: a
//! repair packet is a delivered packet and the decoder consumes it, and a packet the decoder
//! rebuilds was not delivered. A recorder above the decoder reports every repair packet as lost
//! and every recovered packet as received.
//!
//! Arrival recorders precede the jitter buffer because the buffer re-stamps a packet with its
//! *release* instant. A recorder below it would report local playout times to the remote as
//! arrival times, and the remote's congestion controller would read this endpoint's buffering
//! depth as network delay variation.

use std::collections::VecDeque;
use std::time::Instant;

use sansio::Protocol;
use shared::error::Error;

use crate::Interceptor;
use crate::TaggedPacket;
use crate::stream_info::StreamInfo;

/// A flat list of interceptors, driven as one [`Protocol`].
///
/// The chain is the interceptor too; the interceptors are interceptors inside it.
#[derive(Default)]
pub(crate) struct Chain {
  /// Ordered by distance from the wire: index 0 is closest to the network.
  interceptors: Vec<Box<dyn Interceptor>>,
  read_outs: VecDeque<TaggedPacket>,
  write_outs: VecDeque<TaggedPacket>,
  /// While packets the read leg made wait in `write_outs`: the earliest instant one of them
  /// was made, which `poll_timeout` reports (see [`Chain::collect_read_writes`]).
  read_made_due: Option<Instant>,
  /// Every interceptor is [`Interceptor::idle_until_called`]: a pass that found nothing
  /// finds nothing again until the chain is handed something.
  skips_idle_passes: bool,
  /// A read pass found nothing, and nothing was handed to the chain since.
  read_idle: bool,
  /// A write pass found nothing, and nothing was handed to the chain since.
  write_idle: bool,
  /// The belt a pass carries packets on, kept between passes so that a pass does not
  /// allocate one.
  belt: VecDeque<TaggedPacket>,
}

impl Chain {
  /// Build a chain from interceptors already in wire-to-application order.
  ///
  /// Crate-private: a chain is built by [`Registry`](crate::Registry), which also appends the
  /// terminus that ends the inbound RTCP path. A caller assembling the vector directly could
  /// leave it out, and the omission would look like working code.
  pub(crate) fn new(interceptors: Vec<Box<dyn Interceptor>>) -> Self {
    let skips_idle_passes = interceptors
      .iter()
      .all(|interceptor| interceptor.idle_until_called());
    Self {
      interceptors,
      skips_idle_passes,
      ..Self::default()
    }
  }

  /// How many interceptors the chain has.
  pub(crate) fn len(&self) -> usize {
    self.interceptors.len()
  }

  /// Whether the chain has no interceptors.
  pub(crate) fn is_empty(&self) -> bool {
    self.interceptors.is_empty()
  }

  /// Something was handed to the chain (a packet, a timeout, a stream): the next pass in
  /// either direction may find something.
  fn called(&mut self) {
    self.read_idle = false;
    self.write_idle = false;
  }

  /// One pass over `interceptors`, feeding each from the belt and collecting what it emits back onto
  /// the belt; whether any interceptor emitted anything.
  ///
  /// `handle` and `poll` pick the direction's method pair; the iterator picks the direction. A
  /// packet an interceptor emits lands on the belt *behind* the ones it passed through, and is then
  /// carried to every interceptor still ahead — which is what makes injected packets impossible to
  /// bypass with.
  fn walk<'a, T>(
    interceptors: impl Iterator<Item = &'a mut Box<dyn Interceptor>>,
    belt: &mut VecDeque<T>,
    handle: fn(&mut dyn Interceptor, T) -> Result<(), Error>,
    poll: fn(&mut dyn Interceptor) -> Option<T>,
  ) -> bool {
    let mut moved = false;
    for interceptor in interceptors {
      while let Some(next) = belt.pop_front() {
        // An interceptor takes the packet and decides what becomes of it: hold it, drop
        // it, or put it on its own queue to be collected below.
        if let Err(err) = handle(interceptor.as_mut(), next) {
          log::warn!("interceptor handle failed: {err}");
        }
      }
      // Whatever it has ready — passed through, transformed, generated, or released — is
      // what the next interceptor in the walk receives.
      while let Some(next) = poll(interceptor.as_mut()) {
        moved = true;
        belt.push_back(next);
      }
    }
    moved
  }

  /// Moves what is on the belt behind what `outs` holds, leaving the belt empty (and keeping
  /// both buffers).
  fn unload(
    belt: &mut VecDeque<TaggedPacket>,
    outs: &mut VecDeque<TaggedPacket>,
  ) {
    if outs.is_empty() {
      std::mem::swap(belt, outs);
    } else {
      outs.extend(belt.drain(..));
    }
  }

  fn walk_read(&mut self) -> bool {
    let moved = Self::walk(
      self.interceptors.iter_mut(),
      &mut self.belt,
      |s, p| s.handle_read(p),
      |s| s.poll_read(),
    );
    Self::unload(&mut self.belt, &mut self.read_outs);
    moved
  }

  fn walk_write(&mut self) -> bool {
    let moved = Self::walk(
      self.interceptors.iter_mut().rev(),
      &mut self.belt,
      |s, p| s.handle_write(p),
      |s| s.poll_write(),
    );
    Self::unload(&mut self.belt, &mut self.write_outs);
    moved
  }

  fn drain_read(&mut self) {
    // A pass that moved nothing made nothing for the write leg either, and is the common
    // case (every `poll_read` that finds the chain idle); it also leaves the chain idle on
    // the read leg until something is handed to it.
    if self.walk_read() {
      self.called();
      self.collect_read_writes();
    } else {
      self.read_idle = true;
    }
  }

  /// What the read leg made for the write leg (a retransmission a NACK asks for, a probe
  /// cluster's padding, an Early RTCP packet, a PAUSED answer) goes down the write leg now,
  /// into `write_outs`, where [`Protocol::poll_timeout`] reports it as due.
  ///
  /// A driver reads after it writes (`poll_write`, `poll_event`, `poll_read`, then
  /// `poll_timeout` and sleep): left in the interceptor that made it, a packet would wait
  /// for whatever wakes the driver next, since no interceptor's own deadline covers what it
  /// has queued for `poll_write`.
  fn collect_read_writes(&mut self) {
    if self
      .interceptors
      .iter()
      .all(|interceptor| interceptor.write_quiescent())
    {
      return;
    }
    let moved = Self::walk(
      self.interceptors.iter_mut().rev(),
      &mut self.belt,
      |s, p| s.handle_write(p),
      |s| s.poll_write(),
    );
    if moved {
      if let Some(made) = self.belt.iter().map(|packet| packet.now).min() {
        self.read_made_due =
          Some(self.read_made_due.map_or(made, |due| due.min(made)));
      }
      Self::unload(&mut self.belt, &mut self.write_outs);
    }
  }

  fn drain_write(&mut self) {
    if self.walk_write() {
      self.called();
    } else {
      self.write_idle = true;
    }
  }
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for Chain {
  type Rout = TaggedPacket;
  type Wout = TaggedPacket;
  type Eout = ();
  type Error = Error;
  type Time = Instant;

  fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
    self.called();
    self.belt.push_back(msg);
    self.walk_read();
    self.collect_read_writes();
    Ok(())
  }

  /// Walks with an **empty belt** when nothing is pending, because a jitter buffer may have
  /// released a packet on `handle_timeout` with no inbound packet since to carry it forward.
  /// A chain whose interceptors are all [`Interceptor::idle_until_called`] does not walk
  /// again while nothing was handed to it since a walk that found nothing.
  fn poll_read(&mut self) -> Option<Self::Rout> {
    if self.read_outs.is_empty() && !(self.skips_idle_passes && self.read_idle)
    {
      self.drain_read();
    }
    self.read_outs.pop_front()
  }

  fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
    self.called();
    self.belt.push_back(msg);
    self.walk_write();
    Ok(())
  }

  /// Same reason as [`poll_read`](Self::poll_read): the pacer releases on a timeout, and
  /// generated RTCP appears with no outbound packet to ride along with.
  fn poll_write(&mut self) -> Option<Self::Wout> {
    if self.write_outs.is_empty()
      && !(self.skips_idle_passes && self.write_idle)
    {
      self.drain_write();
    }
    let packet = self.write_outs.pop_front();
    if self.write_outs.is_empty() {
      self.read_made_due = None;
    }
    packet
  }

  fn handle_timeout(&mut self, now: Self::Time) -> Result<(), Self::Error> {
    self.called();
    for interceptor in self.interceptors.iter_mut() {
      interceptor.handle_timeout(now)?;
    }
    Ok(())
  }

  /// The earliest deadline of the interceptors, and at once (the instant it was made) while
  /// a packet the read leg made waits in `write_outs` for `poll_write`. What `handle_write`
  /// put there is not counted: a driver calls `poll_write` after writing.
  fn poll_timeout(&mut self) -> Option<Self::Time> {
    let waiting = self.read_made_due;
    self
      .interceptors
      .iter_mut()
      .filter_map(|interceptor| interceptor.poll_timeout())
      .chain(waiting)
      .min()
  }

  fn close(&mut self) -> Result<(), Self::Error> {
    self.called();
    for interceptor in self.interceptors.iter_mut() {
      interceptor.close()?;
    }
    Ok(())
  }
}

/// A chain is itself an interceptor: it implements the same `Protocol`, and binding a stream
/// on it binds that stream on every interceptor inside it.
impl Interceptor for Chain {
  /// A local stream this endpoint is now sending.
  fn bind_local_stream(&mut self, info: &StreamInfo) {
    self.called();
    for interceptor in self.interceptors.iter_mut() {
      interceptor.bind_local_stream(info);
    }
  }

  /// A local stream this endpoint has stopped sending.
  fn unbind_local_stream(&mut self, info: &StreamInfo) {
    self.called();
    for interceptor in self.interceptors.iter_mut() {
      interceptor.unbind_local_stream(info);
    }
  }

  /// A local stream moving to another RTP session: it leaves every interceptor in the chain
  /// without ending.
  fn move_local_stream_out(&mut self, info: &StreamInfo) {
    self.called();
    for interceptor in self.interceptors.iter_mut() {
      interceptor.move_local_stream_out(info);
    }
  }

  /// A remote stream this endpoint is now receiving.
  fn bind_remote_stream(&mut self, info: &StreamInfo) {
    self.called();
    for interceptor in self.interceptors.iter_mut() {
      interceptor.bind_remote_stream(info);
    }
  }

  /// A remote stream this endpoint has stopped receiving.
  fn unbind_remote_stream(&mut self, info: &StreamInfo) {
    self.called();
    for interceptor in self.interceptors.iter_mut() {
      interceptor.unbind_remote_stream(info);
    }
  }

  /// Whether every interceptor in it is.
  fn idle_until_called(&self) -> bool {
    self.skips_idle_passes
  }

  /// Nothing queued, and a read pass found nothing with nothing handed in since: the pass a
  /// `poll_read` would make is skipped ([`Protocol::poll_read`]).
  fn read_quiescent(&self) -> bool {
    self.read_outs.is_empty() && self.skips_idle_passes && self.read_idle
  }

  /// As [`Interceptor::read_quiescent`], for `poll_write` (which, with nothing queued,
  /// has nothing made by the read leg waiting either).
  fn write_quiescent(&self) -> bool {
    self.write_outs.is_empty() && self.skips_idle_passes && self.write_idle
  }
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;
  use std::sync::atomic::AtomicUsize;
  use std::sync::atomic::Ordering;

  use shared::TransportContext;

  use super::*;
  use crate::AttributedPacket;
  use crate::Packet;

  /// Passes packets through, queues one of its own on each timeout, and counts its polls.
  struct Counting {
    idle_until_called: bool,
    polls: Arc<AtomicUsize>,
    reads: VecDeque<TaggedPacket>,
    writes: VecDeque<TaggedPacket>,
  }

  impl Protocol<TaggedPacket, TaggedPacket, ()> for Counting {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Error> {
      self.reads.push_back(msg);
      Ok(())
    }
    fn poll_read(&mut self) -> Option<TaggedPacket> {
      self.polls.fetch_add(1, Ordering::Relaxed);
      self.reads.pop_front()
    }
    fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Error> {
      self.writes.push_back(msg);
      Ok(())
    }
    fn poll_write(&mut self) -> Option<TaggedPacket> {
      self.polls.fetch_add(1, Ordering::Relaxed);
      self.writes.pop_front()
    }
    fn handle_timeout(&mut self, now: Instant) -> Result<(), Error> {
      self.writes.push_back(packet(now));
      Ok(())
    }
  }

  impl Interceptor for Counting {
    fn bind_local_stream(&mut self, _: &StreamInfo) {}
    fn unbind_local_stream(&mut self, _: &StreamInfo) {}
    fn bind_remote_stream(&mut self, _: &StreamInfo) {}
    fn unbind_remote_stream(&mut self, _: &StreamInfo) {}
    fn idle_until_called(&self) -> bool {
      self.idle_until_called
    }
  }

  fn packet(now: Instant) -> TaggedPacket {
    TaggedPacket {
      now,
      transport: TransportContext::default(),
      message: AttributedPacket::new(Packet::Rtcp(vec![])),
    }
  }

  fn chain(idle: [bool; 3]) -> (Chain, Arc<AtomicUsize>) {
    let polls = Arc::new(AtomicUsize::new(0));
    let interceptors = idle
      .into_iter()
      .map(|idle_until_called| {
        Box::new(Counting {
          idle_until_called,
          polls: polls.clone(),
          reads: VecDeque::new(),
          writes: VecDeque::new(),
        }) as Box<dyn Interceptor>
      })
      .collect();
    (Chain::new(interceptors), polls)
  }

  #[test]
  fn an_idle_chain_is_not_walked_again_until_it_is_handed_something() {
    let (mut chain, polls) = chain([true; 3]);
    assert!(chain.idle_until_called());
    let now = Instant::now();
    assert!(chain.poll_write().is_none());
    assert!(chain.poll_read().is_none());
    let walked = polls.load(Ordering::Relaxed);
    assert!(walked > 0, "the first passes walk");
    for _ in 0..5 {
      assert!(chain.poll_write().is_none());
      assert!(chain.poll_read().is_none());
    }
    assert_eq!(
      polls.load(Ordering::Relaxed),
      walked,
      "idle: no more passes"
    );

    // What a timeout queues is found by the next pass, as before.
    chain.handle_timeout(now).unwrap();
    let written = std::iter::from_fn(|| chain.poll_write()).count();
    assert_eq!(written, 3, "one packet from each interceptor");
    assert!(polls.load(Ordering::Relaxed) > walked);

    // A packet handed in goes through as it did.
    chain.handle_read(packet(now)).unwrap();
    assert!(chain.poll_read().is_some());
    assert!(chain.poll_read().is_none());
    let walked = polls.load(Ordering::Relaxed);
    assert!(chain.poll_read().is_none());
    assert_eq!(polls.load(Ordering::Relaxed), walked);
  }

  #[test]
  fn a_chain_with_an_interceptor_that_is_not_idle_until_called_walks_every_time()
   {
    let (mut chain, polls) = chain([true, false, true]);
    assert!(!chain.idle_until_called());
    assert!(chain.poll_write().is_none());
    let walked = polls.load(Ordering::Relaxed);
    assert!(chain.poll_write().is_none());
    assert!(polls.load(Ordering::Relaxed) > walked);
  }
}
