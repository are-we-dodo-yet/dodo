use sctp::StreamId;
use shared::error::Error;
use shared::error::Result;

use crate::data_channel::RTCDataChannelId;
use crate::data_channel::closed::MAX_KEPT_CLOSED_DATA_CHANNELS;
use crate::data_channel::closed::RTCClosedDataChannel;
use crate::data_channel::internal::RTCDataChannelInternal;
use crate::peer_connection::rtc_error::RTCError;
use crate::peer_connection::transport::dtls::role::RTCDtlsRole;
use crate::peer_connection::transport::sctp::SCTP_MAX_CHANNELS;

/// Every data channel on a peer connection, indexed by both of its identifiers.
///
/// A channel has two: the [`RTCDataChannelId`] handle the application uses to address it, and
/// the SCTP [`StreamId`] it occupies on the wire. They are deliberately different things.
///
/// The handle is allocated when the channel is created and never changes. The stream id cannot
/// be, because RFC 8832 §6 makes its parity depend on the DTLS role — even for the client, odd
/// for the server — and that role is not known until a remote description has been applied. An
/// in-band channel therefore has no stream id between `create_data_channel` and the SCTP
/// connected procedure, which is exactly the window in which an application wants to hold a
/// reference to it. Keying the collection by the handle is what lets it do so.
///
/// The reverse index exists because the two directions arrive differently: the application and
/// every event name a channel by handle, while SCTP hands us a stream id.
#[derive(Default)]
struct DataChannelHistory {
  /// The `RTCError` of each channel's `OnError`, newest last, for the application to read
  /// once the event has come (W3C `RTCErrorEvent.error`); kept after the channel closed, at
  /// most [`MAX_KEPT_CHANNEL_ERRORS`].
  errors: std::collections::VecDeque<(RTCDataChannelId, RTCError)>,
  /// The final attributes of the channels removed (closed), newest last, at most
  /// [`MAX_KEPT_CLOSED_DATA_CHANNELS`].
  closed: std::collections::VecDeque<RTCClosedDataChannel>,
}

#[derive(Default)]
pub(crate) struct DataChannelRegistry {
  /// Each channel behind a pointer, stored in ascending handle order (handles are issued
  /// monotonically). Most connections have 1–4 data channels; a compact `Vec` avoids the
  /// 192 B B-tree leaf node allocation per peer while keeping O(log n) lookup.
  channels: Vec<(RTCDataChannelId, Box<RTCDataChannelInternal>)>,

  /// Wire stream id -> handle, sorted by `StreamId`. Doubles as the authoritative "which
  /// stream ids are taken" set consulted when assigning new ones: it is fed by all three
  /// channel origins (locally deferred, out-of-band, and accepted from the peer), so a
  /// generated id cannot collide with one the peer opened first.
  by_stream: Vec<(StreamId, RTCDataChannelId)>,

  /// Monotonic handle counter. Never decremented, never reused.
  next_handle: RTCDataChannelId,

  /// Lazily allocated history of channel errors and closed channel snapshots.
  history: Option<Box<DataChannelHistory>>,

  /// The SCTP cause code of the association's failure, once it was aborted with one.
  pub(crate) sctp_failure_cause: Option<u16>,

  /// True if a channel was inserted and has not yet been observed past `Connecting`.
  /// Lets `poll_event` and `poll_timeout` skip scanning `channels` once all channels are open.
  pub(crate) may_have_connecting: bool,
}

/// How many data channel errors [`DataChannelRegistry`] keeps.
pub(crate) const MAX_KEPT_CHANNEL_ERRORS: usize = 64;

impl DataChannelRegistry {
  pub(crate) fn new() -> Self {
    Self {
      channels: Vec::new(),
      by_stream: Vec::new(),
      next_handle: 0,
      history: None,
      sctp_failure_cause: None,
      may_have_connecting: false,
    }
  }

  /// Records the error channel `id` fails with, the oldest record going past
  /// [`MAX_KEPT_CHANNEL_ERRORS`].
  pub(crate) fn record_error(&mut self, id: RTCDataChannelId, error: RTCError) {
    let errors = &mut self.history.get_or_insert_with(Box::default).errors;
    errors.retain(|(channel, _)| *channel != id);
    if errors.len() == MAX_KEPT_CHANNEL_ERRORS {
      errors.pop_front();
    }
    errors.push_back((id, error));
  }

  /// The final attributes of channel `id`, once it was removed and while the record is kept.
  pub(crate) fn closed(
    &self,
    id: RTCDataChannelId,
  ) -> Option<&RTCClosedDataChannel> {
    self
      .history
      .as_ref()?
      .closed
      .iter()
      .find(|channel| channel.id() == id)
  }

  fn keep_closed(&mut self, channel: &RTCDataChannelInternal) {
    let closed = &mut self.history.get_or_insert_with(Box::default).closed;
    if closed.len() == MAX_KEPT_CLOSED_DATA_CHANNELS {
      closed.pop_front();
    }
    closed.push_back(RTCClosedDataChannel::of(channel));
  }

  /// The error channel `id` failed with, if it did and the record is still kept.
  pub(crate) fn error(&self, id: RTCDataChannelId) -> Option<&RTCError> {
    self
      .history
      .as_ref()?
      .errors
      .iter()
      .find(|(channel, _)| *channel == id)
      .map(|(_, error)| error)
  }

  /// Registers `data_channel`, assigning it a fresh handle and indexing its stream id if it
  /// already has one.
  ///
  /// Handles are issued monotonically and never reused, so a handle an application is still
  /// holding can never come to name a different channel after the original closed. (The
  /// stream id it occupied does become available again, as before.) `usize` is what makes
  /// this affordable: exhausting the handle space is not a practical concern, so unlike
  /// stream-id allocation this cannot fail.
  ///
  /// Issuing handles in increasing order also means ascending handle order *is* creation
  /// order, which [`Self::pending_stream_id_handles`] relies on.
  fn insert_by_stream(
    &mut self,
    stream_id: StreamId,
    handle: RTCDataChannelId,
  ) {
    match self.by_stream.binary_search_by_key(&stream_id, |&(s, _)| s) {
      Ok(idx) => self.by_stream[idx].1 = handle,
      Err(idx) => {
        if self.by_stream.len() == self.by_stream.capacity()
          && self.by_stream.len() < 4
        {
          self.by_stream.reserve_exact(1);
        }
        self.by_stream.insert(idx, (stream_id, handle));
      }
    }
  }

  pub(crate) fn insert(
    &mut self,
    mut data_channel: RTCDataChannelInternal,
  ) -> RTCDataChannelId {
    let handle = self.next_handle;
    self.next_handle += 1;

    // The channel carries its own handle: `pending_stream_id_handles` and the close path
    // both read it back off the value rather than the key.
    data_channel.id = handle;
    if let Some(stream_id) = data_channel.stream_id {
      self.insert_by_stream(stream_id, handle);
    }
    if self.channels.len() == self.channels.capacity()
      && self.channels.len() < 4
    {
      self.channels.reserve_exact(1);
    }
    self.channels.push((handle, Box::new(data_channel)));
    self.may_have_connecting = true;

    handle
  }

  pub(crate) fn get(
    &self,
    handle: &RTCDataChannelId,
  ) -> Option<&RTCDataChannelInternal> {
    let idx = self
      .channels
      .binary_search_by_key(handle, |&(h, _)| h)
      .ok()?;
    Some(&*self.channels[idx].1)
  }

  pub(crate) fn get_mut(
    &mut self,
    handle: &RTCDataChannelId,
  ) -> Option<&mut RTCDataChannelInternal> {
    let idx = self
      .channels
      .binary_search_by_key(handle, |&(h, _)| h)
      .ok()?;
    Some(&mut *self.channels[idx].1)
  }

  pub(crate) fn contains(&self, handle: &RTCDataChannelId) -> bool {
    self
      .channels
      .binary_search_by_key(handle, |&(h, _)| h)
      .is_ok()
  }

  /// The handle of the channel occupying `stream_id`, if any.
  pub(crate) fn handle_of_stream(
    &self,
    stream_id: &StreamId,
  ) -> Option<RTCDataChannelId> {
    let idx = self
      .by_stream
      .binary_search_by_key(stream_id, |&(s, _)| s)
      .ok()?;
    Some(self.by_stream[idx].1)
  }

  pub(crate) fn get_by_stream(
    &self,
    stream_id: &StreamId,
  ) -> Option<&RTCDataChannelInternal> {
    let handle = self.handle_of_stream(stream_id)?;
    self.get(&handle)
  }

  pub(crate) fn get_by_stream_mut(
    &mut self,
    stream_id: &StreamId,
  ) -> Option<&mut RTCDataChannelInternal> {
    let handle = self.handle_of_stream(stream_id)?;
    self.get_mut(&handle)
  }

  /// Removes the channel occupying `stream_id`, freeing that id for reuse.
  pub(crate) fn remove_by_stream(
    &mut self,
    stream_id: &StreamId,
  ) -> Option<RTCDataChannelInternal> {
    let s_idx = self
      .by_stream
      .binary_search_by_key(stream_id, |&(s, _)| s)
      .ok()?;
    let (_, handle) = self.by_stream.remove(s_idx);
    let c_idx = self
      .channels
      .binary_search_by_key(&handle, |&(h, _)| h)
      .ok()?;
    let channel = *self.channels.remove(c_idx).1;
    self.keep_closed(&channel);
    Some(channel)
  }

  /// Removes channel `handle`, freeing its stream id if it has one.
  pub(crate) fn remove(
    &mut self,
    handle: &RTCDataChannelId,
  ) -> Option<RTCDataChannelInternal> {
    let c_idx = self
      .channels
      .binary_search_by_key(handle, |&(h, _)| h)
      .ok()?;
    let channel = *self.channels.remove(c_idx).1;
    if let Some(stream_id) = channel.stream_id
      && let Ok(s_idx) =
        self.by_stream.binary_search_by_key(&stream_id, |&(s, _)| s)
      && self.by_stream[s_idx].1 == *handle
    {
      self.by_stream.remove(s_idx);
    }
    self.keep_closed(&channel);
    Some(channel)
  }

  /// Whether `stream_id` is already claimed, by a channel of any origin.
  pub(crate) fn stream_id_in_use(&self, stream_id: &StreamId) -> bool {
    self
      .by_stream
      .binary_search_by_key(stream_id, |&(s, _)| s)
      .is_ok()
  }

  /// Handles of channels still awaiting a stream id, in creation order.
  ///
  /// Ascending handle order is creation order, because handles are issued monotonically.
  pub(crate) fn pending_stream_id_handles(&self) -> Vec<RTCDataChannelId> {
    self
      .channels
      .iter()
      .filter(|(_, dc)| dc.stream_id.is_none())
      .map(|&(id, _)| id)
      .collect()
  }

  /// Assigns SCTP stream identifiers to every channel still awaiting one.
  ///
  /// This is the W3C "RTCSctpTransport connected procedure" step that RFC 8832 §6 governs:
  ///
  /// > The peer that initiates opening a data channel selects a stream identifier for which
  /// > the corresponding incoming and outgoing streams are unused. If the side is acting as
  /// > the DTLS client, it MUST choose an even stream identifier; if the side is acting as
  /// > the DTLS server, it MUST choose an odd one.
  ///
  /// `role` must already be resolved. An unresolved role is a caller bug, and returning an
  /// error rather than defaulting is the entire point: silently treating
  /// [`RTCDtlsRole::Auto`] as server parity — which is what the previous
  /// `generate_data_channel_id` did, at channel-creation time when the role could not yet be
  /// known — gave every channel an odd id regardless of role. The endpoint that later
  /// resolved to DTLS client was then holding ids it was not allowed to use, and which the
  /// peer acting as server was handing out at the same time
  /// (<https://github.com/webrtc-rs/rtc/issues/199>).
  ///
  /// `max_channels` is the association's negotiated stream limit, bounding the id space;
  /// `None` before the association reports one. Channels are served in creation order, so
  /// the assignment is deterministic across runs.
  ///
  /// Lives here, on the type that owns the id space, because both callers need it: the SCTP
  /// connected procedure in `DataChannelHandler`, which sees only the registry, and
  /// `RTCPeerConnection::create_data_channel` when an association already exists.
  pub(crate) fn assign_stream_ids(
    &mut self,
    role: RTCDtlsRole,
    max_channels: Option<StreamId>,
  ) -> Result<()> {
    let mut next: StreamId = match role {
      RTCDtlsRole::Client => 0,
      RTCDtlsRole::Server => 1,
      // Never guess a parity.
      _ => return Err(Error::ErrDataChannelStreamIdNotAssigned),
    };

    // The negotiated stream count bounds stream ids, but only once it is known: a channel
    // may be created before the association exists, and until it connects there is nothing
    // to bound against. This matches W3C §6.1.1.3, which applies the limit at the connected
    // procedure rather than at creation.
    let max = max_channels.unwrap_or(SCTP_MAX_CHANNELS);

    for handle in self.pending_stream_id_handles() {
      // Skip ids already claimed — by an out-of-band channel the application pinned, or
      // by one the peer opened first. Carrying the cursor across iterations rather than
      // restarting the scan keeps this a single pass.
      // Ids run from 0 to `max - 1` (W3C 6.1.1.3: an id "equal to or greater than"
      // [[MaxChannels]] is unusable); 65535 is never one (`SCTP_MAX_CHANNELS`).
      // (Saturating: with every id of this side's parity in use the cursor would pass
      // 65534 and overflow.)
      while next < max && self.stream_id_in_use(&next) {
        next = next.saturating_add(2);
      }
      if next >= max {
        return Err(Error::ErrMaxDataChannelID);
      }
      self.assign_stream_id(handle, next);
      next = next.saturating_add(2);
    }

    Ok(())
  }

  /// Binds `handle` to `stream_id`. No-op if the handle is unknown.
  pub(crate) fn assign_stream_id(
    &mut self,
    handle: RTCDataChannelId,
    stream_id: StreamId,
  ) {
    if let Ok(idx) = self.channels.binary_search_by_key(&handle, |&(h, _)| h) {
      self.channels[idx].1.stream_id = Some(stream_id);
      self.insert_by_stream(stream_id, handle);
    }
  }

  pub(crate) fn is_empty(&self) -> bool {
    self.channels.is_empty()
  }

  pub(crate) fn len(&self) -> usize {
    self.channels.len()
  }

  pub(crate) fn values(&self) -> impl Iterator<Item = &RTCDataChannelInternal> {
    self.channels.iter().map(|(_, channel)| &**channel)
  }

  pub(crate) fn values_mut(
    &mut self,
  ) -> impl Iterator<Item = &mut RTCDataChannelInternal> {
    self.channels.iter_mut().map(|(_, channel)| &mut **channel)
  }

  /// Removes every channel, in handle order, freeing all stream ids.
  pub(crate) fn drain(&mut self) -> Vec<RTCDataChannelInternal> {
    self.by_stream.clear();
    std::mem::take(&mut self.channels)
      .into_iter()
      .map(|(_, channel)| *channel)
      .collect()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The channels are held behind a pointer so per-slot storage stays compact.
  #[test]
  fn the_channels_are_held_behind_a_pointer() {
    fn value_size<K, V>(_: &[(K, V)]) -> usize {
      std::mem::size_of::<V>()
    }
    let registry = DataChannelRegistry::default();
    assert_eq!(value_size(&registry.channels), std::mem::size_of::<usize>());
  }
}
