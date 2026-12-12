//! Which STUN / TURN servers each ICE generation of each transport gathers from.
//!
//! W3C webrtc-pc, "set the configuration": "Set the ICE Agent's ICE servers list to
//! iceServers. As defined in [RFC9429], if a new list of servers replaces the ICE Agent's
//! existing ICE servers list, no action will be taken until the next gathering phase. If a
//! script wants this to happen immediately, it should do an ICE restart." RFC 9429 section
//! 4.1.18 says the same. So the list `set_configuration` gives is the one a generation that
//! begins afterwards (an ICE restart, a new transport) gathers from; a generation already
//! gathering keeps the list it began with.

use ice::url::Url;

use crate::peer_connection::handler::transport_set::TransportId;

/// The latest list, and the list each transport's current generation took.
#[derive(Default)]
pub(crate) struct ServersInForce {
  latest: Vec<Url>,
  taken: Vec<(TransportId, String, Vec<Url>)>,
  /// The generation each transport had before its current one, with its list: a rolled-back
  /// local ICE restart brings it back ([`Self::revert`]).
  previous: Vec<(TransportId, String, Vec<Url>)>,
}

impl ServersInForce {
  pub(crate) fn new(urls: Vec<Url>) -> Self {
    Self {
      latest: urls,
      taken: vec![],
      previous: vec![],
    }
  }

  /// The configuration's new list: generations that begin from now on take it.
  pub(crate) fn set(&mut self, urls: Vec<Url>) {
    self.latest = urls;
  }

  pub(crate) fn is_empty(&self) -> bool {
    self.latest.is_empty() && self.taken.is_empty() && self.previous.is_empty()
  }

  /// The list the generation `ufrag` of `transport` gathers from, and whether it took it
  /// just now (its first call: a new gathering phase).
  pub(crate) fn for_generation(
    &mut self,
    transport: TransportId,
    ufrag: &str,
  ) -> (Vec<Url>, bool) {
    match self.taken.iter_mut().find(|(t, _, _)| *t == transport) {
      Some((_, u, list)) if u == ufrag => (list.clone(), false),
      Some((_, u, list)) => {
        let before = (
          transport,
          std::mem::replace(u, ufrag.to_owned()),
          std::mem::replace(list, self.latest.clone()),
        );
        let list = list.clone();
        self.previous.retain(|(t, _, _)| *t != transport);
        self.previous.push(before);
        (list, true)
      }
      None => {
        self
          .taken
          .push((transport, ufrag.to_owned(), self.latest.clone()));
        (self.latest.clone(), true)
      }
    }
  }

  /// RFC 9429 section 5.7: the local offer that began generation `abandoned` of `transport`
  /// was rolled back, and `restored` is the generation again: it gathers from the list it
  /// took, not from the one the abandoned generation took.
  pub(crate) fn revert(
    &mut self,
    transport: TransportId,
    abandoned: &str,
    restored: &str,
  ) {
    let Some(at) = self
      .previous
      .iter()
      .position(|(t, u, _)| *t == transport && u == restored)
    else {
      return;
    };
    if let Some(entry) = self
      .taken
      .iter_mut()
      .find(|(t, u, _)| *t == transport && u == abandoned)
    {
      let (_, u, list) = self.previous.remove(at);
      entry.1 = u;
      entry.2 = list;
    }
  }

  /// The list `transport`'s current generation took, if it took one.
  pub(crate) fn taken_by(&self, transport: TransportId) -> Option<&[Url]> {
    self
      .taken
      .iter()
      .find(|(t, _, _)| *t == transport)
      .map(|(_, _, list)| list.as_slice())
  }

  /// Forgets what `transport`'s generations took: its next gathering takes the latest list
  /// as a first one (a rolled-back first local offer, RFC 9429 section 5.7; a discarded
  /// candidate pool gathers anew from the new servers, section 4.1.18).
  pub(crate) fn forget(&mut self, transport: TransportId) {
    self.taken.retain(|(t, _, _)| *t != transport);
    self.previous.retain(|(t, _, _)| *t != transport);
  }

  /// Whether any generation could gather from a server: the latest list or one in use.
  pub(crate) fn any(&self) -> bool {
    !self.latest.is_empty() || self.taken.iter().any(|(_, _, l)| !l.is_empty())
  }

  /// Forgets the transports not in `ids`.
  pub(crate) fn retain_transports(&mut self, ids: &[TransportId]) {
    self.taken.retain(|(t, _, _)| ids.contains(t));
    self.previous.retain(|(t, _, _)| ids.contains(t));
  }
}

/// The same server, credentials included (a TURN server given new credentials is a new
/// allocation).
pub(crate) fn same_url(a: &Url, b: &Url) -> bool {
  a.scheme == b.scheme
    && a.proto == b.proto
    && a.host.eq_ignore_ascii_case(&b.host)
    && a.port == b.port
    && a.username == b.username
    && a.password == b.password
}
