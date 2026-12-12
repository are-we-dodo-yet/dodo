//! Which peers a relay may reach: the denied special-purpose ranges, the allow-list that
//! overrides them, and the address parsing the configuration needs.

use std::fmt;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::str::FromStr;

use shared::error::Error;
use shared::error::Result;

/// An IPv4 or IPv6 network: an address and a prefix length (`10.0.0.0/8`, `fe80::/10`).
///
/// The host bits of the address are cleared when it is made, so `10.1.2.3/8` is `10.0.0.0/8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpRange {
  network: IpAddr,
  prefix: u8,
}

impl IpRange {
  /// The network of `addr` with `prefix` leading bits.
  ///
  /// # Errors
  ///
  /// Fails when `prefix` is longer than the address (32 bits for IPv4, 128 for IPv6).
  pub fn new(addr: IpAddr, prefix: u8) -> Result<Self> {
    let bits = match addr {
      IpAddr::V4(_) => 32,
      IpAddr::V6(_) => 128,
    };
    if prefix > bits {
      return Err(Error::Other(format!(
        "prefix /{prefix} is longer than the address {addr}"
      )));
    }
    let network = match addr {
      IpAddr::V4(v4) => {
        IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask32(prefix)))
      }
      IpAddr::V6(v6) => {
        IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask128(prefix)))
      }
    };
    Ok(Self { network, prefix })
  }

  /// The range holding `addr` alone (`/32` or `/128`).
  #[must_use]
  pub fn host(addr: IpAddr) -> Self {
    let prefix = if addr.is_ipv4() { 32 } else { 128 };
    Self {
      network: addr,
      prefix,
    }
  }

  /// The network address (host bits cleared).
  #[must_use]
  pub fn network(&self) -> IpAddr {
    self.network
  }

  /// The prefix length.
  #[must_use]
  pub fn prefix(&self) -> u8 {
    self.prefix
  }

  /// Whether `ip` is in this range. An address of the other family never is.
  #[must_use]
  pub fn contains(&self, ip: IpAddr) -> bool {
    match (self.network, ip) {
      (IpAddr::V4(net), IpAddr::V4(ip)) => {
        u32::from(ip) & mask32(self.prefix) == u32::from(net)
      }
      (IpAddr::V6(net), IpAddr::V6(ip)) => {
        u128::from(ip) & mask128(self.prefix) == u128::from(net)
      }
      _ => false,
    }
  }
}

fn mask32(prefix: u8) -> u32 {
  if prefix == 0 {
    0
  } else {
    u32::MAX << (32 - u32::from(prefix))
  }
}

fn mask128(prefix: u8) -> u128 {
  if prefix == 0 {
    0
  } else {
    u128::MAX << (128 - u32::from(prefix))
  }
}

impl fmt::Display for IpRange {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}/{}", self.network, self.prefix)
  }
}

impl FromStr for IpRange {
  type Err = Error;

  /// `addr/prefix`, or a bare address for that address alone.
  fn from_str(s: &str) -> Result<Self> {
    let s = s.trim();
    let (addr, prefix) = match s.split_once('/') {
      Some((addr, prefix)) => (addr, Some(prefix)),
      None => (s, None),
    };
    let addr: IpAddr = addr.parse().map_err(|_| {
      Error::Other(format!("{s:?} is not an IP address or range"))
    })?;
    match prefix {
      None => Ok(Self::host(addr)),
      Some(prefix) => {
        let prefix: u8 = prefix.parse().map_err(|_| {
          Error::Other(format!("{s:?}: the prefix is not a number"))
        })?;
        Self::new(addr, prefix)
      }
    }
  }
}

/// The special-purpose IPv4 ranges a relay refuses by default (the IANA IPv4 Special-Purpose
/// Address Registry, RFC 6890 and its updates, plus multicast): a client cannot use the relay
/// to reach the server's own network, loopback, link-local (cloud metadata services sit at
/// 169.254.169.254), carrier-grade NAT space, documentation and benchmarking ranges,
/// multicast or broadcast.
pub const DEFAULT_DENIED_IPV4: &[&str] = &[
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.0.0.0/24",
  "192.0.2.0/24",
  "192.88.99.0/24",
  "192.168.0.0/16",
  "198.18.0.0/15",
  "198.51.100.0/24",
  "203.0.113.0/24",
  "224.0.0.0/4",
  "240.0.0.0/4",
  "255.255.255.255/32",
];

/// The special-purpose IPv6 ranges a relay refuses by default (the IANA IPv6 Special-Purpose
/// Address Registry, RFC 6890 and its updates, plus multicast). IPv4-mapped (`::ffff:0:0/96`),
/// NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`) addresses are not listed: they are judged by
/// the IPv4 address they carry (see [`PeerPolicy::is_allowed`]).
pub const DEFAULT_DENIED_IPV6: &[&str] = &[
  // The unspecified and loopback addresses, and the deprecated IPv4-compatible block that
  // holds both (RFC 4291 section 2.5.5.1).
  "::/96",
  "::1/128",
  // Local-use NAT64 (RFC 8215).
  "64:ff9b:1::/48",
  // Discard-only (RFC 6666).
  "100::/64",
  // IETF protocol assignments: Teredo, ORCHID, benchmarking and the rest (RFC 2928, 4380,
  // 5180, 7343).
  "2001::/23",
  // Documentation (RFC 3849, RFC 9637).
  "2001:db8::/32",
  "3fff::/20",
  // Unique local (RFC 4193), link-local (RFC 4291), site-local (deprecated, RFC 3879).
  "fc00::/7",
  "fe80::/10",
  "fec0::/10",
  // Multicast.
  "ff00::/8",
];

/// Which peer addresses a relay may send to and accept permissions for.
///
/// The default ([`PeerPolicy::new`]) denies [`DEFAULT_DENIED_IPV4`] and
/// [`DEFAULT_DENIED_IPV6`]; [`allow`](Self::allow) overrides a denial for a range (a TURN
/// server that relays inside a private network names that network), [`deny`](Self::deny)
/// adds a range. An allowed range wins over a denied one, whichever is narrower.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPolicy {
  denied: Vec<IpRange>,
  allowed: Vec<IpRange>,
}

impl Default for PeerPolicy {
  fn default() -> Self {
    Self::new()
  }
}

impl PeerPolicy {
  /// The default policy: every range of [`DEFAULT_DENIED_IPV4`] and [`DEFAULT_DENIED_IPV6`]
  /// denied, nothing allowed beyond the rest.
  #[must_use]
  pub fn new() -> Self {
    let denied = DEFAULT_DENIED_IPV4
      .iter()
      .chain(DEFAULT_DENIED_IPV6)
      .map(|r| r.parse().expect("the default ranges parse"))
      .collect();
    Self {
      denied,
      allowed: vec![],
    }
  }

  /// A policy that denies nothing: for tests and closed networks only. A public relay with
  /// it reaches whatever its host can, its own loopback and private networks included.
  #[must_use]
  pub fn permissive() -> Self {
    Self {
      denied: vec![],
      allowed: vec![],
    }
  }

  /// Denies `range` as well.
  #[must_use]
  pub fn deny(mut self, range: IpRange) -> Self {
    self.denied.push(range);
    self
  }

  /// Allows `range` even where a denied range covers it.
  #[must_use]
  pub fn allow(mut self, range: IpRange) -> Self {
    self.allowed.push(range);
    self
  }

  /// The denied ranges.
  #[must_use]
  pub fn denied(&self) -> &[IpRange] {
    &self.denied
  }

  /// The allowed ranges.
  #[must_use]
  pub fn allowed(&self) -> &[IpRange] {
    &self.allowed
  }

  /// Whether a relay may exchange data with `ip`.
  ///
  /// An IPv6 address that carries an IPv4 address (IPv4-mapped `::ffff:a.b.c.d`, NAT64
  /// `64:ff9b::a.b.c.d`, 6to4 `2002:aabb:ccdd::/48`) is judged by both: it is denied when
  /// either is denied and the allow-list holds neither. A dual-stack socket sends to a
  /// mapped address over IPv4, and a NAT64 or 6to4 gateway forwards to the IPv4 address,
  /// so `::ffff:127.0.0.1` and `64:ff9b::a9fe:a9fe` (169.254.169.254) are refused like the
  /// IPv4 addresses they reach.
  #[must_use]
  pub fn is_allowed(&self, ip: IpAddr) -> bool {
    let embedded = embedded_ipv4(ip).map(IpAddr::V4);
    let listed =
      |ranges: &[IpRange], ip: IpAddr| ranges.iter().any(|r| r.contains(ip));
    if listed(&self.allowed, ip)
      || embedded.is_some_and(|v4| listed(&self.allowed, v4))
    {
      return true;
    }
    !(listed(&self.denied, ip)
      || embedded.is_some_and(|v4| listed(&self.denied, v4)))
  }
}

/// The IPv4 address an IPv6 address carries: IPv4-mapped (`::ffff:0:0/96`, RFC 4291), the
/// NAT64 well-known prefix (`64:ff9b::/96`, RFC 6052) or 6to4 (`2002::/16`, RFC 3056).
#[must_use]
pub fn embedded_ipv4(ip: IpAddr) -> Option<Ipv4Addr> {
  let IpAddr::V6(v6) = ip else {
    return None;
  };
  if let Some(v4) = v6.to_ipv4_mapped() {
    return Some(v4);
  }
  let o = v6.octets();
  if o[..12] == [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0] {
    return Some(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
  }
  if o[0] == 0x20 && o[1] == 0x02 {
    return Some(Ipv4Addr::new(o[2], o[3], o[4], o[5]));
  }
  None
}
