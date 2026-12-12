#![allow(unused, non_upper_case_globals)]

use winapi::shared::basetsd::UINT8;
use winapi::shared::basetsd::UINT32;
use winapi::shared::basetsd::ULONG64;
use winapi::shared::guiddef::GUID;
use winapi::shared::minwindef::BYTE;
use winapi::shared::minwindef::DWORD;
use winapi::shared::minwindef::PULONG;
use winapi::shared::minwindef::ULONG;
use winapi::shared::ws2def::SOCKET_ADDRESS;
use winapi::um::winnt::PCHAR;
use winapi::um::winnt::PVOID;
use winapi::um::winnt::PWCHAR;
use winapi::um::winnt::WCHAR;

const MAX_ADAPTER_ADDRESS_LENGTH: usize = 8;
const ZONE_INDICES_LENGTH: usize = 16;
const MAX_DHCPV6_DUID_LENGTH: usize = 130;
const MAX_DNS_SUFFIX_STRING_LENGTH: usize = 256;

pub const IP_ADAPTER_IPV4_ENABLED: DWORD = 0x0080;
pub const IP_ADAPTER_IPV6_ENABLED: DWORD = 0x0100;

use std::io;
use std::mem;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::net::SocketAddrV4;
use std::net::SocketAddrV6;
use std::ptr;

use winapi::shared::winerror::ERROR_ADDRESS_NOT_ASSOCIATED;
use winapi::shared::winerror::ERROR_BUFFER_OVERFLOW;
use winapi::shared::winerror::ERROR_INVALID_PARAMETER;
use winapi::shared::winerror::ERROR_NO_DATA;
use winapi::shared::winerror::ERROR_NOT_ENOUGH_MEMORY;
use winapi::shared::winerror::ERROR_SUCCESS;
use winapi::shared::ws2def::AF_INET;
use winapi::shared::ws2def::AF_INET6;
use winapi::shared::ws2def::AF_UNSPEC;
use winapi::shared::ws2def::SOCKADDR_IN;
use winapi::shared::ws2ipdef::SOCKADDR_IN6;

const PREALLOC_ADAPTERS_LEN: usize = 15 * 1024;

use crate::ifaces::Interface;
use crate::ifaces::Kind;
use crate::ifaces::NextHop;

// SAFETY: the declaration matches `GetAdaptersAddresses` in iphlpapi.h (Windows SDK): five
// arguments of these widths, `ULONG` result, the `system` (stdcall / win64) calling convention.
#[link(name = "iphlpapi")]
unsafe extern "system" {
  pub fn GetAdaptersAddresses(
    family: ULONG,
    flags: ULONG,
    reserved: PVOID,
    addresses: *mut u8,
    size: PULONG,
  ) -> ULONG;
}

#[repr(C)]
pub struct IpAdapterAddresses {
  pub head: IpAdapterAddressesHead,
  pub all: IpAdaptersAddressesAll,
  pub xp: IpAdaptersAddressesXp,
  pub vista: IpAdaptersAddressesVista,
}

#[repr(C)]
pub struct IpAdapterAddressesHead {
  pub length: ULONG,
  if_index: DWORD,
}

/// All Windows & Later
#[repr(C)]
pub struct IpAdaptersAddressesAll {
  pub next: *const IpAdapterAddresses,
  pub adapter_name: PCHAR,
  pub first_unicast_address: *const IpAdapterUnicastAddress,
  first_anycast_address: *const IpAdapterAnycastAddress,
  first_multicast_address: *const IpAdapterMulticastAddress,
  first_dns_server_address: *const IpAdapterDnsServerAddress,
  dns_suffix: PWCHAR,
  pub description: PWCHAR,
  friendly_name: PWCHAR,
  pub physical_address: [BYTE; MAX_ADAPTER_ADDRESS_LENGTH],
  pub physical_address_length: DWORD,
  pub flags: DWORD,
  mtu: DWORD,
  pub if_type: DWORD,
  oper_status: IfOperStatus,
}

/// Windows XP & Later
#[repr(C)]
pub struct IpAdaptersAddressesXp {
  pub ipv6_if_index: DWORD,
  pub zone_indices: [DWORD; ZONE_INDICES_LENGTH],
  first_prefix: *const IpAdapterPrefix,
}

/// Windows Vista & Later
#[repr(C)]
pub struct IpAdaptersAddressesVista {
  transmit_link_speed: ULONG64,
  receive_link_speed: ULONG64,
  first_wins_server_address: *const IpAdapterWinsServerAddress,
  first_gateway_address: *const IpAdapterGatewayAddress,
  ipv4_metric: ULONG,
  ipv6_metric: ULONG,
  luid: IfLuid,
  dhcpv4_server: SOCKET_ADDRESS,
  compartment_id: UINT32,
  network_guid: GUID,
  connection_type: NetIfConnectionType,
  tunnel_type: TunnelType,
  dhcpv6_server: SOCKET_ADDRESS,
  dhcpv6_client_duid: [BYTE; MAX_DHCPV6_DUID_LENGTH],
  dhcpv6_client_duid_length: ULONG,
  dhcpv6_iaid: ULONG,
  first_dns_suffix: *const IpAdapterDnsSuffix,
}

#[repr(C)]
pub struct IpAdapterUnicastAddress {
  pub length: ULONG,
  flags: DWORD,
  pub next: *const IpAdapterUnicastAddress,
  pub address: SOCKET_ADDRESS,
  prefix_origin: IpPrefixOrigin,
  suffix_origin: IpSuffixOrigin,
  pub dad_state: IpDadState,
  valid_lifetime: ULONG,
  preferred_lifetime: ULONG,
  lease_lifetime: ULONG,
  on_link_prefix_length: UINT8,
}

#[repr(C)]
pub struct IpAdapterAnycastAddress {
  length: ULONG,
  flags: DWORD,
  next: *const IpAdapterAnycastAddress,
  address: SOCKET_ADDRESS,
}

#[repr(C)]
pub struct IpAdapterMulticastAddress {
  length: ULONG,
  flags: DWORD,
  next: *const IpAdapterMulticastAddress,
  address: SOCKET_ADDRESS,
}

#[repr(C)]
pub struct IpAdapterDnsServerAddress {
  length: ULONG,
  reserved: DWORD,
  next: *const IpAdapterDnsServerAddress,
  address: SOCKET_ADDRESS,
}

#[repr(C)]
pub struct IpAdapterPrefix {
  length: ULONG,
  flags: DWORD,
  next: *const IpAdapterPrefix,
  address: SOCKET_ADDRESS,
  prefix_length: ULONG,
}

#[repr(C)]
pub struct IpAdapterWinsServerAddress {
  length: ULONG,
  reserved: DWORD,
  next: *const IpAdapterWinsServerAddress,
  address: SOCKET_ADDRESS,
}

#[repr(C)]
pub struct IpAdapterGatewayAddress {
  length: ULONG,
  reserved: DWORD,
  next: *const IpAdapterGatewayAddress,
  address: SOCKET_ADDRESS,
}

#[repr(C)]
pub struct IpAdapterDnsSuffix {
  next: *const IpAdapterDnsSuffix,
  string: [WCHAR; MAX_DNS_SUFFIX_STRING_LENGTH],
}

bitflags! {
    struct IfLuid: ULONG64 {
        const Reserved = 0x0000000000FFFFFF;
        const NetLuidIndex = 0x0000FFFFFF000000;
        const IfType = 0xFFFF00000000000;
    }
}

#[repr(C)]
#[non_exhaustive]
pub enum IpPrefixOrigin {
  Other = 0,
  Manual,
  WellKnown,
  Dhcp,
  RouterAdvertisement,
  Unchanged = 16,
}

#[repr(C)]
#[non_exhaustive]
pub enum IpSuffixOrigin {
  Other = 0,
  Manual,
  WellKnown,
  Dhcp,
  LinkLayerAddress,
  Random,
  Unchanged = 16,
}

#[derive(PartialEq, Eq)]
#[repr(C)]
#[non_exhaustive]
pub enum IpDadState {
  Invalid = 0,
  Tentative,
  Duplicate,
  Deprecated,
  Preferred,
}

#[repr(C)]
#[non_exhaustive]
pub enum IfOperStatus {
  Up = 1,
  Down = 2,
  Testing = 3,
  Unknown = 4,
  Dormant = 5,
  NotPresent = 6,
  LowerLayerDown = 7,
}

#[repr(C)]
#[non_exhaustive]
pub enum NetIfConnectionType {
  Dedicated = 1,
  Passive = 2,
  Demand = 3,
  Maximum = 4,
}

#[repr(C)]
#[non_exhaustive]
pub enum TunnelType {
  None = 0,
  Other = 1,
  Direct = 2,
  V6ToV4 = 11,
  Isatap = 13,
  Teredo = 14,
  IpHttps = 15,
}

/// The IPv4 address of `unicast_addr`.
///
/// # Safety
///
/// `unicast_addr.address.lpSockaddr` must point to a readable, initialised `SOCKADDR_IN`
/// (`is_ipv4_enabled` returned true for it).
unsafe fn v4_socket_from_adapter(
  unicast_addr: &IpAdapterUnicastAddress,
) -> SocketAddrV4 {
  // SAFETY: the caller guarantees `lpSockaddr` points to a `SOCKADDR_IN`; `SOCKADDR` and
  // `SOCKADDR_IN` are both 16 bytes of plain integers, so the copy and the transmute read
  // initialised memory of the right size, and `S_addr` is the union's only member.
  unsafe {
    let socket_addr = &unicast_addr.address;

    let in_addr: SOCKADDR_IN = mem::transmute(*socket_addr.lpSockaddr);
    let sin_addr = in_addr.sin_addr.S_un;

    let v4_addr = Ipv4Addr::new(
      *sin_addr.S_addr() as u8,
      (*sin_addr.S_addr() >> 8) as u8,
      (*sin_addr.S_addr() >> 16) as u8,
      (*sin_addr.S_addr() >> 24) as u8,
    );

    SocketAddrV4::new(v4_addr, 0)
  }
}

/// The IPv6 address, flow information and scope of `unicast_addr`.
///
/// # Safety
///
/// `unicast_addr.address.lpSockaddr` must point to a readable, initialised `SOCKADDR_IN6`
/// (`is_ipv6_enabled` returned true for it).
unsafe fn v6_socket_from_adapter(
  unicast_addr: &IpAdapterUnicastAddress,
) -> SocketAddrV6 {
  // SAFETY: the caller guarantees `lpSockaddr` points to a whole `SOCKADDR_IN6` (28 bytes,
  // integers only), which is copied out; `Byte` and `sin6_scope_id` read union members that
  // are plain bytes and integers, valid for any bit pattern.
  unsafe {
    let socket_addr = &unicast_addr.address;

    let sock_addr6: *const SOCKADDR_IN6 =
      socket_addr.lpSockaddr as *const SOCKADDR_IN6;
    let in6_addr: SOCKADDR_IN6 = *sock_addr6;

    let v6_addr = (*in6_addr.sin6_addr.u.Byte()).into();

    SocketAddrV6::new(
      v6_addr,
      0,
      in6_addr.sin6_flowinfo,
      *in6_addr.u.sin6_scope_id(),
    )
  }
}

/// Fills `buffer`'s capacity with the adapter list of `GetAdaptersAddresses`, growing it until
/// the list fits. `buffer`'s length stays 0: the list is read through `buffer.as_ptr()`.
///
/// The buffer holds `u64`s so the first `IP_ADAPTER_ADDRESSES` (8-byte aligned: it holds
/// pointers and 64-bit fields) is aligned; a `Vec<u8>` only promises alignment 1.
fn local_ifaces_with_buffer(buffer: &mut Vec<u64>) -> io::Result<()> {
  let mut length = u32::try_from(buffer.capacity() * mem::size_of::<u64>())
    .unwrap_or(u32::MAX);

  // SAFETY: `buffer.as_mut_ptr()` is valid for writes of `capacity * 8 >= length` bytes, and
  // `length` is a live `u32` the call updates; the other arguments are plain values.
  let ret_code = unsafe {
    GetAdaptersAddresses(
      AF_UNSPEC as u32,
      0,
      ptr::null_mut(),
      buffer.as_mut_ptr().cast::<u8>(),
      &mut length,
    )
  };
  match ret_code {
    ERROR_SUCCESS => Ok(()),
    ERROR_ADDRESS_NOT_ASSOCIATED => Err(io::Error::new(
      io::ErrorKind::AddrNotAvailable,
      "An address has not yet been associated with the network endpoint.",
    )),
    ERROR_BUFFER_OVERFLOW => {
      // The length is 0, so this makes the capacity at least `length` bytes.
      buffer.reserve_exact((length as usize).div_ceil(mem::size_of::<u64>()));

      local_ifaces_with_buffer(buffer)
    }
    ERROR_INVALID_PARAMETER => Err(io::Error::new(
      io::ErrorKind::InvalidInput,
      "One of the parameters is invalid.",
    )),
    ERROR_NOT_ENOUGH_MEMORY => Err(io::Error::other(
      "Insufficient memory resources are available to complete the operation.",
    )),
    ERROR_NO_DATA => Err(io::Error::new(
      io::ErrorKind::AddrNotAvailable,
      "No addresses were found for the requested parameters.",
    )),
    _ => Err(io::Error::other("Some Other Error Occurred.")),
  }
}

/// The interfaces of the adapter list at `adapter_addr`.
///
/// # Safety
///
/// `adapter_addr` must be null or the head of a list `GetAdaptersAddresses` wrote that is still
/// alive: every `next`, `first_unicast_address` and `lpSockaddr` pointer in it is null or valid.
unsafe fn map_adapter_addresses(
  mut adapter_addr: *const IpAdapterAddresses,
) -> Vec<Interface> {
  // SAFETY: the caller guarantees every non-null pointer followed here points into the live
  // list `GetAdaptersAddresses` wrote; each is checked for null before it is dereferenced, and
  // an address is converted only after `is_ipv4_enabled` / `is_ipv6_enabled` read its family.
  unsafe {
    let mut adapter_addresses = Vec::new();

    while !adapter_addr.is_null() {
      let curr_adapter_addr = &*adapter_addr;

      let mut unicast_addr = curr_adapter_addr.all.first_unicast_address;
      while !unicast_addr.is_null() {
        let curr_unicast_addr = &*unicast_addr;

        // For some reason, some IpDadState::IpDadStateDeprecated addresses are return
        // These contain BOGUS interface indices and will cause problesm if used
        if curr_unicast_addr.dad_state != IpDadState::Deprecated {
          if is_ipv4_enabled(curr_unicast_addr) {
            adapter_addresses.push(Interface {
              name: "".to_string(),
              kind: Kind::Ipv4,
              addr: Some(SocketAddr::V4(v4_socket_from_adapter(
                curr_unicast_addr,
              ))),
              mask: None,
              hop: None,
            });
          } else if is_ipv6_enabled(curr_unicast_addr) {
            let mut v6_sock = v6_socket_from_adapter(curr_unicast_addr);
            // Make sure the scope id is set for ALL interfaces, not just link-local
            v6_sock.set_scope_id(curr_adapter_addr.xp.ipv6_if_index);
            adapter_addresses.push(Interface {
              name: "".to_string(),
              kind: Kind::Ipv6,
              addr: Some(SocketAddr::V6(v6_sock)),
              mask: None,
              hop: None,
            });
          }
        }

        unicast_addr = curr_unicast_addr.next;
      }

      adapter_addr = curr_adapter_addr.all.next;
    }

    adapter_addresses
  }
}

/// Query the local system for all interface addresses.
pub fn ifaces() -> Result<Vec<Interface>, ::std::io::Error> {
  let mut adapters_list: Vec<u64> =
    Vec::with_capacity(PREALLOC_ADAPTERS_LEN / mem::size_of::<u64>());
  local_ifaces_with_buffer(&mut adapters_list)?;

  // SAFETY: `local_ifaces_with_buffer` succeeded, so the buffer holds the list
  // `GetAdaptersAddresses` wrote (its pointers point into the buffer, which outlives the
  // walk), starting at the buffer's 8-byte aligned first byte.
  Ok(unsafe {
    map_adapter_addresses(adapters_list.as_ptr().cast::<IpAdapterAddresses>())
  })
}

/// The local IPv6 addresses the operating system reports as RFC 4941 temporary addresses:
/// none, on Windows. Always `ErrorKind::Unsupported`, so nothing is marked and every address
/// stays hidden behind its mDNS name.
///
/// Windows has no per-address "temporary" flag that has been shown to tell a temporary
/// address from the stable one. `IP_ADAPTER_UNICAST_ADDRESS` (and `MIB_UNICASTIPADDRESS_ROW`)
/// carry `PrefixOrigin`, `SuffixOrigin`, `DadState`, lifetimes, `Flags`
/// (`IP_ADAPTER_ADDRESS_DNS_ELIGIBLE`, `IP_ADAPTER_ADDRESS_TRANSIENT`, a cluster address) and
/// `SkipAsSource`. `SuffixOrigin` `IpSuffixOriginRandom` is documented for "an anonymous IPv6
/// address", but Windows also builds its stable SLAAC address from a randomised interface
/// identifier (`Randomize Identifiers: enabled` by default) and no source says which origin
/// that one reports; lifetimes overlap (both follow the router advertisement, capped for
/// temporary ones). A wrong guess would publish the stable address, so the flag is not read
/// until the mapping is shown on a host with a real temporary address. The hosted runner
/// could not show it: it has no global IPv6 address, no router advertisement and "Use
/// Temporary Addresses: disabled" (`netsh interface ipv6 show privacy`); its link-local
/// addresses, from randomised identifiers, report `SuffixOrigin` `Link`.
pub fn temporary_ipv6_addresses() -> io::Result<Vec<std::net::Ipv6Addr>> {
  Err(io::Error::new(
    io::ErrorKind::Unsupported,
    "Windows reports no flag shown to tell a temporary IPv6 address from the stable one",
  ))
}

/// Windows: the deprecated flag is not read (the address table's `DadState` /
/// `PreferredLifetime` mapping was not shown on a host with a deprecated address); always
/// `ErrorKind::Unsupported`, and no address is discarded for it.
///
/// # Errors
///
/// Always: see the message.
pub fn deprecated_ipv6_addresses() -> io::Result<Vec<std::net::Ipv6Addr>> {
  Err(io::Error::new(
    io::ErrorKind::Unsupported,
    "the deprecated flag of IPv6 addresses is not read on Windows",
  ))
}

/// Whether `unicast_addr` holds an IPv4 address.
///
/// # Safety
///
/// `unicast_addr.address.lpSockaddr` must point to a readable `SOCKADDR` when `length` is
/// non-zero.
unsafe fn is_ipv4_enabled(unicast_addr: &IpAdapterUnicastAddress) -> bool {
  // SAFETY: the caller guarantees `lpSockaddr` is readable; only its family field is read.
  unsafe {
    if unicast_addr.length != 0 {
      let socket_addr = &unicast_addr.address;
      let sa_family = (*socket_addr.lpSockaddr).sa_family;

      sa_family == AF_INET as u16
    } else {
      false
    }
  }
}

/// Whether `unicast_addr` holds an IPv6 address.
///
/// # Safety
///
/// `unicast_addr.address.lpSockaddr` must point to a readable `SOCKADDR` when `length` is
/// non-zero.
unsafe fn is_ipv6_enabled(unicast_addr: &IpAdapterUnicastAddress) -> bool {
  // SAFETY: the caller guarantees `lpSockaddr` is readable; only its family field is read.
  unsafe {
    if unicast_addr.length != 0 {
      let socket_addr = &unicast_addr.address;
      let sa_family = (*socket_addr.lpSockaddr).sa_family;

      sa_family == AF_INET6 as u16
    } else {
      false
    }
  }
}

#[cfg(test)]
mod tests {
  use std::net::Ipv6Addr;

  use super::*;

  fn convert_ipv6_address(
    ip: Ipv6Addr,
    scope_id: u32,
    flowinfo: u32,
  ) -> SocketAddrV6 {
    // The Windows structure stores IPv6 addresses as network-order bytes.
    // SAFETY: `SOCKADDR_IN6` is integers and unions of integers: all zero is valid.
    let mut socket: SOCKADDR_IN6 = unsafe { mem::zeroed() };
    socket.sin6_family = AF_INET6 as u16;
    socket.sin6_flowinfo = flowinfo;
    // SAFETY: writes to union members of plain bytes and integers.
    unsafe {
      *socket.sin6_addr.u.Byte_mut() = ip.octets();
      *socket.u.sin6_scope_id_mut() = scope_id;
    }

    let adapter = IpAdapterUnicastAddress {
      address: SOCKET_ADDRESS {
        lpSockaddr: (&mut socket as *mut SOCKADDR_IN6).cast(),
        iSockaddrLength: mem::size_of::<SOCKADDR_IN6>() as i32,
      },
      // SAFETY: all enum fields have a valid zero discriminant; unused pointers
      // remain null. The conversion only reads the address field.
      ..unsafe { mem::zeroed() }
    };

    // SAFETY: `lpSockaddr` points to `socket`, a whole `SOCKADDR_IN6` that stays alive
    // throughout the conversion.
    unsafe { v6_socket_from_adapter(&adapter) }
  }

  #[test]
  fn ipv6_loopback_preserves_network_byte_order() {
    let result = convert_ipv6_address(Ipv6Addr::LOCALHOST, 0, 0);

    assert_eq!(*result.ip(), Ipv6Addr::LOCALHOST);
    assert!(result.ip().is_loopback());
    assert_eq!(result.port(), 0);
  }

  #[test]
  fn ipv6_documentation_address_preserves_bytes_scope_and_flowinfo() {
    let ip = Ipv6Addr::new(
      0x2001, 0x0db8, 0x0102, 0x0304, 0x0506, 0x0708, 0x090a, 0x0b0c,
    );
    let result = convert_ipv6_address(ip, 42, 0x1234);

    assert_eq!(*result.ip(), ip);
    assert_eq!(result.port(), 0);
    assert_eq!(result.scope_id(), 42);
    assert_eq!(result.flowinfo(), 0x1234);
  }
}
