//! Keeping a program off the machine's own network.
//!
//! A Mac asks its user before a program may talk to other devices nearby, and
//! answers `EHOSTUNREACH` for one that may not. [`LOCAL_NETWORK`] gives the
//! same answer here.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::addr::HostAddr;

/// `ROSEMARY_LOCAL_NETWORK`: `0` refuses addresses only this machine's own
/// network can reach.
pub const LOCAL_NETWORK: &str = "ROSEMARY_LOCAL_NETWORK";

/// A router is usually the machine's name server too, and a program that asks
/// it directly has to keep finding the hosts it may talk to.
const DNS_PORT: u16 = 53;

/// Whether the program may not talk to `address`.
pub fn refuses(address: SocketAddr) -> bool {
    static REFUSED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    address.port() != DNS_PORT
        && is_local(address.ip())
        && *REFUSED.get_or_init(|| std::env::var(LOCAL_NETWORK).is_ok_and(|v| v.trim() == "0"))
}

/// `EHOSTUNREACH` when the program may not talk to `address`.
pub(super) fn check(address: &HostAddr) -> Result<(), i32> {
    match socket_address(address).is_some_and(refuses) {
        true => Err(libc::EHOSTUNREACH),
        false => Ok(()),
    }
}

/// Private, link-local, shared, multicast and broadcast addresses. Loopback is
/// this machine rather than its network, and stays reachable.
fn is_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_local_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_local_v4(v4),
            None => is_local_v6(v6),
        },
    }
}

fn is_local_v4(address: Ipv4Addr) -> bool {
    let [first, second, ..] = address.octets();
    let shared = first == 100 && (64..128).contains(&second);
    address.is_private()
        || address.is_link_local()
        || address.is_multicast()
        || address.is_broadcast()
        || shared
}

fn is_local_v6(address: Ipv6Addr) -> bool {
    address.is_unique_local() || address.is_unicast_link_local() || address.is_multicast()
}

fn socket_address(address: &HostAddr) -> Option<SocketAddr> {
    let len = address.len() as usize;
    // SAFETY: `HostAddr` holds a whole `sockaddr_storage`, which is aligned for
    // and larger than either address read here.
    unsafe {
        match i32::from((*address.as_ptr()).sa_family) {
            libc::AF_INET if len >= size_of::<libc::sockaddr_in>() => {
                let v4 = &*address.as_ptr().cast::<libc::sockaddr_in>();
                let ip = Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr));
                Some(SocketAddr::from((ip, u16::from_be(v4.sin_port))))
            }
            libc::AF_INET6 if len >= size_of::<libc::sockaddr_in6>() => {
                let v6 = &*address.as_ptr().cast::<libc::sockaddr_in6>();
                let ip = Ipv6Addr::from(v6.sin6_addr.s6_addr);
                Some(SocketAddr::from((ip, u16::from_be(v6.sin6_port))))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_machines_own_network_is_local() {
        for address in [
            "192.168.1.1",
            "10.0.0.5",
            "172.16.3.4",
            "169.254.1.1",
            "100.100.1.1",
            "224.0.0.251",
            "239.255.255.250",
            "255.255.255.255",
            "fe80::1",
            "fd00::1",
            "ff02::fb",
            "::ffff:192.168.1.1",
        ] {
            assert!(is_local(address.parse().unwrap()), "{address}");
        }
        for address in [
            "127.0.0.1",
            "0.0.0.0",
            "128.116.1.1",
            "100.63.0.1",
            "100.128.0.1",
            "172.32.0.1",
            "::1",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_local(address.parse().unwrap()), "{address}");
        }
    }

    #[test]
    fn a_darwin_address_is_read_with_its_port() {
        // `sin_len`, `AF_INET`, port 1900, 239.255.255.250.
        let guest: [u8; 16] = [16, 2, 7, 108, 239, 255, 255, 250, 0, 0, 0, 0, 0, 0, 0, 0];
        // SAFETY: sixteen readable bytes.
        let host = unsafe { super::super::addr::to_host(guest.as_ptr().cast(), 16) }.unwrap();
        assert_eq!(
            socket_address(&host),
            Some("239.255.255.250:1900".parse().unwrap())
        );
    }
}
