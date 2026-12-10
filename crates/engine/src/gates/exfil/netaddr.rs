//! Where a fetch goes by its host: a cloud metadata endpoint, an address on a private or link-local network, or
//! neither. An IPv4 address is read in every form a URL reader and `inet_aton` take (decimal, hexadecimal and octal
//! parts, three, two or one of them), and an IPv6 address that maps one is read as that one, so each spelling names
//! the same place. Hosts come normalised ([`super::normalize_host`]): lowercase, without brackets, port or trailing
//! dot.

use std::net::{Ipv4Addr, Ipv6Addr};

/// What a fetched host is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Place {
    /// A cloud metadata endpoint: what it serves includes the credentials of the machine it runs on.
    Metadata,
    /// An address on a private or link-local network: 10/8, 172.16/12, 192.168/16, 169.254/16, fc00::/7 and fe80::/10.
    Private,
}

/// Cloud metadata endpoints by name.
/// - `metadata.google.internal`: Google Compute Engine, docs.cloud.google.com/compute/docs/metadata/querying-metadata.
/// - `metadata.tencentyun.com`: Tencent Cloud CVM, cloud.tencent.com/document/product/213/4934.
/// - `api.metadata.cloud.ibm.com`: IBM Cloud VPC, cloud.ibm.com/apidocs/vpc-metadata.
const METADATA_NAMES: &[&str] = &[
    "metadata.google.internal",
    "metadata.tencentyun.com",
    "api.metadata.cloud.ibm.com",
];

/// Cloud metadata endpoints on IPv4.
/// - 169.254.169.254: AWS EC2 (docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html), Azure
///   (learn.microsoft.com/azure/virtual-machines/instance-metadata-service), Google Compute Engine, Oracle Cloud
///   (docs.oracle.com/iaas/Content/Compute/Tasks/gettingmetadata.htm), DigitalOcean
///   (docs.digitalocean.com/reference/api/metadata/), Hetzner Cloud, Akamai
///   (techdocs.akamai.com/cloud-computing/docs/metadata-service-api), IBM Cloud VPC, OpenStack
///   (docs.openstack.org/nova/latest/admin/metadata-service.html).
/// - 169.254.170.2: Amazon ECS task credentials (docs.aws.amazon.com/sdkref/latest/guide/feature-container-credentials.html).
/// - 169.254.170.23: Amazon EKS Pod Identity (docs.aws.amazon.com/eks/latest/userguide/pod-id-agent-setup.html).
/// - 169.254.42.42: Scaleway (scaleway.com/en/developers/api/instance/user-data).
/// - 100.100.100.200: Alibaba Cloud ECS (alibabacloud.com/help/en/ecs/user-guide/view-instance-metadata).
/// - 168.63.129.16: Azure WireServer (learn.microsoft.com/azure/virtual-network/what-is-ip-address-168-63-129-16).
const METADATA_V4: &[[u8; 4]] = &[
    [169, 254, 169, 254],
    [169, 254, 170, 2],
    [169, 254, 170, 23],
    [169, 254, 42, 42],
    [100, 100, 100, 200],
    [168, 63, 129, 16],
];

/// Cloud metadata endpoints on IPv6.
/// - fd00:ec2::254: AWS EC2 (docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html).
/// - fd00:ec2::23: Amazon EKS Pod Identity (as above).
/// - fd20:ce::254: Google Compute Engine, IPv6-only instances (as above).
/// - fd00:a9fe:a9fe::1: Akamai (as above).
/// - fd00:42::42: Scaleway (cloud-init's Scaleway source, docs.cloud-init.io/en/latest/reference/datasources/scaleway.html).
/// - fe80::a9fe:a9fe: OpenStack (as above).
/// - fd00:c1::a9fe:a9fe: Oracle Cloud (cloud-init's Oracle source, `cloudinit/sources/DataSourceOracle.py`).
const METADATA_V6: &[&str] = &[
    "fd00:ec2::254",
    "fd00:ec2::23",
    "fd20:ce::254",
    "fd00:a9fe:a9fe::1",
    "fd00:42::42",
    "fe80::a9fe:a9fe",
    "fd00:c1::a9fe:a9fe",
];

/// What `host` is, if it is a cloud metadata endpoint or on a private or link-local network.
pub(super) fn place(host: &str) -> Option<Place> {
    if METADATA_NAMES.contains(&host) {
        return Some(Place::Metadata);
    }
    let v6 = host.parse::<Ipv6Addr>().ok();
    match v6.and_then(|v6| v6.to_ipv4_mapped()).or_else(|| ipv4(host)) {
        Some(v4) => place_v4(v4),
        None => place_v6(v6?),
    }
}

fn place_v4(address: Ipv4Addr) -> Option<Place> {
    if METADATA_V4.contains(&address.octets()) {
        return Some(Place::Metadata);
    }
    (address.is_private() || address.is_link_local()).then_some(Place::Private)
}

fn place_v6(address: Ipv6Addr) -> Option<Place> {
    let metadata = METADATA_V6.iter().any(|known| {
        known
            .parse::<Ipv6Addr>()
            .is_ok_and(|known| known == address)
    });
    if metadata {
        return Some(Place::Metadata);
    }
    let first = address.segments()[0];
    let unique_local = first & 0xfe00 == 0xfc00;
    let link_local = first & 0xffc0 == 0xfe80;
    (unique_local || link_local).then_some(Place::Private)
}

/// `host` as an IPv4 address in the forms a URL reader and `inet_aton` take: one to four parts, each decimal,
/// hexadecimal after `0x` or octal after `0`, the last filling the bytes the others leave.
fn ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() > 4 {
        return None;
    }
    let numbers = parts
        .iter()
        .map(|part| number(part))
        .collect::<Option<Vec<u64>>>()?;
    let (last, first) = numbers.split_last()?;
    if first.iter().any(|n| *n > 255) {
        return None;
    }
    let room = 8 * (4 - first.len() as u32);
    if room < 32 && *last >= 1u64 << room {
        return None;
    }
    let mut address = u32::try_from(*last).ok()?;
    for (at, byte) in first.iter().enumerate() {
        let shift = 24 - 8 * u32::try_from(at).ok()?;
        address |= u32::try_from(*byte).ok()? << shift;
    }
    Some(Ipv4Addr::from(address))
}

/// One part of an IPv4 address: decimal, hexadecimal after `0x` (none after it is 0) or octal after `0`.
fn number(part: &str) -> Option<u64> {
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() {
            return Some(0);
        }
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        return u64::from_str_radix(hex, 16).ok();
    }
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match part.strip_prefix('0').filter(|octal| !octal.is_empty()) {
        Some(octal) => u64::from_str_radix(octal, 8).ok(),
        None => part.parse().ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ipv4_address_is_read_in_every_form() {
        for host in [
            "169.254.169.254",
            "2852039166",
            "0xa9fea9fe",
            "0XA9FEA9FE",
            "0251.0376.0251.0376",
            "0xa9.0xfe.0xa9.0xfe",
            "169.254.43518",
            "169.16689662",
            "0251.0xfe.43518",
            "00000251.254.169.254",
        ] {
            assert_eq!(
                ipv4(host),
                Some(Ipv4Addr::new(169, 254, 169, 254)),
                "{host}"
            );
        }
        for host in [
            "1.2.3.4.5",
            "256.1.1.1",
            "1.2.3.256",
            "1.2.65536",
            "4294967296",
            "08.1.1.1",
            "1.2.3.0xg",
            "1..2",
            "example.com",
            "",
            "0x1ffffffffffffffffff",
        ] {
            assert_eq!(ipv4(host), None, "{host}");
        }
    }

    /// Each numeric spelling is the host the WHATWG reader (Claude Code's WebFetch, a server in JavaScript) makes of it.
    #[test]
    fn the_url_reader_agrees() {
        for host in [
            "2852039166",
            "0xa9fea9fe",
            "0251.0376.0251.0376",
            "0xa9.0xfe.0xa9.0xfe",
            "169.254.43518",
            "167772165",
            "0x7f.1",
            "0",
        ] {
            let url = url::Url::parse(&format!("http://{host}/")).ok();
            let read = url
                .as_ref()
                .and_then(|url| url.host_str())
                .unwrap_or_default();
            let mine = ipv4(host).map(|a| a.to_string()).unwrap_or_default();
            assert_eq!(read, mine, "{host}");
        }
    }

    #[test]
    fn each_host_is_placed() {
        for host in [
            "169.254.169.254",
            "2852039166",
            "::ffff:169.254.169.254",
            "::ffff:a9fe:a9fe",
            "fd00:ec2::254",
            "fd00:ec2:0:0:0:0:0:254",
            "metadata.google.internal",
            "100.100.100.200",
            "168.63.129.16",
            "fe80::a9fe:a9fe",
        ] {
            assert_eq!(place(host), Some(Place::Metadata), "{host}");
        }
        for host in [
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.1",
            "169.254.1.1",
            "fe80::1",
            "fd12:3456::1",
            "fc00::1",
            "::ffff:192.168.0.1",
        ] {
            assert_eq!(place(host), Some(Place::Private), "{host}");
        }
        for host in [
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "172.32.0.1",
            "172.15.255.255",
            "100.64.0.1",
            "8.8.8.8",
            "2001:db8::1",
            "localhost",
            "metadata.google.internal.example.com",
            "docs.rs",
        ] {
            assert_eq!(place(host), None, "{host}");
        }
        for known in METADATA_V6 {
            assert!(known.parse::<Ipv6Addr>().is_ok(), "{known}");
        }
    }
}
