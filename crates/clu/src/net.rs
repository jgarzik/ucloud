use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Command;

use anyhow::Result;
use ipnet::Ipv4Net;
use rand::RngExt;
use ucloud_core::{cidrs_overlap, NetworkConfig};

use crate::context::config_root;
use crate::vault::LocalOrgRoot;

/// Active IPv4 kernel route observed on the local workstation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRoute {
    pub net: Ipv4Net,
    pub iface: String,
}

/// Overlap between a desired cluster WireGuard route and an active host route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteConflict {
    pub requested: Ipv4Net,
    pub existing: Ipv4Net,
    pub iface: String,
}

impl RouteConflict {
    /// Returns `true` when the conflicting interface is another Ulti-cloud
    /// WireGuard tunnel (`uc-*`).
    pub fn is_ucloud_interface(&self) -> bool {
        self.iface.starts_with("uc-") || self.iface == "ucloud0"
    }
}

/// Allocates a fresh random `10.<64..=254>.0.0/16` supernet (`/20` WG, `/20`
/// Services, `/17` Pods) that avoids every locally initialized org, enrolled
/// context, and equal-or-more-specific workstation IPv4 route.
///
/// Broad summary routes (such as OpenVPN `0.0.0.0/1`, `128.0.0.0/1`, or
/// corporate `10.0.0.0/8`) are ignored because the cluster's `/20` and `/17`
/// routes win via longest-prefix match.
pub fn allocate_auto_network() -> Result<NetworkConfig> {
    let mut avoid = collect_local_org_cidrs();
    for route in read_host_ipv4_routes() {
        if route.net.prefix_len() >= 16 {
            avoid.push(route.net);
        }
    }
    let seed: u64 = rand::rng().random();
    Ok(NetworkConfig::allocate_non_overlapping(&avoid, seed)?)
}

/// Collects all IPv4 CIDRs currently used by local Org Roots
/// (`<config_root>/roots/*.root.json`) and enrolled WireGuard configs
/// (`<config_root>/contexts/<org>/uc-*.conf` & `wg.json`).
pub fn collect_local_org_cidrs() -> Vec<Ipv4Net> {
    let Ok(root) = config_root() else {
        return Vec::new();
    };
    collect_local_org_cidrs_in(&root)
}

pub fn collect_local_org_cidrs_in(root: &Path) -> Vec<Ipv4Net> {
    let mut out = Vec::new();

    let roots_dir = root.join("roots");
    if let Ok(entries) = std::fs::read_dir(&roots_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = std::fs::read_to_string(&p) {
                if let Ok(rec) = serde_json::from_str::<LocalOrgRoot>(&raw) {
                    out.extend(rec.config.network.cidrs());
                }
            }
        }
    }

    let ctx_dir = root.join("contexts");
    if let Ok(entries) = std::fs::read_dir(&ctx_dir) {
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            if let Ok(files) = std::fs::read_dir(&dir) {
                for f in files.flatten() {
                    let fp = f.path();
                    if fp.extension().and_then(|s| s.to_str()) == Some("conf")
                    {
                        if let Ok(conf) = std::fs::read_to_string(&fp) {
                            out.extend(parse_wg_allowed_ips(&conf));
                        }
                    }
                }
            }
        }
    }

    out
}

/// Extracts IPv4 CIDRs from `AllowedIPs = ...` lines in a `wg-quick` config.
pub fn parse_wg_allowed_ips(conf: &str) -> Vec<Ipv4Net> {
    let mut nets = Vec::new();
    for line in conf.lines() {
        let trimmed = line.trim();
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("AllowedIPs") {
            continue;
        }
        for tok in val.split(',') {
            if let Ok(net) = tok.trim().parse::<Ipv4Net>() {
                if net.prefix_len() > 0 && net.prefix_len() < 32 {
                    nets.push(net.trunc());
                }
            }
        }
    }
    nets
}

/// Reads active non-default IPv4 routes from the local host routing table.
pub fn read_host_ipv4_routes() -> Vec<HostRoute> {
    if let Ok(raw) = std::fs::read_to_string("/proc/net/route") {
        return parse_proc_net_route(&raw);
    }
    if let Ok(out) = Command::new("ip").args(["-4", "route", "show"]).output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            return parse_ip_route_output(&text);
        }
    }
    Vec::new()
}

/// Parses Linux `/proc/net/route` into non-default, active (`RTF_UP`) IPv4 routes.
pub fn parse_proc_net_route(contents: &str) -> Vec<HostRoute> {
    const RTF_UP: u32 = 0x0001;
    let mut routes = Vec::new();
    for line in contents.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0];
        let Ok(dest_raw) = u32::from_str_radix(cols[1], 16) else {
            continue;
        };
        let Ok(flags) = u32::from_str_radix(cols[3], 16) else {
            continue;
        };
        let Ok(mask_raw) = u32::from_str_radix(cols[7], 16) else {
            continue;
        };
        if (flags & RTF_UP) == 0 {
            continue;
        }
        let mask_be = u32::from_be_bytes(mask_raw.to_ne_bytes());
        if mask_be == 0 || mask_be.count_ones() != mask_be.leading_ones() {
            // Skip default route (0.0.0.0/0) and non-contiguous masks.
            continue;
        }
        let Ok(prefix) = u8::try_from(mask_be.leading_ones()) else {
            continue;
        };
        let addr = Ipv4Addr::from(dest_raw.to_ne_bytes());
        if let Ok(net) = Ipv4Net::new(addr, prefix) {
            routes.push(HostRoute {
                net: net.trunc(),
                iface: iface.to_string(),
            });
        }
    }
    routes
}

/// Parses `ip -4 route show` output as a fallback when `/proc/net/route` is
/// unavailable.
pub fn parse_ip_route_output(output: &str) -> Vec<HostRoute> {
    let mut routes = Vec::new();
    for line in output.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 3 || toks[0] == "default" {
            continue;
        }
        let net = if toks[0].contains('/') {
            toks[0].parse::<Ipv4Net>().ok()
        } else {
            toks[0]
                .parse::<Ipv4Addr>()
                .ok()
                .and_then(|ip| Ipv4Net::new(ip, 32).ok())
        };
        let Some(net) = net else {
            continue;
        };
        if net.prefix_len() == 0 {
            continue;
        }
        let dev_idx = toks.iter().position(|&t| t == "dev");
        let Some(iface) = dev_idx.and_then(|i| toks.get(i + 1)) else {
            continue;
        };
        routes.push(HostRoute {
            net: net.trunc(),
            iface: (*iface).to_string(),
        });
    }
    routes
}

/// Checks whether any requested WireGuard route overlaps an equal or
/// more-specific active route on a *different* host interface
/// (`iface != own_iface`).
///
/// Strictly broader host routes (such as OpenVPN `0.0.0.0/1`, `128.0.0.0/1`,
/// or a corporate `10.0.0.0/8` summary route) are not flagged because the
/// requested cluster route wins via longest-prefix match.
pub fn find_route_conflicts(
    requested: &[Ipv4Net],
    own_iface: &str,
    host_routes: &[HostRoute],
) -> Vec<RouteConflict> {
    let mut conflicts = Vec::new();
    for &req in requested {
        for hr in host_routes {
            if hr.iface == own_iface {
                continue;
            }
            if hr.net.prefix_len() < req.prefix_len() {
                continue;
            }
            if cidrs_overlap(req, hr.net) {
                conflicts.push(RouteConflict {
                    requested: req,
                    existing: hr.net,
                    iface: hr.iface.clone(),
                });
            }
        }
    }
    conflicts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_route_and_skips_default_and_down() {
        // Little-endian hex representation for x86_64/aarch64 Linux:
        // 10.90.0.0   -> 00005A0A, /16 -> 0000FFFF
        // 192.168.1.0 -> 0001A8C0, /24 -> 00FFFFFF
        let sample = if cfg!(target_endian = "little") {
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
             eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
             eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n\
             uc-home\t00005A0A\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
             down0\t0000640A\t00000000\t0000\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
        } else {
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
             eth0\t00000000\tC0A80101\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
             eth0\tC0A80100\t00000000\t0001\t0\t0\t100\tFFFFFF00\t0\t0\t0\n\
             uc-home\t0A5A0000\t00000000\t0001\t0\t0\t0\tFFFF0000\t0\t0\t0\n\
             down0\t0A640000\t00000000\t0000\t0\t0\t0\tFFFF0000\t0\t0\t0\n"
        };

        let routes = parse_proc_net_route(sample);
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].iface, "eth0");
        assert_eq!(routes[0].net.to_string(), "192.168.1.0/24");
        assert_eq!(routes[1].iface, "uc-home");
        assert_eq!(routes[1].net.to_string(), "10.90.0.0/16");
    }

    #[test]
    fn detects_conflicts_on_other_interfaces_but_ignores_own() {
        let host_routes = vec![
            HostRoute {
                net: "10.90.0.0/20".parse().unwrap(),
                iface: "uc-home".to_string(),
            },
            HostRoute {
                net: "10.143.0.0/20".parse().unwrap(),
                iface: "uc-work".to_string(),
            },
        ];
        let req = vec!["10.90.0.0/16".parse().unwrap()];
        let c_work = find_route_conflicts(&req, "uc-work", &host_routes);
        assert_eq!(c_work.len(), 1);
        assert_eq!(c_work[0].iface, "uc-home");
        assert!(c_work[0].is_ucloud_interface());

        let c_self = find_route_conflicts(&req, "uc-home", &host_routes);
        assert_eq!(c_self, Vec::new());

        // Broad VPN summary routes (0.0.0.0/1, 128.0.0.0/1, 10.0.0.0/8) must
        // NOT block more-specific cluster /20 or /17 routes.
        let broad_vpn = vec![
            HostRoute {
                net: "0.0.0.0/1".parse().unwrap(),
                iface: "tun0".to_string(),
            },
            HostRoute {
                net: "128.0.0.0/1".parse().unwrap(),
                iface: "tun0".to_string(),
            },
            HostRoute {
                net: "10.0.0.0/8".parse().unwrap(),
                iface: "corp0".to_string(),
            },
        ];
        let cluster_req = vec![
            "10.143.0.0/20".parse().unwrap(),
            "10.143.128.0/17".parse().unwrap(),
        ];
        assert_eq!(
            find_route_conflicts(&cluster_req, "uc-work", &broad_vpn),
            Vec::new()
        );
    }

    #[test]
    fn parses_wg_allowed_ips_from_conf() {
        let conf = "[Interface]\nAddress = 10.143.0.2/20\n\n[Peer]\n\
                    AllowedIPs = 10.143.0.0/20, 10.143.16.0/20, 10.143.128.0/17\n\
                    [Peer]\nAllowedIPs = 10.143.0.3/32\n";
        let nets = parse_wg_allowed_ips(conf);
        assert_eq!(nets.len(), 3);
        assert_eq!(nets[0].to_string(), "10.143.0.0/20");
        assert_eq!(nets[1].to_string(), "10.143.16.0/20");
        assert_eq!(nets[2].to_string(), "10.143.128.0/17");
    }
}
