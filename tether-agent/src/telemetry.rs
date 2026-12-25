use tether_core::SystemTelemetry;
use std::collections::BTreeSet;
use std::net::IpAddr;
use sysinfo::{Disks, Networks, System};

pub struct TelemetryCollector {
    sys: Option<System>,
    disks: Option<Disks>,
    networks: Option<Networks>,
    os_version: String,
}

impl TelemetryCollector {
    pub fn new() -> Self {
        let mut sys = System::new().ok();
        if let Some(ref mut s) = sys {
            s.refresh_cpu_usage();
            s.refresh_memory();
        }
        let disks = Disks::new_with_refreshed_list().ok();
        let networks = Networks::new_with_refreshed_list().ok();
        let os_version = System::long_os_version()
            .ok()
            .or_else(|| System::name().ok())
            .unwrap_or_else(|| std::env::consts::OS.to_string());
        Self {
            sys,
            disks,
            networks,
            os_version,
        }
    }

    pub fn sample(&mut self) -> SystemTelemetry {
        let (cpu_percent, mem_total_bytes, mem_used_bytes) = if let Some(ref mut s) = self.sys {
            s.refresh_cpu_usage();
            s.refresh_memory();
            let total = s.total_memory();
            (
                s.global_cpu_usage().clamp(0.0, 100.0),
                total,
                s.used_memory().min(total),
            )
        } else {
            (0.0, 0, 0)
        };

        // Deduplicate disk mount points / devices when summing total & used bytes.
        let mut seen_mounts = BTreeSet::new();
        let mut disk_total_bytes: u64 = 0;
        let mut disk_used_bytes: u64 = 0;
        if let Some(ref mut disks) = self.disks {
            disks.refresh(true);
            for d in disks.iter() {
                let total = d.total_space();
                if total == 0 {
                    continue;
                }
                let mount_key = d.mount_point().to_string_lossy().into_owned();
                if !seen_mounts.insert(mount_key) {
                    continue;
                }
                let avail = d.available_space().min(total);
                disk_total_bytes = disk_total_bytes.saturating_add(total);
                disk_used_bytes = disk_used_bytes.saturating_add(total.saturating_sub(avail));
            }
        }

        let mut ips = BTreeSet::new();
        if let Some(ref mut networks) = self.networks {
            networks.refresh(true);
            for (_iface, data) in networks.iter() {
                for ipnet in data.ip_networks() {
                    if let IpAddr::V4(v4) = ipnet.addr {
                        if !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified() {
                            ips.insert(v4.to_string());
                        }
                    }
                }
            }
        }

        SystemTelemetry {
            cpu_percent: (cpu_percent * 10.0).round() / 10.0,
            mem_used_bytes,
            mem_total_bytes,
            disk_used_bytes,
            disk_total_bytes,
            system_uptime_secs: System::uptime().unwrap_or(0),
            local_ips: ips.into_iter().take(6).collect(),
            os_version: self.os_version.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_valid_host_telemetry() {
        let mut collector = TelemetryCollector::new();
        let t = collector.sample();
        assert!(t.mem_total_bytes > 0, "Expected non-zero total RAM");
        assert!(t.mem_used_bytes <= t.mem_total_bytes);
        assert!((0.0..=100.0).contains(&t.cpu_percent));
        assert!(!t.os_version.is_empty());
    }
}
