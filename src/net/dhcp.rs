//! DHCP lease job.

use super::*;
use super::net_ensure;

// --- DHCP job ----------------------------------------------------------------

pub struct DhcpJob {
    started_at: u64,
    timeout: u64,
}

impl DhcpJob {
    pub fn start(timeout_ticks: u64) -> Result<Self, &'static str> {
        if !nic::info().present {
            return Err("No supported NIC found");
        }
        if net_ensure(|s| s.poll_net()).is_none() {
            return Err("No supported NIC found");
        }
        Ok(Self {
            started_at: ticks(),
            timeout: timeout_ticks,
        })
    }

    pub fn step(&mut self) -> JobPoll<NetConfig> {
        let _ = net_ensure(|s| s.poll_net());
        let cfg = config();
        if cfg.dhcp_ok {
            return JobPoll::Done(Ok(cfg));
        }
        if ticks().saturating_sub(self.started_at) >= self.timeout {
            return JobPoll::Done(Err(String::from("DHCP timeout")));
        }
        JobPoll::Pending(String::from("DHCP: waiting for lease..."))
    }
}
