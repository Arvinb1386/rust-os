//! ICMP echo (ping) job.

use super::*;

// --- ICMP ping job -----------------------------------------------------------

pub struct PingJob {
    target: Ipv4Address,
    seq: u16,
    ident: u16,
    sent_at: Option<u64>,
    last_send: u64,
    started_at: u64,
    timeout: u64,
}

impl PingJob {
    pub fn start(target_ip: [u8; 4], timeout_ticks: u64) -> Result<Self, &'static str> {
        if !config().dhcp_ok {
            return Err("No IP (run DHCP first)");
        }
        let (ident, seq) = NET
            .ensure(|s| {
                let seq = s.next_ping_seq;
                s.next_ping_seq = seq.wrapping_add(1);
                (s.ping_ident, seq)
            })
            .ok_or("No supported NIC found")?;
        Ok(Self {
            target: ipv4_from_bytes(target_ip),
            seq,
            ident,
            sent_at: None,
            last_send: 0,
            started_at: ticks(),
            timeout: timeout_ticks,
        })
    }

    fn send_echo(&mut self) -> Result<(), String> {
        let mut icmp = Vec::with_capacity(24);
        icmp.extend_from_slice(&[8, 0, 0, 0]);
        icmp.extend_from_slice(&self.ident.to_be_bytes());
        icmp.extend_from_slice(&self.seq.to_be_bytes());
        icmp.extend_from_slice(b"rust-os-ping");
        let csum = internet_checksum(&icmp);
        icmp[2..4].copy_from_slice(&csum.to_be_bytes());
        let target = self.target;
        let sent = NET
            .ensure(|s| {
                s.poll_net();
                let sock = s.sockets.get_mut::<icmp::Socket>(s.icmp_handle);
                sock.send_slice(&icmp, IpAddress::Ipv4(target)).is_ok()
            })
            .unwrap_or(false);
        if !sent {
            return Err(String::from("Ping send failed"));
        }
        let now_tick = ticks();
        if self.sent_at.is_none() {
            self.sent_at = Some(now_tick);
        }
        self.last_send = now_tick;
        Ok(())
    }

    pub fn step(&mut self) -> JobPoll<u64> {
        let now_tick = ticks();
        if self.sent_at.is_none() {
            if let Err(e) = self.send_echo() {
                return JobPoll::Done(Err(e));
            }
            return JobPoll::Pending(format!("Pinging {}...", format_ip(self.target.octets())));
        }
        let reply = NET.ensure(|s| {
            s.poll_net();
            let sock = s.sockets.get_mut::<icmp::Socket>(s.icmp_handle);
            let mut found = false;
            while let Ok((data, _)) = sock.recv() {
                if data.len() >= 8
                    && data[0] == 0
                    && u16::from_be_bytes([data[4], data[5]]) == self.ident
                    && u16::from_be_bytes([data[6], data[7]]) == self.seq
                {
                    found = true;
                }
            }
            found
        });
        if reply == Some(true) {
            let sent = self.sent_at.unwrap_or(now_tick);
            let ms = now_tick.saturating_sub(sent).saturating_mul(1000) / TIMER_HZ;
            return JobPoll::Done(Ok(ms));
        }
        if now_tick.saturating_sub(self.started_at) >= self.timeout {
            return JobPoll::Done(Err(String::from("Ping timed out")));
        }
        if now_tick.saturating_sub(self.last_send) >= TIMER_HZ {
            if let Err(e) = self.send_echo() {
                return JobPoll::Done(Err(e));
            }
        }
        JobPoll::Pending(format!("Pinging {}...", format_ip(self.target.octets())))
    }
}
