//! Abuse handling on the host: quarantine and release, the `GET /v1/abuse` report, and the sweep
//! that quarantines a machine whose limits' drops pass a threshold. The limits themselves are
//! nftables rules (`net::Limits`); this is what reads and acts on their counters.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;

use super::{Host, MachineMeta, Result, VmdError, now_ms, write_json};
use crate::net::{self, Slot};

/// How often the abuse sweep reads every slot's counters (only with a quarantine threshold set).
pub const ABUSE_SWEEP: Duration = Duration::from_secs(10);
/// Label a quarantined machine carries: why, and who or what cut it off.
pub const QUARANTINE_LABEL: &str = "cmux.vmd/quarantined";

/// Time between mining samples (`Config::flag_mining`).
pub const MINING_SAMPLE: Duration = Duration::from_secs(60);
/// Share of a machine's vCPUs, in percent, a sample must reach to count as busy.
const BUSY_PERCENT: u128 = 90;
/// Busy samples in a row, with a pool-port connection, before a machine is flagged.
const BUSY_SAMPLES: u32 = 10;
/// The kernel's clock tick rate (USER_HZ), 100 on every Linux build cmux-vmd runs on.
const TICKS_PER_SEC: u128 = 100;

/// Machines flagged as mining now, by id, with when the flag appeared and why. Report only.
static MINING: Mutex<Vec<(String, u64, String)>> = Mutex::new(Vec::new());

/// One machine between mining samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Track {
    slot: u16,
    cpu_ticks: u64,
    busy_run: u32,
}

/// Mining-flag state between samples: pure, so tests drive it with made-up readings.
#[derive(Debug, Default)]
struct Mining {
    tracks: HashMap<String, Track>,
    flags: HashMap<String, (u64, String)>,
}

/// One running machine's reading: slot, vCPUs, Firecracker CPU ticks, pool-port connections.
type Reading = (u16, u8, u64, u64);

impl Mining {
    /// Take one sample `elapsed` after the last. A machine is flagged once its CPU has held
    /// [`BUSY_PERCENT`] of its vCPUs for [`BUSY_SAMPLES`] samples and it has opened a pool-port
    /// connection since its chain was built; the flag clears on the first quiet sample. Returns
    /// the ids newly flagged.
    fn sample(
        &mut self,
        readings: &HashMap<String, Reading>,
        elapsed: Duration,
        now_ms: u64,
    ) -> Vec<String> {
        self.tracks.retain(|id, _| readings.contains_key(id));
        self.flags.retain(|id, _| readings.contains_key(id));
        let mut new = Vec::new();
        for (id, &(slot, vcpus, cpu_ticks, pool)) in readings {
            let prev = self.tracks.get(id).copied().filter(|t| t.slot == slot);
            // A drop means Firecracker restarted (a resume from disk): count from zero.
            let used = prev.map_or(0, |t| cpu_ticks.checked_sub(t.cpu_ticks).unwrap_or(cpu_ticks));
            let capacity = TICKS_PER_SEC
                .saturating_mul(elapsed.as_millis())
                .saturating_mul(u128::from(vcpus.max(1)))
                / 1000;
            let busy = prev.is_some()
                && capacity > 0
                && u128::from(used).saturating_mul(100) >= capacity.saturating_mul(BUSY_PERCENT);
            let busy_run = if busy { prev.map_or(0, |t| t.busy_run).saturating_add(1) } else { 0 };
            self.tracks.insert(id.clone(), Track { slot, cpu_ticks, busy_run });
            if busy_run == 0 {
                self.flags.remove(id);
            } else if busy_run >= BUSY_SAMPLES && pool > 0 && !self.flags.contains_key(id) {
                let why = format!(
                    "CPU at {BUSY_PERCENT}%+ of {vcpus} vCPUs for {busy_run} samples; {pool} pool-port connections"
                );
                self.flags.insert(id.clone(), (now_ms, why));
                new.push(id.clone());
            }
        }
        new
    }
}

/// Start the mining sampler when `Config::flag_mining` is on.
pub(super) fn spawn_mining(host: &Arc<Host>) {
    if !host.cfg.flag_mining {
        return;
    }
    let weak = Arc::downgrade(host);
    host.scope.spawn_until_cancelled("mining-flag", async move {
        let mut tick = tokio::time::interval(MINING_SAMPLE);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut state = Mining::default();
        let mut last = Instant::now();
        loop {
            tick.tick().await;
            let Some(host) = weak.upgrade() else { return };
            let elapsed = last.elapsed();
            last = Instant::now();
            host.mining_sample(&mut state, elapsed).await;
        }
    });
}

/// User plus system CPU time of `pid`, in clock ticks, from `/proc/<pid>/stat`. Only ever
/// called with a Firecracker pid this daemon started and holds (`MachineMeta::pid`).
fn proc_cpu_ticks(pid: u32) -> Option<u64> {
    parse_stat(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

fn parse_stat(stat: &str) -> Option<u64> {
    // The command name (field 2) may hold spaces and parentheses: split after its last ')'.
    let (_, rest) = stat.rsplit_once(')')?;
    // utime and stime are fields 14 and 15; `rest` starts at field 3.
    let mut fields = rest.split_whitespace().skip(11);
    let utime: u64 = fields.next()?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    utime.checked_add(stime)
}

/// Start the sweep when a quarantine threshold is set.
pub(super) fn spawn_sweep(host: &Arc<Host>) {
    if host.cfg.quarantine_smtp > 0 || host.cfg.quarantine_rate > 0 {
        let weak = Arc::downgrade(host);
        host.scope.spawn_until_cancelled("abuse-sweep", async move {
            let mut tick = tokio::time::interval(ABUSE_SWEEP);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut last = HashMap::new();
            loop {
                tick.tick().await;
                let Some(host) = weak.upgrade() else { return };
                host.abuse_sweep(&mut last).await;
            }
        });
    }
}

impl Host {
    /// One mining sample of every running machine; new flags are logged.
    async fn mining_sample(&self, state: &mut Mining, elapsed: Duration) {
        let counts = match net::abuse_counters().await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("cmux-vmd: mining sample could not read counters: {e:#}");
                return;
            }
        };
        let readings: HashMap<String, Reading> = self
            .list()
            .into_iter()
            .filter(|m| m.state == super::RunState::Running && m.pid != 0)
            .filter_map(|m| {
                let ticks = proc_cpu_ticks(m.pid)?;
                let pool = counts.get(&m.slot).map_or(0, |c| c.pool_packets);
                Some((m.id, (m.slot, m.vcpus, ticks, pool)))
            })
            .collect();
        for id in state.sample(&readings, elapsed, now_ms()) {
            if let Some((_, why)) = state.flags.get(&id) {
                eprintln!("cmux-vmd: mining flag on {id}: {why}");
            }
        }
        let mut flags: Vec<_> =
            state.flags.iter().map(|(id, (at, why))| (id.clone(), *at, why.clone())).collect();
        flags.sort();
        *MINING.lock().unwrap_or_else(|p| p.into_inner()) = flags;
    }

    /// Cut a machine off the network (every packet to or from it dropped, established flows
    /// too) and label it with `reason`. It keeps running, so its disk and processes can be read
    /// for an abuse report. Survives a daemon restart; [`Host::release`] undoes it.
    pub async fn quarantine(&self, id: &str, reason: &str) -> Result<MachineMeta> {
        let reason = reason.trim();
        if reason.is_empty() || reason.len() > 200 {
            return Err(VmdError::InvalidInput(
                "a quarantine needs a reason of 1-200 bytes".into(),
            ));
        }
        let lock = self.machine_lock(id);
        let _g = lock.lock().await;
        let m = self.machine(id)?;
        net::quarantine(&Slot { n: m.slot }).await?;
        self.set_label(id, Some(format!("{reason} (at {})", now_ms()))).await
    }

    /// Put a quarantined machine back on its own egress policy.
    pub async fn release(&self, id: &str) -> Result<MachineMeta> {
        let lock = self.machine_lock(id);
        let _g = lock.lock().await;
        let m = self.machine(id)?;
        net::release(&Slot { n: m.slot }).await?;
        self.set_label(id, None).await
    }

    async fn set_label(&self, id: &str, quarantined: Option<String>) -> Result<MachineMeta> {
        let meta = {
            let mut st = self.lock_state();
            let m = st.machines.get_mut(id).ok_or(VmdError::MachineNotFound)?;
            match quarantined {
                Some(v) => m.labels.insert(QUARANTINE_LABEL.to_owned(), v),
                None => m.labels.remove(QUARANTINE_LABEL),
            };
            m.clone()
        };
        write_json(&self.machine_dir(id).join("meta.json"), &meta).await?;
        Ok(meta)
    }

    /// Each machine's abuse counters, egress address and quarantine: what an abuse report is
    /// matched against (`GET /v1/abuse`).
    pub async fn abuse(&self) -> Result<serde_json::Value> {
        let counts = net::abuse_counters().await?;
        let limits = net::limits();
        let mining = MINING.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let machines: Vec<serde_json::Value> = self
            .list()
            .into_iter()
            .map(|m| {
                let slot = Slot { n: m.slot };
                json!({
                    "id": m.id,
                    "name": m.name,
                    "slot": m.slot,
                    "egress": m.egress,
                    "egress_ip": limits.egress_ip(&slot).map(|ip| ip.to_string()),
                    "quarantined": m.labels.get(QUARANTINE_LABEL),
                    "dropped": counts.get(&m.slot).copied().unwrap_or_default(),
                    "mining": mining.iter().find(|(id, _, _)| *id == m.id)
                        .map(|(_, at, why)| json!({"since_ms": at, "detail": why})),
                })
            })
            .collect();
        Ok(json!({
            "limits": {
                "block_smtp": limits.block_smtp,
                "new_conns_per_sec": limits.new_conns_per_sec,
                "egress_mbit": limits.egress_mbit,
                "egress_pool": limits.egress_pool.iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
                "quarantine_smtp": self.cfg.quarantine_smtp,
                "quarantine_rate": self.cfg.quarantine_rate,
                "flag_mining": self.cfg.flag_mining,
            },
            "machines": machines,
        }))
    }

    /// One abuse sweep: quarantine machines whose drops since the last sweep reach a threshold.
    /// `last` holds each slot's counts from the previous sweep. Returns who it quarantined.
    pub async fn abuse_sweep(&self, last: &mut HashMap<u16, net::AbuseCounts>) -> Vec<String> {
        let counts = match net::abuse_counters().await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("cmux-vmd: abuse sweep could not read counters: {e:#}");
                return Vec::new();
            }
        };
        let machines = self.list();
        let mut cut = Vec::new();
        for m in machines.iter().filter(|m| !m.labels.contains_key(QUARANTINE_LABEL)) {
            let now = counts.get(&m.slot).copied().unwrap_or_default();
            let before = last.get(&m.slot).copied().unwrap_or_default();
            let reason =
                sweep_reason(self.cfg.quarantine_smtp, self.cfg.quarantine_rate, now, before);
            if let Some(reason) = reason {
                match self.quarantine(&m.id, &reason).await {
                    Ok(_) => {
                        eprintln!("cmux-vmd: quarantined {} (slot {}): {reason}", m.id, m.slot);
                        cut.push(m.id.clone());
                    }
                    Err(e) => eprintln!("cmux-vmd: quarantine of {} failed: {e}", m.id),
                }
            }
        }
        *last = counts;
        cut
    }
}

/// Why one abuse sweep quarantines a machine, from its counts now and at the last sweep, or
/// `None`. A threshold of 0 is off. A rebuilt chain resets its counters, so a count below the last
/// one starts over.
fn sweep_reason(
    smtp_at: u64,
    rate_at: u64,
    now: net::AbuseCounts,
    before: net::AbuseCounts,
) -> Option<String> {
    let delta = |now: u64, before: u64| if now >= before { now - before } else { now };
    let smtp = delta(now.smtp_packets, before.smtp_packets);
    let rate = delta(now.rate_packets, before.rate_packets);
    let window = ABUSE_SWEEP.as_secs();
    if smtp_at > 0 && smtp >= smtp_at {
        Some(format!("auto: {smtp} tcp/25 attempts in {window}s"))
    } else if rate_at > 0 && rate >= rate_at {
        Some(format!("auto: {rate} new connections over the rate limit in {window}s"))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mining_needs_ten_busy_samples_and_a_pool_connection() {
        let minute = Duration::from_secs(60);
        // 2 vCPUs for a minute at 100 ticks/s is 12000 ticks; 95% of that is busy.
        let busy = 11_400;
        let read = |ticks: u64, pool: u64| HashMap::from([("m".to_owned(), (3, 2, ticks, pool))]);
        let mut m = Mining::default();
        assert!(m.sample(&read(0, 1), minute, 0).is_empty(), "first sight is a baseline");
        let mut ticks = 0;
        for i in 1..BUSY_SAMPLES {
            ticks += busy;
            assert!(m.sample(&read(ticks, 1), minute, i.into()).is_empty(), "sample {i}");
        }
        ticks += busy;
        assert_eq!(m.sample(&read(ticks, 1), minute, 10), vec!["m".to_owned()]);
        // Flagged once, not again on the next busy sample.
        ticks += busy;
        assert!(m.sample(&read(ticks, 1), minute, 11).is_empty());
        assert!(m.flags.contains_key("m"));
        // A quiet sample clears it.
        ticks += 100;
        m.sample(&read(ticks, 1), minute, 12);
        assert!(m.flags.is_empty());
        // Busy without a pool-port connection is a build, not a miner.
        let mut m = Mining::default();
        let mut ticks = 0;
        for i in 0..=BUSY_SAMPLES + 2 {
            assert!(m.sample(&read(ticks, 0), minute, i.into()).is_empty());
            ticks += busy;
        }
        // A machine gone from the readings drops out.
        m.sample(&HashMap::new(), minute, 99);
        assert!(m.tracks.is_empty());
    }

    #[test]
    fn stat_parses_past_a_name_with_spaces_and_parens() {
        let stat = "4242 (fire cracker (x)) S 1 2 3 4 5 6 7 8 9 10 1234 56 0 0 20 0 1";
        assert_eq!(parse_stat(stat), Some(1290));
        assert_eq!(parse_stat("4242 no paren"), None);
    }

    #[test]
    fn sweep_quarantines_on_a_window_over_threshold_only() {
        use net::AbuseCounts as C;
        let c = |smtp, rate| C { smtp_packets: smtp, rate_packets: rate, ..C::default() };
        // Off: no threshold, no quarantine however much was dropped.
        assert_eq!(sweep_reason(0, 0, c(1000, 1000), c(0, 0)), None);
        // The window's delta counts, not the running total.
        assert_eq!(sweep_reason(5, 0, c(104, 0), c(100, 0)), None);
        assert!(sweep_reason(5, 0, c(105, 0), c(100, 0)).unwrap().contains("5 tcp/25"));
        assert!(sweep_reason(0, 50, c(0, 80), c(0, 20)).unwrap().contains("60 new connections"));
        // A reset counter (chain rebuilt) counts from zero, not as a huge wrap.
        assert_eq!(sweep_reason(5, 0, c(3, 0), c(100, 0)), None);
        assert!(sweep_reason(5, 0, c(7, 0), c(100, 0)).is_some());
    }
}
