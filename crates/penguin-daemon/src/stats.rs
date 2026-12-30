//! Real-time process resource sampling (`pid`, RSS memory, CPU time, uptime)
//! for `penguind` and any child-process modules.

use penguin_proto::daemon::v1 as pb;

/// Default Linux `USER_HZ` clock ticks per second when `AT_CLKTCK` is absent.
#[cfg(target_os = "linux")]
const DEFAULT_CLK_TCK: u64 = 100;

/// Samples real-time process resource usage for `pid`.
///
/// On Linux this reads `/proc/<pid>/status` (`VmRSS`) and `/proc/<pid>/stat`
/// (`utime + stime` ticks scaled by `AT_CLKTCK`). On non-Linux targets or when
/// `/proc` is unreadable, `rss_bytes` and `cpu_time_ms` remain `0` without failing.
pub fn read_process_stats(pid: u32, uptime_secs: u64) -> pb::ProcessStats {
    #[cfg(target_os = "linux")]
    {
        let rss_bytes = read_linux_rss_bytes(pid).unwrap_or(0);
        let cpu_time_ms = read_linux_cpu_time_ms(pid).unwrap_or(0);
        pb::ProcessStats {
            pid,
            rss_bytes,
            cpu_time_ms,
            uptime_secs,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        pb::ProcessStats {
            pid,
            rss_bytes: 0,
            cpu_time_ms: 0,
            uptime_secs,
        }
    }
}

#[cfg(target_os = "linux")]
fn read_linux_rss_bytes(pid: u32) -> Option<u64> {
    let content = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    parse_status_vm_rss_bytes(&content)
}

#[cfg(target_os = "linux")]
fn read_linux_cpu_time_ms(pid: u32) -> Option<u64> {
    let content = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let ticks = parse_stat_cpu_ticks(&content)?;
    let clk_tck = linux_clk_tck();
    Some(ticks.saturating_mul(1000) / clk_tck)
}

#[cfg(target_os = "linux")]
fn linux_clk_tck() -> u64 {
    const AT_CLKTCK: usize = 17;
    let Ok(bytes) = std::fs::read("/proc/self/auxv") else {
        return DEFAULT_CLK_TCK;
    };
    let word = std::mem::size_of::<usize>();
    for chunk in bytes.chunks_exact(word * 2) {
        let key = usize::from_ne_bytes(
            chunk[..word]
                .try_into()
                .unwrap_or([0; std::mem::size_of::<usize>()]),
        );
        let val = usize::from_ne_bytes(
            chunk[word..]
                .try_into()
                .unwrap_or([0; std::mem::size_of::<usize>()]),
        );
        if key == AT_CLKTCK && val > 0 {
            return val as u64;
        }
        if key == 0 {
            break;
        }
    }
    DEFAULT_CLK_TCK
}

/// Parses `VmRSS:` from `/proc/<pid>/status` and returns bytes.
pub fn parse_status_vm_rss_bytes(content: &str) -> Option<u64> {
    for line in content.lines() {
        let Some(rest) = line.strip_prefix("VmRSS:") else {
            continue;
        };
        let kib: u64 = rest.split_whitespace().next()?.parse().ok()?;
        return Some(kib.saturating_mul(1024));
    }
    None
}

/// Parses `/proc/<pid>/stat` and returns `utime + stime` in clock ticks.
///
/// Uses `rsplit_once(')')` to skip past `comm`, which may contain spaces or parentheses.
pub fn parse_stat_cpu_ticks(content: &str) -> Option<u64> {
    let after_comm = content.rsplit_once(')')?.1;
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    // After `comm)`, field 0 is `state` (field 3 in proc(5));
    // `utime` is field 14 (index 11) and `stime` is field 15 (index 12).
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    Some(utime.saturating_add(stime))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_status_vm_rss_extracts_bytes() {
        let sample = "Name:\tpenguind\nState:\tS (sleeping)\nVmRSS:\t   12340 kB\nThreads:\t4\n";
        assert_eq!(parse_status_vm_rss_bytes(sample), Some(12340 * 1024));
        assert_eq!(parse_status_vm_rss_bytes("Name:\tfoo\n"), None);
        assert_eq!(parse_status_vm_rss_bytes("VmRSS:\tbad kB\n"), None);
    }

    #[test]
    fn parse_stat_handles_spaces_and_parens_in_comm() {
        let line = "42 (my (proc) name) S 1 42 42 0 -1 0 10 0 0 0 120 30 0 0 20 0 1 0 0 0";
        assert_eq!(parse_stat_cpu_ticks(line), Some(150));
        assert_eq!(parse_stat_cpu_ticks("42 (incomplete"), None);
        assert_eq!(parse_stat_cpu_ticks("42 (short) S 1 2"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn read_process_stats_samples_self_on_linux() {
        let pid = std::process::id();
        let stats = read_process_stats(pid, 12);
        assert_eq!(stats.pid, pid);
        assert_eq!(stats.uptime_secs, 12);
        assert!(stats.rss_bytes > 0, "self RSS should be non-zero");
    }
}
