//! Process set-up shared by the servers.

/// Raises this process's open-files limit to the most it may have, and returns it.
/// Docker 29 / containerd 2 start containers at 1024 (hard limit 524288): every agent or sensor
/// connection is a file, so siem-api refused agents past ~1000 ("Too many open files", load test
/// 2026-12-03) whatever the hardware.
#[cfg(unix)]
pub fn raise_open_files_limit() -> u64 {
    let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: getrlimit/setrlimit only read and write the struct passed to them
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) != 0 {
            return 0;
        }
        if l.rlim_cur < l.rlim_max {
            let want = libc::rlimit { rlim_cur: l.rlim_max, rlim_max: l.rlim_max };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &want) == 0 {
                l = want;
            }
        }
    }
    l.rlim_cur as u64
}

#[cfg(not(unix))]
pub fn raise_open_files_limit() -> u64 {
    0
}

#[cfg(all(test, unix))]
mod tests {
    #[test]
    fn the_limit_ends_at_the_hard_limit() {
        let got = super::raise_open_files_limit();
        let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) };
        assert_eq!(got, l.rlim_max as u64);
        assert_eq!(l.rlim_cur, l.rlim_max);
    }
}
