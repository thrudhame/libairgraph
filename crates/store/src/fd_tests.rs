//! Descriptor regressions run alone in child processes, never changing the
//! parallel test runner's limits or counting another test's open files.

use std::{
    os::unix::process::CommandExt,
    path::Path,
    process::{Command, Stdio},
};

pub(crate) fn isolated(test: &str, exercise: fn()) {
    if std::env::var("AIRGRAPH_STORE_FD_TEST").as_deref() == Ok(test) {
        exercise();
        return;
    }
    let mut failures = Vec::new();
    for mode in ["peak", "limited"] {
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", test, "--nocapture", "--test-threads=1"])
            .env("AIRGRAPH_STORE_FD_TEST", test)
            .env("AIRGRAPH_STORE_FD_MODE", mode)
            .stdin(Stdio::null());
        if mode == "limited" {
            // SAFETY: this runs only after fork in the isolated child, using
            // initialized stack storage and async-signal-safe libc calls.
            unsafe {
                child.pre_exec(|| {
                    let mut limit = libc::rlimit {
                        rlim_cur: 0,
                        rlim_max: 0,
                    };
                    if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    limit.rlim_cur = limit.rlim_cur.min(128);
                    if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let output = child.output().unwrap();
        println!(
            "{test} ({mode}): {}\n{}{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if !output.status.success() {
            failures.push(mode);
        }
    }
    assert!(failures.is_empty(), "{test} failed in {failures:?}");
}

pub(crate) fn owned_fds(root: &Path) -> usize {
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter_map(|fd| std::fs::read_link(fd).ok())
        .filter(|path| path.starts_with(root))
        .count()
}

pub(crate) fn sample_peak(root: &Path, peak: &mut usize) {
    // Do not spend an extra descriptor on /proc in the low-limit run: that
    // run must exercise the store's actual opens all the way to completion.
    if std::env::var("AIRGRAPH_STORE_FD_MODE").as_deref() == Ok("peak") {
        *peak = (*peak).max(owned_fds(root));
    }
}
