#[cfg(unix)]
pub fn now() -> String {
    at(crate::history::unix_elapsed().as_secs())
}

#[cfg(unix)]
pub fn at(ts_unix: u64) -> String {
    use std::mem::MaybeUninit;

    let Ok(seconds) = libc::time_t::try_from(ts_unix) else {
        return "--:--".into();
    };
    let mut local = MaybeUninit::uninit();
    // localtime_r initializes this tm on success.
    if unsafe { libc::localtime_r(&seconds, local.as_mut_ptr()) }.is_null() {
        return "--:--".into();
    }
    let local = unsafe { local.assume_init() };
    format!("{:02}:{:02}", local.tm_hour, local.tm_min)
}

#[cfg(windows)]
pub fn now() -> String {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;

    let mut local = SYSTEMTIME::default();
    // GetLocalTime writes the current local time into the supplied SYSTEMTIME.
    unsafe { GetLocalTime(&mut local) };
    format!("{:02}:{:02}", local.wHour, local.wMinute)
}

#[cfg(windows)]
pub fn at(ts_unix: u64) -> String {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{
        FileTimeToSystemTime, SystemTimeToTzSpecificLocalTimeEx,
    };

    let Some(ticks) = ts_unix
        .checked_add(11_644_473_600)
        .and_then(|seconds| seconds.checked_mul(10_000_000))
    else {
        return "--:--".into();
    };
    let file = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut utc = SYSTEMTIME::default();
    let mut local = SYSTEMTIME::default();
    // The null time-zone pointer selects the current system's time zone.
    if unsafe { FileTimeToSystemTime(&file, &mut utc) } == 0
        || unsafe { SystemTimeToTzSpecificLocalTimeEx(std::ptr::null(), &utc, &mut local) } == 0
    {
        return "--:--".into();
    }
    format!("{:02}:{:02}", local.wHour, local.wMinute)
}

#[cfg(test)]
mod tests {
    #[test]
    fn local_clock_has_hours_and_minutes() {
        for time in [super::now(), super::at(1_700_000_000)] {
            assert_eq!(time.len(), 5);
            let (hour, minute) = time.split_once(':').unwrap();
            assert!(hour.parse::<u32>().unwrap() < 24);
            assert!(minute.parse::<u32>().unwrap() < 60);
        }
    }
}
