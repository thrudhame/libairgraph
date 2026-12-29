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
        DYNAMIC_TIME_ZONE_INFORMATION, FileTimeToSystemTime, GetDynamicTimeZoneInformation,
        GetTimeZoneInformationForYear, SystemTimeToTzSpecificLocalTime, TIME_ZONE_INFORMATION,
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
    // SAFETY: both structures are live, correctly sized output/input buffers.
    if unsafe { FileTimeToSystemTime(&file, &mut utc) } == 0 {
        return "--:--".into();
    }
    let mut dynamic = DYNAMIC_TIME_ZONE_INFORMATION::default();
    let mut zone = TIME_ZONE_INFORMATION::default();
    // Resolve the historical year's DST rules, not today's UTC offset.
    // SAFETY: writable zone buffers remain live through the conversion.
    let historical = unsafe {
        GetDynamicTimeZoneInformation(&mut dynamic) != u32::MAX
            && GetTimeZoneInformationForYear(utc.wYear, &dynamic, &mut zone) != 0
    };
    let zone_ptr = if historical {
        &zone as *const _
    } else {
        // The null pointer asks Windows for its current time-zone rules.
        std::ptr::null()
    };
    // SAFETY: zone is null or a live initialized structure; utc/local are live.
    if unsafe { SystemTimeToTzSpecificLocalTime(zone_ptr, &utc, &mut local) } == 0 {
        return "--:--".into();
    }
    if historical && let Some(year) = local_rule_year(utc.wYear, local.wYear) {
        // At New Year, the local calendar can belong to an adjacent year.
        // SAFETY: the dynamic zone is initialized and all buffers stay live.
        if unsafe { GetTimeZoneInformationForYear(year, &dynamic, &mut zone) } == 0
            || unsafe { SystemTimeToTzSpecificLocalTime(&zone, &utc, &mut local) } == 0
        {
            return "--:--".into();
        }
    }
    format!("{:02}:{:02}", local.wHour, local.wMinute)
}

#[cfg(any(windows, test))]
fn local_rule_year(utc_year: u16, local_year: u16) -> Option<u16> {
    if utc_year == local_year {
        None
    } else {
        Some(local_year)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn annual_rules_follow_the_local_year_on_both_sides_of_new_year() {
        assert_eq!(super::local_rule_year(2024, 2023), Some(2023));
        assert_eq!(super::local_rule_year(2023, 2024), Some(2024));
        assert_eq!(super::local_rule_year(2024, 2024), None);
    }

    #[test]
    fn local_clock_has_hours_and_minutes() {
        for time in [
            super::now(),
            super::at(1_704_067_200),
            super::at(1_720_000_000),
        ] {
            assert_eq!(time.len(), 5);
            let (hour, minute) = time.split_once(':').unwrap();
            assert!(hour.parse::<u32>().unwrap() < 24);
            assert!(minute.parse::<u32>().unwrap() < 60);
        }
    }

    #[test]
    fn unrepresentable_timestamp_has_no_clock() {
        assert_eq!(super::at(u64::MAX), "--:--");
    }

    #[cfg(windows)]
    #[test]
    fn filetime_out_of_range_has_no_clock() {
        // Multiplication fits u64, but FILETIME rejects its high bit.
        assert_eq!(super::at(1_000_000_000_000), "--:--");
    }
}
