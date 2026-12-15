#[cfg(unix)]
pub fn now() -> String {
    use std::mem::MaybeUninit;

    let mut local = MaybeUninit::uninit();
    // `time` accepts a null out-pointer; localtime_r initializes this tm on success.
    let seconds = unsafe { libc::time(std::ptr::null_mut()) };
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

#[cfg(test)]
mod tests {
    #[test]
    fn local_clock_has_hours_and_minutes() {
        let time = super::now();
        assert_eq!(time.len(), 5);
        let (hour, minute) = time.split_once(':').unwrap();
        assert!(hour.parse::<u32>().unwrap() < 24);
        assert!(minute.parse::<u32>().unwrap() < 60);
    }
}
