//! Is this PC on battery? GPU science pauses on battery by default (laptops ran hot and crashed
//! their GPU drivers with science on, 12-02). None when the wallet cannot tell.

#[cfg(target_os = "linux")]
pub fn on_battery() -> Option<bool> {
    // a mains adapter that is offline, on a machine that has a battery
    let dir = std::fs::read_dir("/sys/class/power_supply").ok()?;
    let (mut mains, mut battery) = (None, false);
    for e in dir.flatten() {
        let p = e.path();
        let kind = std::fs::read_to_string(p.join("type")).unwrap_or_default();
        match kind.trim() {
            "Mains" | "USB" => {
                let online = std::fs::read_to_string(p.join("online")).unwrap_or_default().trim() == "1";
                mains = Some(mains.unwrap_or(false) || online);
            }
            "Battery" => battery = true,
            _ => {}
        }
    }
    if !battery {
        return Some(false);
    }
    mains.map(|m| !m)
}

#[cfg(windows)]
pub fn on_battery() -> Option<bool> {
    #[repr(C)]
    struct SystemPowerStatus {
        ac_line_status: u8,
        battery_flag: u8,
        battery_life_percent: u8,
        system_status_flag: u8,
        battery_life_time: u32,
        battery_full_life_time: u32,
    }
    extern "system" {
        fn GetSystemPowerStatus(s: *mut SystemPowerStatus) -> i32;
    }
    let mut s = SystemPowerStatus {
        ac_line_status: 255,
        battery_flag: 255,
        battery_life_percent: 255,
        system_status_flag: 0,
        battery_life_time: 0,
        battery_full_life_time: 0,
    };
    // SAFETY: a plain struct the call fills in
    if unsafe { GetSystemPowerStatus(&mut s) } == 0 {
        return None;
    }
    match s.ac_line_status {
        0 => Some(true),
        1 => Some(false),
        _ => None,
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn on_battery() -> Option<bool> {
    None
}
