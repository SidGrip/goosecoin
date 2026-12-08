//! The Goose3 wallet: one window, light mode or its own node. See goose_wallet_app::shell for the flags.
// A release build on Windows is a window program: no console window opens behind the wallet. Started from
// a console (`goosecoin-wallet --check`), it borrows that console so what it prints is still seen.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

fn main() {
    #[cfg(all(windows, not(debug_assertions)))]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn AttachConsole(process: u32) -> i32;
        }
        const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
        // fails harmlessly when started from Explorer (there is no console to borrow)
        unsafe {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
    std::process::exit(goose_wallet_app::shell::main());
}
