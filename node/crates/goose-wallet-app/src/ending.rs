//! A stop signal, Ctrl+C, a log-off or a shutdown ends the wallet the way Quit does: science is stopped and
//! the settings are saved first (the window's own Quit and a crash of the main thread already do).
//!
//! On Windows the console events below reach only a wallet started from a console. The window program gets
//! log-off, sign-out, shutdown and restart as WM_ENDSESSION instead, which `shell.rs` handles (LoopDestroyed).
//!
//! The handlers only set a flag, which is all a signal handler may safely do; the watcher in `shell.rs`
//! sees the flag, closes the backend and ends the program. A kill (-9) and a power cut cannot be covered by any
//! program. No dependency: the two system calls are declared here, as `power.rs` does for the battery.

use std::sync::atomic::{AtomicBool, Ordering};

/// Set by a stop signal or a console end event.
pub static STOP: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
mod sys {
    use super::{Ordering, STOP};

    extern "C" {
        fn signal(sig: i32, handler: usize) -> usize;
    }

    extern "C" fn on_signal(_: i32) {
        STOP.store(true, Ordering::SeqCst);
    }

    pub fn install() {
        // hang-up, interrupt, terminate
        for sig in [1, 2, 15] {
            // SAFETY: the handler only stores into an atomic
            unsafe {
                signal(sig, on_signal as extern "C" fn(i32) as usize);
            }
        }
    }
}

#[cfg(windows)]
mod sys {
    use super::{Ordering, STOP};
    use std::time::{Duration, Instant};

    extern "system" {
        fn SetConsoleCtrlHandler(h: Option<extern "system" fn(u32) -> i32>, add: i32) -> i32;
    }

    /// Ctrl+C, Ctrl+Break, console close, log-off, shutdown: Windows ends the program when this returns
    /// (a few seconds at most), so it waits here while the watcher stops science and ends the program.
    extern "system" fn on_event(_: u32) -> i32 {
        STOP.store(true, Ordering::SeqCst);
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(4) {
            std::thread::sleep(Duration::from_millis(50));
        }
        1
    }

    pub fn install() {
        // SAFETY: registers a function that stores into an atomic and sleeps
        unsafe {
            SetConsoleCtrlHandler(Some(on_event), 1);
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod sys {
    pub fn install() {}
}

/// Call once at start.
pub fn install() {
    sys::install();
}

/// Has an end been asked for?
pub fn asked() -> bool {
    STOP.load(Ordering::SeqCst)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    extern "C" {
        fn raise(sig: i32) -> i32;
    }

    #[test]
    fn a_stop_signal_sets_the_flag_and_does_not_end_the_program() {
        install();
        assert!(!asked());
        // SAFETY: a signal this process has just taken over
        assert_eq!(unsafe { raise(15) }, 0);
        assert!(asked());
    }
}
