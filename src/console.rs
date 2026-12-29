//! Console plumbing: VT mode, live window size, Ctrl+C / window-close handling.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Console::{
    GetConsoleMode, GetConsoleProcessList, GetConsoleScreenBufferInfo, GetStdHandle,
    SetConsoleCtrlHandler, SetConsoleMode, WriteConsoleA, CONSOLE_SCREEN_BUFFER_INFO,
    ENABLE_PROCESSED_OUTPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_ERROR_HANDLE,
    STD_OUTPUT_HANDLE,
};

static STOP: AtomicBool = AtomicBool::new(false);
static CAPTURE_FAILED: AtomicBool = AtomicBool::new(false);
static CTRL_C_COUNT: AtomicU32 = AtomicU32::new(0);
/// Set while the alternate-screen TUI owns the terminal, so panics/forced exits restore it.
pub static TUI_ACTIVE: AtomicBool = AtomicBool::new(false);

pub const LEAVE_TUI: &str = "\x1b[?25h\x1b[?1049l";

fn stdout_handle() -> HANDLE {
    unsafe { GetStdHandle(STD_OUTPUT_HANDLE) }
}

fn is_console(h: HANDLE) -> bool {
    let mut mode = 0u32;
    unsafe { GetConsoleMode(h, &mut mode) != 0 }
}

pub fn stdout_is_console() -> bool {
    is_console(stdout_handle())
}

/// Enables ANSI escape processing (Windows 10 1511+). Returns false on legacy consoles.
pub fn enable_vt() -> bool {
    let mut ok = true;
    for h in [stdout_handle(), unsafe { GetStdHandle(STD_ERROR_HANDLE) }] {
        let mut mode = 0u32;
        if unsafe { GetConsoleMode(h, &mut mode) } == 0 {
            continue;
        }
        let want = mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING | ENABLE_PROCESSED_OUTPUT;
        if unsafe { SetConsoleMode(h, want) } == 0 {
            ok = false;
        }
    }
    ok
}

/// Visible window size `(columns, rows)`; `None` when stdout is not a console.
pub fn size() -> Option<(usize, usize)> {
    let mut info: CONSOLE_SCREEN_BUFFER_INFO = unsafe { std::mem::zeroed() };
    if unsafe { GetConsoleScreenBufferInfo(stdout_handle(), &mut info) } == 0 {
        return None;
    }
    let w = (info.srWindow.Right - info.srWindow.Left + 1).max(1) as usize;
    let h = (info.srWindow.Bottom - info.srWindow.Top + 1).max(1) as usize;
    Some((w, h))
}

/// Notify all controller loops even when a producer unwinds. The controller
/// obtains the actual status (or panic) from its join handle.
pub struct StopOnExit;

impl Drop for StopOnExit {
    fn drop(&mut self) {
        request_stop();
    }
}

pub fn request_stop() {
    STOP.store(true, Ordering::SeqCst);
}

pub fn stop_requested() -> bool {
    STOP.load(Ordering::SeqCst)
}

/// Do not panic through a system callback or keep capturing with partial state.
pub fn fail_capture() {
    CAPTURE_FAILED.store(true, Ordering::SeqCst);
    request_stop();
}

pub fn capture_failed() -> bool {
    CAPTURE_FAILED.load(Ordering::SeqCst)
}

pub fn capture_lock<T>(result: std::sync::LockResult<T>) -> Option<T> {
    result.map_err(|_| fail_capture()).ok()
}

/// The forced path cannot depend on stderr's lock, a working pipe or allocation.
pub fn restore_tui() {
    if TUI_ACTIVE.swap(false, Ordering::SeqCst) {
        unsafe {
            WriteConsoleA(
                stdout_handle(),
                LEAVE_TUI.as_ptr(),
                LEAVE_TUI.len() as u32,
                std::ptr::null_mut(),
                std::ptr::null(),
            );
        }
    }
}

unsafe extern "system" fn handler(ctrl: u32) -> i32 {
    const CTRL_C: u32 = 0;
    const CTRL_BREAK: u32 = 1;
    match ctrl {
        CTRL_C | CTRL_BREAK => {
            if CTRL_C_COUNT.fetch_add(1, Ordering::SeqCst) == 0 {
                request_stop();
            } else {
                // Second Ctrl+C: the user wants out now.
                crate::capture::etw::emergency_stop();
                restore_tui();
                // No Rust runtime cleanup (it can initialize or lock stdio).
                windows_sys::Win32::System::Threading::ExitProcess(130);
            }
            1
        }
        // Close / logoff / shutdown: best effort within the OS deadline.
        _ => {
            crate::capture::etw::emergency_stop();
            0
        }
    }
}

pub fn install_ctrl_handler(gui: bool) -> Result<(), String> {
    // A GUI launched from Explorer has deliberately freed its private console.
    let mut pid = 0;
    let detached_gui = gui && unsafe { GetConsoleProcessList(&mut pid, 1) } == 0;
    let ok = unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
    registration(detached_gui, ok, crate::win::last_error())
}

fn registration(detached_gui: bool, ok: i32, error: u32) -> Result<(), String> {
    if ok == 0 && !detached_gui {
        return Err(format!("SetConsoleCtrlHandler failed (error {error})"));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn test_lock() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    CAPTURE_FAILED.store(false, Ordering::SeqCst);
    STOP.store(false, Ordering::SeqCst);
    guard
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_handler_registration_blocks_cli_but_not_detached_gui() {
        assert!(registration(false, 0, 5).is_err());
        assert!(registration(false, 1, 0).is_ok());
        assert!(registration(true, 0, 6).is_ok());
    }
}
