//! Notification-area (tray) icon: pop-up alerts and a small menu.
//!
//! Plain Win32 (`Shell_NotifyIconW` + a hidden window), no UI framework.
//! The watch engine runs on another thread and hands notices over through a
//! channel; `Waker` nudges the window's message loop to drain it.

use anyhow::{bail, Result};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::Console::FreeConsole;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIIF_ERROR, NIIF_INFO, NIIF_WARNING,
    NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION, NIN_BALLOONUSERCLICK, NIN_SELECT, NOTIFYICONDATAW,
    NOTIFYICON_VERSION_4,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow, DispatchMessageW,
    GetCursorPos, GetMessageW, KillTimer, LoadIconW, PostMessageW, PostQuitMessage, RegisterClassW,
    RegisterWindowMessageW, SetForegroundWindow, SetTimer, TrackPopupMenu, TranslateMessage, IDI_APPLICATION,
    IDI_SHIELD, MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, TPM_BOTTOMALIGN, TPM_RIGHTBUTTON, WM_APP, WM_COMMAND,
    WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WM_TIMER, WNDCLASSW, WS_OVERLAPPED,
};

use super::wide;
use crate::config::Severity;
use crate::i18n::Lang;
use crate::util;

const WM_TRAY: u32 = WM_APP + 1;
const WM_WAKE: u32 = WM_APP + 2;
const ICON_ID: u32 = 1;
const RETRY_TIMER: usize = 7;

const CMD_STATUS: usize = 1;
const CMD_ALERTS: usize = 2;
const CMD_LIST: usize = 3;
const CMD_ROTATE: usize = 4;
const CMD_ALLOW: usize = 5;
const CMD_FOLDER: usize = 6;
const CMD_QUIT: usize = 7;

const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;

pub enum TrayNotice {
    Alert {
        title: String,
        body: String,
        /// Image path or name of the flagged program, for "allow this program".
        process: Option<String>,
        severity: Severity,
    },
    Info(String),
}

/// Wakes the tray window's message loop from another thread.
#[derive(Clone, Default)]
pub struct Waker {
    hwnd: Arc<AtomicIsize>,
}

impl Waker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn wake(&self) {
        let h = self.hwnd.load(Ordering::SeqCst);
        if h != 0 {
            // SAFETY: posting to a window handle; a stale handle is harmless.
            unsafe {
                PostMessageW(h as HWND, WM_WAKE, 0, 0);
            }
        }
    }
}

pub struct TrayOptions {
    pub lang: Lang,
    pub home: PathBuf,
    pub alerts_path: PathBuf,
    pub allow_path: PathBuf,
    pub tooltip: String,
    pub exe: PathBuf,
    pub notify: bool,
}

struct State {
    opts: TrayOptions,
    rx: Receiver<TrayNotice>,
    last_process: Option<String>,
    alerts: u32,
    icon_added: bool,
    taskbar_created: u32,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

pub fn hide_console() {
    // SAFETY: plain Win32 call.
    unsafe {
        FreeConsole();
    }
}

fn put(dst: &mut [u16], s: &str) {
    let w: Vec<u16> = s.encode_utf16().collect();
    let n = w.len().min(dst.len() - 1);
    dst[..n].copy_from_slice(&w[..n]);
    dst[n] = 0;
}

fn base_icon(hwnd: HWND) -> NOTIFYICONDATAW {
    // SAFETY: NOTIFYICONDATAW is plain data; all-zero is a valid initial state.
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = ICON_ID;
    nid
}

fn add_icon(hwnd: HWND, tooltip: &str) -> bool {
    let mut nid = base_icon(hwnd);
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
    nid.uCallbackMessage = WM_TRAY;
    // SAFETY: stock icon loads; the icon handles are owned by the system.
    nid.hIcon = unsafe {
        let shield = LoadIconW(std::ptr::null_mut(), IDI_SHIELD);
        if shield.is_null() {
            LoadIconW(std::ptr::null_mut(), IDI_APPLICATION)
        } else {
            shield
        }
    };
    put(&mut nid.szTip, tooltip);
    // SAFETY: nid is fully initialised for NIM_ADD / NIM_SETVERSION.
    unsafe {
        if Shell_NotifyIconW(NIM_ADD, &nid) == 0 {
            return false;
        }
        nid.Anonymous.uVersion = NOTIFYICON_VERSION_4;
        Shell_NotifyIconW(NIM_SETVERSION, &nid);
    }
    true
}

fn balloon(hwnd: HWND, title: &str, body: &str, severity: Severity) {
    let mut nid = base_icon(hwnd);
    nid.uFlags = NIF_INFO;
    put(&mut nid.szInfoTitle, title);
    put(&mut nid.szInfo, body);
    nid.dwInfoFlags = match severity {
        Severity::Critical | Severity::High => NIIF_ERROR,
        Severity::Medium => NIIF_WARNING,
        _ => NIIF_INFO,
    };
    // SAFETY: nid is initialised for NIM_MODIFY with NIF_INFO.
    unsafe {
        Shell_NotifyIconW(NIM_MODIFY, &nid);
    }
}

/// Open a console window that runs `flare <args>` and stays open.
fn run_in_console(st: &State, args: &str) {
    let line = format!(
        "/K \"\"{}\" --home \"{}\" --lang {} {args}\"",
        st.opts.exe.display(),
        st.opts.home.display(),
        st.opts.lang.code()
    );
    let _ = Command::new("cmd.exe")
        .raw_arg(line)
        .creation_flags(CREATE_NEW_CONSOLE)
        .spawn();
}

fn allow_last(st: &mut State, hwnd: HWND) {
    let Some(program) = st.last_process.clone() else {
        return;
    };
    let mut list: Vec<String> = std::fs::read_to_string(&st.opts.allow_path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    if !list.contains(&program) {
        list.push(program.clone());
        if let Ok(data) = serde_json::to_vec_pretty(&list) {
            let _ = util::atomic_write(&st.opts.allow_path, &data);
        }
    }
    let lang = st.opts.lang;
    balloon(
        hwnd,
        lang.t("Program allowed", "프로그램 허용됨"),
        &program,
        Severity::Info,
    );
}

fn show_menu(lang: Lang, alerts: u32, last_process: Option<String>, hwnd: HWND) {
    // SAFETY: menu handle is created, used and destroyed within this block;
    // all strings are NUL-terminated and outlive the calls.
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        let header = format!(
            "flare-guard - {alerts} {}",
            lang.t("alerts this session", "건 경보 (이번 실행)")
        );
        AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, wide(&header).as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        AppendMenuW(
            menu,
            MF_STRING,
            CMD_STATUS,
            wide(lang.t("Status", "상태 보기")).as_ptr(),
        );
        AppendMenuW(
            menu,
            MF_STRING,
            CMD_ALERTS,
            wide(lang.t("Recent alerts", "최근 경보")).as_ptr(),
        );
        AppendMenuW(
            menu,
            MF_STRING,
            CMD_LIST,
            wide(lang.t("Decoy list", "미끼 목록")).as_ptr(),
        );
        AppendMenuW(
            menu,
            MF_STRING,
            CMD_ROTATE,
            wide(lang.t("Regenerate decoys now", "미끼 지금 재생성")).as_ptr(),
        );
        match &last_process {
            Some(p) => {
                let name = p.rsplit(['\\', '/']).next().unwrap_or(p);
                let label = format!("{} {name}", lang.t("Allow this program:", "이 프로그램은 허용:"));
                AppendMenuW(menu, MF_STRING, CMD_ALLOW, wide(&label).as_ptr());
            }
            None => {
                AppendMenuW(
                    menu,
                    MF_STRING | MF_GRAYED,
                    CMD_ALLOW,
                    wide(lang.t("Allow last flagged program", "마지막으로 감지된 프로그램 허용")).as_ptr(),
                );
            }
        }
        AppendMenuW(
            menu,
            MF_STRING,
            CMD_FOLDER,
            wide(lang.t("Open settings folder", "설정 폴더 열기")).as_ptr(),
        );
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        AppendMenuW(
            menu,
            MF_STRING,
            CMD_QUIT,
            wide(lang.t("Quit (stops watching)", "종료 (감시 중지)")).as_ptr(),
        );
        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        // Required so the menu closes when the user clicks elsewhere.
        SetForegroundWindow(hwnd);
        TrackPopupMenu(
            menu,
            TPM_RIGHTBUTTON | TPM_BOTTOMALIGN,
            pt.x,
            pt.y,
            0,
            hwnd,
            std::ptr::null(),
        );
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // `try_lock`: a message sent to this window while another one is being
    // handled (re-entrancy) must not deadlock on the state.
    let mut guard = match STATE.try_lock() {
        Ok(g) => g,
        // SAFETY: forwarding unchanged arguments to the default procedure.
        Err(_) => return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    };
    let Some(st) = guard.as_mut() else {
        drop(guard);
        // SAFETY: forwarding unchanged arguments to the default procedure.
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    };
    match msg {
        WM_TRAY => {
            let event = (lparam as u32) & 0xffff;
            if event == WM_CONTEXTMENU || event == WM_RBUTTONUP || event == WM_LBUTTONUP || event == NIN_SELECT {
                // TrackPopupMenu pumps messages: release the lock first.
                let (lang, alerts, last) = (st.opts.lang, st.alerts, st.last_process.clone());
                drop(guard);
                show_menu(lang, alerts, last, hwnd);
            } else if event == NIN_BALLOONUSERCLICK {
                run_in_console(st, "alerts --tail 10");
            }
            0
        }
        WM_WAKE => {
            while let Ok(notice) = st.rx.try_recv() {
                if let TrayNotice::Alert {
                    title,
                    body,
                    process,
                    severity,
                } = notice
                {
                    st.alerts += 1;
                    if process.is_some() {
                        st.last_process = process;
                    }
                    if st.opts.notify && st.icon_added {
                        balloon(hwnd, &title, &body, severity);
                    }
                }
            }
            0
        }
        WM_COMMAND => {
            match wparam & 0xffff {
                CMD_STATUS => run_in_console(st, "status"),
                CMD_ALERTS => run_in_console(st, "alerts --tail 20"),
                CMD_LIST => run_in_console(st, "list"),
                CMD_ROTATE => run_in_console(st, "rotate"),
                CMD_ALLOW => allow_last(st, hwnd),
                CMD_FOLDER => {
                    let _ = Command::new("explorer.exe").arg(&st.opts.home).spawn();
                }
                CMD_QUIT => {
                    drop(guard);
                    // SAFETY: destroying our own window.
                    unsafe {
                        DestroyWindow(hwnd);
                    }
                    return 0;
                }
                _ => {}
            }
            0
        }
        WM_TIMER if wparam == RETRY_TIMER => {
            if !st.icon_added && add_icon(hwnd, &st.opts.tooltip) {
                st.icon_added = true;
                // SAFETY: timer belongs to this window.
                unsafe {
                    KillTimer(hwnd, RETRY_TIMER);
                }
            }
            0
        }
        WM_DESTROY => {
            let nid = base_icon(hwnd);
            // SAFETY: removing our icon and ending the message loop.
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &nid);
                PostQuitMessage(0);
            }
            0
        }
        m if m == st.taskbar_created && m != 0 => {
            // Explorer restarted: the icon has to be added again.
            st.icon_added = add_icon(hwnd, &st.opts.tooltip);
            0
        }
        _ => {
            drop(guard);
            // SAFETY: forwarding unchanged arguments to the default procedure.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
    }
}

/// Show the tray icon and run the message loop until the user picks Quit.
pub fn run(opts: TrayOptions, rx: Receiver<TrayNotice>, waker: Waker) -> Result<()> {
    let class_name = wide("FlareGuardTrayWindow");
    // SAFETY: standard window-class registration and hidden window creation;
    // every pointer passed is valid for the duration of the call.
    let hwnd = unsafe {
        let instance = GetModuleHandleW(std::ptr::null());
        let mut class: WNDCLASSW = std::mem::zeroed();
        class.lpfnWndProc = Some(wndproc);
        class.hInstance = instance;
        class.lpszClassName = class_name.as_ptr();
        if RegisterClassW(&class) == 0 {
            bail!(
                "cannot register the tray window class: {}",
                std::io::Error::last_os_error()
            );
        }
        let taskbar_created = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());
        *STATE.lock().unwrap() = Some(State {
            opts,
            rx,
            last_process: None,
            alerts: 0,
            icon_added: false,
            taskbar_created,
        });
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            wide("flare-guard").as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            instance,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            bail!("cannot create the tray window: {}", std::io::Error::last_os_error());
        }
        hwnd
    };
    {
        let mut guard = STATE.lock().unwrap();
        let st = guard.as_mut().expect("state set above");
        st.icon_added = add_icon(hwnd, &st.opts.tooltip);
        if !st.icon_added {
            // No shell yet (e.g. started at logon before Explorer): retry.
            eprintln!(
                "[flare] {}",
                st.opts.lang.t(
                    "the notification area is not available yet; retrying every few seconds",
                    "알림 영역을 아직 쓸 수 없습니다. 몇 초마다 다시 시도합니다"
                )
            );
            // SAFETY: timer on our own window.
            unsafe {
                SetTimer(hwnd, RETRY_TIMER, 5000, None);
            }
        }
    }
    waker.hwnd.store(hwnd as isize, Ordering::SeqCst);
    waker.wake();

    // SAFETY: standard message loop for the window created above.
    unsafe {
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    waker.hwnd.store(0, Ordering::SeqCst);
    *STATE.lock().unwrap() = None;
    Ok(())
}
