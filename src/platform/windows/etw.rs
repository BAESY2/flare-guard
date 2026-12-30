//! ETW backend: real-time kernel file and process events.
//!
//! Subscribes to `Microsoft-Windows-Kernel-File` (who opened and then read,
//! wrote, deleted or renamed which file) and `Microsoft-Windows-Kernel-Process`
//! (process starts, so even a program that exits within milliseconds can be
//! named). Requires an elevated process; needs no driver, no audit-policy
//! change and leaves nothing behind when it stops.
//!
//! A file counts as "opened" only once data is actually read from it. Merely
//! listing a folder or asking for a file's attributes (what `dir`, Explorer
//! columns or `ls -l` do) is not reported.

use anyhow::{anyhow, Result};
use ferrisetw::parser::{Parser, Pointer};
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{stop_trace_by_name, TraceProperties, TraceTrait, UserTrace};
use ferrisetw::EventRecord;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;

use super::{from_wide, process as winproc, wide};
use crate::events::{EventKind, FileEvent};
use crate::process::{ProcessCache, ProcessInfo};
use crate::util;

const SESSION_NAME: &str = "flare-guard";

const KERNEL_FILE: u128 = 0xedd08927_9cc4_4e65_b970_c2560fb5c289;
const KERNEL_PROCESS: u128 = 0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716;

// Microsoft-Windows-Kernel-File keywords.
const KW_CREATE: u64 = 0x80;
const KW_READ: u64 = 0x100;
const KW_WRITE: u64 = 0x200;
const KW_DELETE_PATH: u64 = 0x400;
const KW_RENAME_PATH: u64 = 0x800;
// Microsoft-Windows-Kernel-Process keyword for process start/stop.
const KW_PROCESS: u64 = 0x10;

const EV_CREATE: u16 = 12;
const EV_READ: u16 = 15;
const EV_WRITE: u16 = 16;
const EV_DELETE_PATH: u16 = 26;
const EV_RENAME_PATH: u16 = 27;
const EV_PROCESS_START: u16 = 1;

const MAX_OPEN_TRACKED: usize = 65_536;

/// Maps NT device paths (`\Device\HarddiskVolume3\...`) to drive paths.
struct DeviceMap {
    /// (lower-cased device prefix with trailing `\`, drive with trailing `\`)
    entries: Vec<(String, String)>,
    built: Instant,
}

impl DeviceMap {
    fn build() -> DeviceMap {
        let mut entries = Vec::new();
        for letter in b'A'..=b'Z' {
            let drive = format!("{}:", letter as char);
            let mut buf = [0u16; 512];
            // SAFETY: NUL-terminated drive name and a writable buffer of the stated size.
            let n = unsafe { QueryDosDeviceW(wide(&drive).as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
            if n == 0 {
                continue;
            }
            let target = from_wide(&buf);
            if target.is_empty() {
                continue;
            }
            entries.push((format!("{}\\", target.to_lowercase()), format!("{drive}\\")));
        }
        DeviceMap {
            entries,
            built: Instant::now(),
        }
    }

    fn to_dos(&self, nt_path: &str) -> Option<String> {
        let lower = nt_path.to_lowercase();
        for (device, drive) in &self.entries {
            if lower.starts_with(device) {
                // device prefix is ASCII, so byte offsets agree
                return Some(format!("{drive}{}", &nt_path[device.len()..]));
            }
        }
        None
    }
}

struct OpenFile {
    path: String,
    pid: u32,
    read_reported: bool,
    write_reported: bool,
}

struct Shared {
    devices: RwLock<DeviceMap>,
    /// Lower-cased folder prefixes (with trailing `\`) worth reporting.
    prefixes: Vec<String>,
    /// File objects opened under one of the prefixes, keyed by kernel pointer.
    open: Mutex<HashMap<usize, OpenFile>>,
    tx: Mutex<Sender<FileEvent>>,
    self_pid: u32,
}

impl Shared {
    fn dos_path(&self, nt_path: &str) -> Option<String> {
        if let Some(p) = self.devices.read().unwrap().to_dos(nt_path) {
            return Some(p);
        }
        // A volume mounted after start-up: refresh the map, at most every 10 s.
        if nt_path.len() > 8 && nt_path[..8].eq_ignore_ascii_case("\\Device\\") {
            let stale = self.devices.read().unwrap().built.elapsed() > Duration::from_secs(10);
            if stale {
                *self.devices.write().unwrap() = DeviceMap::build();
                return self.devices.read().unwrap().to_dos(nt_path);
            }
        }
        None
    }

    fn interesting(&self, dos_path: &str) -> bool {
        let lower = dos_path.to_lowercase();
        self.prefixes.iter().any(|p| lower.starts_with(p))
    }

    fn emit(&self, path: &str, kind: EventKind, pid: u32) {
        let ev = FileEvent {
            time_ms: util::now_millis(),
            path: PathBuf::from(path),
            kind,
            pid: Some(pid),
        };
        let _ = self.tx.lock().unwrap().send(ev);
    }
}

fn file_callback(shared: &Shared, record: &EventRecord, locator: &SchemaLocator) {
    let id = record.event_id();
    if !matches!(id, EV_CREATE | EV_READ | EV_WRITE | EV_DELETE_PATH | EV_RENAME_PATH) {
        return;
    }
    let pid = record.process_id();
    let Ok(schema) = locator.event_schema(record) else {
        return;
    };
    let parser = Parser::create(record, &schema);
    match id {
        EV_CREATE => {
            let Ok(object) = parser.try_parse::<Pointer>("FileObject") else {
                return;
            };
            let key = *object;
            let tracked = (|| {
                if pid == shared.self_pid {
                    return None;
                }
                let name: String = parser.try_parse("FileName").ok()?;
                let dos = shared.dos_path(&name)?;
                shared.interesting(&dos).then_some(dos)
            })();
            let mut open = shared.open.lock().unwrap();
            match tracked {
                Some(path) => {
                    if open.len() >= MAX_OPEN_TRACKED {
                        open.clear();
                    }
                    open.insert(
                        key,
                        OpenFile {
                            path,
                            pid,
                            read_reported: false,
                            write_reported: false,
                        },
                    );
                }
                // The kernel reuses file-object addresses: forget any stale entry.
                None => {
                    open.remove(&key);
                }
            }
        }
        EV_READ | EV_WRITE => {
            let Ok(object) = parser.try_parse::<Pointer>("FileObject") else {
                return;
            };
            let mut open = shared.open.lock().unwrap();
            let Some(entry) = open.get_mut(&*object) else {
                return;
            };
            // Only the process that opened the file; this also ignores cache
            // manager read-ahead done by the System process.
            if entry.pid != pid {
                return;
            }
            let (flag, kind) = if id == EV_READ {
                (&mut entry.read_reported, EventKind::Open)
            } else {
                (&mut entry.write_reported, EventKind::Write)
            };
            if *flag {
                return;
            }
            *flag = true;
            let path = entry.path.clone();
            drop(open);
            shared.emit(&path, kind, pid);
        }
        _ => {
            if pid == shared.self_pid {
                return;
            }
            let Ok(name) = parser.try_parse::<String>("FilePath") else {
                return;
            };
            let Some(dos) = shared.dos_path(&name) else {
                return;
            };
            if shared.interesting(&dos) {
                let kind = if id == EV_DELETE_PATH {
                    EventKind::Delete
                } else {
                    EventKind::Rename
                };
                shared.emit(&dos, kind, pid);
            }
        }
    }
}

fn process_callback(shared: &Shared, cache: &ProcessCache, record: &EventRecord, locator: &SchemaLocator) {
    if record.event_id() != EV_PROCESS_START {
        return;
    }
    let Ok(schema) = locator.event_schema(record) else {
        return;
    };
    let parser = Parser::create(record, &schema);
    let Ok(pid) = parser.try_parse::<u32>("ProcessID") else {
        return;
    };
    let ppid = parser.try_parse::<u32>("ParentProcessID").ok();
    let image: Option<String> = parser.try_parse("ImageName").ok();
    let exe = image.as_deref().and_then(|i| shared.dos_path(i)).or(image.clone());
    let name = exe
        .as_deref()
        .map(|e| e.rsplit(['\\', '/']).next().unwrap_or(e).to_string())
        .unwrap_or_else(|| "?".to_string());
    // The process may already be gone; the command line is best effort.
    let cmdline = winproc::command_line(pid);
    cache.record(ProcessInfo {
        pid,
        ppid,
        name,
        exe,
        cmdline,
    });
}

/// Stop a session left behind by a watcher that was killed (ETW sessions
/// outlive the process that created them). Harmless if there is none.
pub fn stop_stale_session() {
    let _ = stop_trace_by_name(SESSION_NAME);
}

/// A running ETW session. Dropping it stops the session.
pub struct EtwSession {
    trace: Option<UserTrace>,
    thread: Option<JoinHandle<()>>,
}

impl EtwSession {
    /// `prefixes`: folders whose file activity should be reported (the user
    /// profile anchors and flare-guard's own folder).
    pub fn start(prefixes: Vec<PathBuf>, cache: ProcessCache, tx: Sender<FileEvent>) -> Result<EtwSession> {
        let norm = |p: &Path| {
            let mut s = p.to_string_lossy().replace('/', "\\").to_lowercase();
            if let Some(rest) = s.strip_prefix("\\\\?\\") {
                s = rest.to_string();
            }
            if !s.ends_with('\\') {
                s.push('\\');
            }
            s
        };
        let shared = Arc::new(Shared {
            devices: RwLock::new(DeviceMap::build()),
            prefixes: prefixes.iter().map(|p| norm(p)).collect(),
            open: Mutex::new(HashMap::new()),
            tx: Mutex::new(tx),
            self_pid: std::process::id(),
        });

        // A session left behind by a crashed run would block the start.
        let _ = stop_trace_by_name(SESSION_NAME);

        let s_file = shared.clone();
        let file_provider = Provider::by_guid(KERNEL_FILE)
            .any(KW_CREATE | KW_READ | KW_WRITE | KW_DELETE_PATH | KW_RENAME_PATH)
            .add_callback(move |record: &EventRecord, locator: &SchemaLocator| file_callback(&s_file, record, locator))
            .build();
        let s_proc = shared.clone();
        let process_provider = Provider::by_guid(KERNEL_PROCESS)
            .any(KW_PROCESS)
            .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
                process_callback(&s_proc, &cache, record, locator)
            })
            .build();

        let props = TraceProperties {
            buffer_size: 256,
            min_buffer: 16,
            max_buffer: 128,
            ..TraceProperties::default()
        };
        let (trace, handle) = UserTrace::new()
            .named(SESSION_NAME.to_string())
            .set_trace_properties(props)
            .isolate_callback_panics()
            .enable(file_provider)
            .enable(process_provider)
            .start()
            .map_err(|e| anyhow!("ETW session could not be started: {e:?}"))?;
        let thread = std::thread::spawn(move || {
            let _ = UserTrace::process_from_handle(handle);
        });
        Ok(EtwSession {
            trace: Some(trace),
            thread: Some(thread),
        })
    }
}

impl Drop for EtwSession {
    fn drop(&mut self) {
        if let Some(trace) = self.trace.take() {
            let _ = trace.stop();
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
