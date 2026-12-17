#![allow(non_snake_case, non_camel_case_types)]

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs::File;
use std::io::Write as _;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

type HANDLE = *mut c_void;
type BOOL = i32;
type DWORD = u32;
type ULONG_PTR = usize;
type LPVOID = *mut c_void;
type SIZE_T = usize;

const INVALID_HANDLE_VALUE: HANDLE = !0usize as HANDLE;
const TH32CS_SNAPPROCESS: DWORD = 2;
const TH32CS_SNAPTHREAD: DWORD = 4;
const TH32CS_SNAPMODULE: DWORD = 8;
const TH32CS_SNAPMODULE32: DWORD = 0x10;
const PROCESS_QUERY_LIMITED_INFORMATION: DWORD = 0x1000;
const SYNCHRONIZE: DWORD = 0x0010_0000;
const PROCESS_VM_OPERATION: DWORD = 0x0008;
const PROCESS_VM_WRITE: DWORD = 0x0020;
const PROCESS_VM_READ: DWORD = 0x0010;
const MEM_COMMIT: DWORD = 0x1000;
const MEM_RESERVE: DWORD = 0x2000;
const PAGE_READWRITE: DWORD = 4;
const THREAD_SET_CONTEXT: DWORD = 0x10;
const THREAD_SUSPEND_RESUME: DWORD = 0x02;
const WAIT_OBJECT_0: DWORD = 0;
const FILE_SHARE_READ: DWORD = 1;
const FILE_SHARE_WRITE: DWORD = 2;
const FILE_SHARE_DELETE: DWORD = 4;
const OPEN_EXISTING: DWORD = 3;
const FILE_ATTRIBUTE_NORMAL: DWORD = 0x80;
const GENERIC_READ: DWORD = 0x8000_0000;
const STD_OUTPUT_HANDLE: DWORD = -11i32 as DWORD;

#[repr(C)]
#[derive(Clone, Copy)]
struct FILETIME { low: DWORD, high: DWORD }

#[repr(C)]
struct PROCESSENTRY32W {
    dwSize: DWORD,
    cntUsage: DWORD,
    th32ProcessID: DWORD,
    th32DefaultHeapID: ULONG_PTR,
    th32ModuleID: DWORD,
    cntThreads: DWORD,
    th32ParentProcessID: DWORD,
    pcPriClassBase: i32,
    dwFlags: DWORD,
    szExeFile: [u16; 260],
}

#[repr(C)]
struct THREADENTRY32 {
    dwSize: DWORD,
    cntUsage: DWORD,
    th32ThreadID: DWORD,
    th32OwnerProcessID: DWORD,
    tpBasePri: i32,
    tpDeltaPri: i32,
    dwFlags: DWORD,
}

#[repr(C)]
struct MODULEENTRY32W {
    dwSize: DWORD,
    th32ModuleID: DWORD,
    th32ProcessID: DWORD,
    GlblcntUsage: DWORD,
    ProccntUsage: DWORD,
    modBaseAddr: *mut u8,
    modBaseSize: DWORD,
    hModule: HANDLE,
    szModule: [u16; 256],
    szExePath: [u16; 260],
}

#[repr(C)]
struct WIN32_FIND_DATAW {
    dwFileAttributes: DWORD,
    ftCreationTime: FILETIME,
    ftLastAccessTime: FILETIME,
    ftLastWriteTime: FILETIME,
    nFileSizeHigh: DWORD,
    nFileSizeLow: DWORD,
    dwReserved0: DWORD,
    dwReserved1: DWORD,
    cFileName: [u16; 260],
    cAlternateFileName: [u16; 14],
}

#[repr(C)]
struct SYSTEMTIME {
    wYear: u16, wMonth: u16, wDayOfWeek: u16, wDay: u16,
    wHour: u16, wMinute: u16, wSecond: u16, wMilliseconds: u16,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateToolhelp32Snapshot(flags: DWORD, pid: DWORD) -> HANDLE;
    fn Process32FirstW(snap: HANDLE, entry: *mut PROCESSENTRY32W) -> BOOL;
    fn Process32NextW(snap: HANDLE, entry: *mut PROCESSENTRY32W) -> BOOL;
    fn Thread32First(snap: HANDLE, entry: *mut THREADENTRY32) -> BOOL;
    fn Thread32Next(snap: HANDLE, entry: *mut THREADENTRY32) -> BOOL;
    fn Module32FirstW(snap: HANDLE, entry: *mut MODULEENTRY32W) -> BOOL;
    fn Module32NextW(snap: HANDLE, entry: *mut MODULEENTRY32W) -> BOOL;
    fn OpenProcess(access: DWORD, inherit: BOOL, pid: DWORD) -> HANDLE;
    fn OpenThread(access: DWORD, inherit: BOOL, tid: DWORD) -> HANDLE;
    fn CloseHandle(handle: HANDLE) -> BOOL;
    fn QueryFullProcessImageNameW(process: HANDLE, flags: DWORD, buf: *mut u16, size: *mut DWORD) -> BOOL;
    fn WaitForSingleObject(handle: HANDLE, ms: DWORD) -> DWORD;
    fn GetExitCodeProcess(process: HANDLE, code: *mut DWORD) -> BOOL;
    fn SuspendThread(thread: HANDLE) -> DWORD;
    fn ResumeThread(thread: HANDLE) -> DWORD;
    fn QueueUserAPC(func: unsafe extern "system" fn(usize), thread: HANDLE, data: usize) -> DWORD;
    fn VirtualAllocEx(process: HANDLE, addr: LPVOID, size: SIZE_T, alloc: DWORD, prot: DWORD) -> LPVOID;
    fn WriteProcessMemory(process: HANDLE, addr: LPVOID, buf: *const c_void, size: SIZE_T, written: *mut SIZE_T) -> BOOL;
    fn GetModuleHandleW(name: *const u16) -> HANDLE;
    fn GetProcAddress(module: HANDLE, name: *const u8) -> LPVOID;
    fn GetTickCount64() -> u64;
    fn Sleep(ms: DWORD);
    fn GetStdHandle(kind: DWORD) -> HANDLE;
    fn WriteFile(file: HANDLE, buf: *const u8, len: DWORD, written: *mut DWORD, ov: *mut c_void) -> BOOL;
    fn GetFullPathNameW(path: *const u16, size: DWORD, buf: *mut u16, file: *mut *mut u16) -> DWORD;
    fn CreateDirectoryW(path: *const u16, attr: *mut c_void) -> BOOL;
    fn GetLocalTime(st: *mut SYSTEMTIME);
    fn GetEnvironmentVariableW(name: *const u16, buf: *mut u16, size: DWORD) -> DWORD;
    fn GetTempPathW(size: DWORD, buf: *mut u16) -> DWORD;
    fn FindFirstFileW(path: *const u16, data: *mut WIN32_FIND_DATAW) -> HANDLE;
    fn FindNextFileW(find: HANDLE, data: *mut WIN32_FIND_DATAW) -> BOOL;
    fn FindClose(find: HANDLE) -> BOOL;
    fn CreateFileW(path: *const u16, access: DWORD, share: DWORD, sec: *const c_void,
        disp: DWORD, flags: DWORD, tmpl: HANDLE) -> HANDLE;
    fn GetFileSizeEx(file: HANDLE, size: *mut i64) -> BOOL;
    fn SetFilePointerEx(file: HANDLE, dist: i64, new: *mut i64, method: DWORD) -> BOOL;
    fn ReadFile(file: HANDLE, buf: *mut u8, len: DWORD, read: *mut DWORD, ov: *mut c_void) -> BOOL;
    fn SetConsoleOutputCP(cp: DWORD) -> BOOL;
}

fn w16(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn wide_str(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

fn base_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn is_loader(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if !lower.contains("\\codex\\app\\bin\\") { return false; }
    let base = base_name(&lower);
    base.len() == 36 && base.ends_with(".exe") &&
        base.as_bytes()[..32].iter().all(|c| c.is_ascii_hexdigit())
}

struct Proc {
    path: String,
    handle: HANDLE,
    roblox: bool,
    loader: bool,
}

#[derive(Clone)]
struct Mod {
    name: String,
    path: String,
}

struct State {
    file: Option<File>,
    exe_dir: PathBuf,
    inject_path: Vec<u16>,
    inject_offset: i64,
    inject_pending: String,
    temps: HashSet<String>,
    procs: HashMap<u32, Proc>,
    checked: HashSet<u32>,
    mods: HashMap<usize, Mod>,
    monitor_pid: u32,
    monitor_on: bool,
    last_monitor: u64,
    last_proc: u64,
    last_temp: u64,
    last_log: u64,
}

impl State {
    fn log(&mut self, line: &str) {
        let mut st = SYSTEMTIME { wYear: 0, wMonth: 0, wDayOfWeek: 0, wDay: 0,
            wHour: 0, wMinute: 0, wSecond: 0, wMilliseconds: 0 };
        unsafe { GetLocalTime(&mut st); }
        let full = format!("[{:02}:{:02}:{:02}.{:03}] {}\n",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, line);
        if let Some(f) = self.file.as_mut() {
            let _ = f.write_all(full.as_bytes());
            let _ = f.flush();
        }
        unsafe {
            let mut written = 0;
            WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), full.as_ptr(), full.len() as DWORD, &mut written, null_mut());
        }
    }

    fn poll_inject(&mut self) {
        unsafe {
            let h = CreateFileW(self.inject_path.as_ptr(), GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, null(),
                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, null_mut());
            if h == INVALID_HANDLE_VALUE { return; }
            let mut size = 0i64;
            if GetFileSizeEx(h, &mut size) == 0 || size <= self.inject_offset {
                CloseHandle(h);
                return;
            }
            SetFilePointerEx(h, self.inject_offset, null_mut(), 0);
            let mut buf = vec![0u8; (size - self.inject_offset) as usize];
            let mut read = 0u32;
            let ok = ReadFile(h, buf.as_mut_ptr(), buf.len() as DWORD, &mut read, null_mut());
            CloseHandle(h);
            if ok == 0 { return; }
            self.inject_offset += read as i64;
            self.inject_pending.push_str(&String::from_utf8_lossy(&buf[..read as usize]));
            let mut lines = Vec::new();
            while let Some(nl) = self.inject_pending.find('\n') {
                let line = self.inject_pending[..nl].trim_end_matches('\r').to_string();
                self.inject_pending.drain(..=nl);
                lines.push(line);
            }
            for line in lines { self.log(&format!("[inject-log] {line}")); }
        }
    }

    fn poll_temp(&mut self, announce: bool) {
        unsafe {
            let mut dir = [0u16; 260];
            let n = GetTempPathW(dir.len() as DWORD, dir.as_mut_ptr());
            if n == 0 || n as usize >= dir.len() { return; }
            let dir_s = wide_str(&dir);
            let pattern = w16(&format!("{dir_s}Emu*.tmp"));
            let mut fd: WIN32_FIND_DATAW = std::mem::zeroed();
            let find = FindFirstFileW(pattern.as_ptr(), &mut fd);
            let mut now = HashSet::new();
            if find != INVALID_HANDLE_VALUE {
                loop {
                    let name = wide_str(&fd.cFileName);
                    let path = format!("{dir_s}{name}");
                    now.insert(path.clone());
                    if announce && !self.temps.contains(&path) {
                        let size = ((fd.nFileSizeHigh as u64) << 32) | fd.nFileSizeLow as u64;
                        self.log(&format!("[temp+] {path} size={size}"));
                    }
                    if FindNextFileW(find, &mut fd) == 0 { break; }
                }
                FindClose(find);
            }
            if announce {
                let removed: Vec<String> = self.temps.difference(&now).cloned().collect();
                for p in removed {
                    self.log(&format!("[temp-] {p}"));
                }
            }
            self.temps = now;
        }
    }

    fn poll_modules(&mut self, pid: u32, initial: bool) {
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
            if snap == INVALID_HANDLE_VALUE { return; }
            let mut now: HashMap<usize, Mod> = HashMap::new();
            let mut me: MODULEENTRY32W = std::mem::zeroed();
            me.dwSize = std::mem::size_of::<MODULEENTRY32W>() as DWORD;
            let mut ok = Module32FirstW(snap, &mut me);
            while ok != 0 {
                now.insert(me.modBaseAddr as usize, Mod {
                    name: wide_str(&me.szModule),
                    path: wide_str(&me.szExePath),
                });
                ok = Module32NextW(snap, &mut me);
            }
            CloseHandle(snap);

            if !initial {
                let mut msgs = Vec::new();
                for (base, m) in &now {
                    if !self.mods.contains_key(base) && injected_mod(m) {
                        msgs.push(format!("[module+] pid={pid} name={} base=0x{:X} path={}", m.name, base, m.path));
                    }
                }
                for (base, m) in &self.mods {
                    if !now.contains_key(base) && injected_mod(m) {
                        msgs.push(format!("[module-] pid={pid} name={} base=0x{:X} path={}", m.name, base, m.path));
                    }
                }
                for msg in msgs { self.log(&msg); }
            }
            self.mods = now;
        }
    }

    fn module_present(&self, pid: u32, name: &str) -> bool {
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
            if snap == INVALID_HANDLE_VALUE { return false; }
            let mut me: MODULEENTRY32W = std::mem::zeroed();
            me.dwSize = std::mem::size_of::<MODULEENTRY32W>() as DWORD;
            let mut ok = Module32FirstW(snap, &mut me);
            let mut found = false;
            while ok != 0 {
                if wide_str(&me.szModule).eq_ignore_ascii_case(name) { found = true; break; }
                ok = Module32NextW(snap, &mut me);
            }
            CloseHandle(snap);
            found
        }
    }

    fn inject_monitor(&self, pid: u32) {
        unsafe {
            let hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ, 0, pid);
            if hp.is_null() { return; }
            let dll = w16(&self.exe_dir.join("monitor_hook.dll").to_string_lossy());
            let bytes = dll.len() * 2;
            let remote = VirtualAllocEx(hp, null_mut(), bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if !remote.is_null() && WriteProcessMemory(hp, remote, dll.as_ptr() as *const c_void, bytes, null_mut()) != 0 {
                let k32 = GetModuleHandleW(w16("kernel32.dll").as_ptr());
                let proc_addr = GetProcAddress(k32, b"LoadLibraryW\0".as_ptr());
                if !proc_addr.is_null() {
                    let ll: unsafe extern "system" fn(usize) = std::mem::transmute(proc_addr);
                    let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
                    if snap != INVALID_HANDLE_VALUE {
                        let mut te: THREADENTRY32 = std::mem::zeroed();
                        te.dwSize = std::mem::size_of::<THREADENTRY32>() as DWORD;
                        let mut ok = Thread32First(snap, &mut te);
                        while ok != 0 {
                            if te.th32OwnerProcessID == pid {
                                let th = OpenThread(THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME, 0, te.th32ThreadID);
                                if !th.is_null() {
                                    if SuspendThread(th) != DWORD::MAX {
                                        QueueUserAPC(ll, th, remote as usize);
                                        ResumeThread(th);
                                    }
                                    CloseHandle(th);
                                }
                            }
                            ok = Thread32Next(snap, &mut te);
                        }
                        CloseHandle(snap);
                    }
                }
            }
            CloseHandle(hp);
        }
    }

    fn poll_monitor(&mut self) {
        if self.monitor_pid == 0 || self.monitor_on { return; }
        let now = unsafe { GetTickCount64() };
        if now - self.last_monitor < 300 { return; }
        self.last_monitor = now;
        if self.module_present(self.monitor_pid, "monitor_hook.dll") {
            self.monitor_on = true;
            return;
        }
        self.inject_monitor(self.monitor_pid);
    }

    fn start_proc(&mut self, pid: u32, ppid: u32, path: String) {
        let roblox = base_name(&path).eq_ignore_ascii_case("RobloxPlayerBeta.exe");
        let loader = is_loader(&path);
        let handle = unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid)
        };
        if roblox {
            self.log(&format!("[roblox+] pid={pid} path={path}"));
            self.mods.clear();
            self.poll_modules(pid, true);
            self.monitor_pid = pid;
            self.monitor_on = false;
            self.last_monitor = 0;
        } else if loader {
            self.log(&format!("[loader+] pid={pid} ppid={ppid} path={path}"));
        }
        self.procs.insert(pid, Proc { path, handle, roblox, loader });
    }

    fn poll_procs(&mut self) {
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE { return; }
            let mut alive = HashSet::new();
            let mut pe: PROCESSENTRY32W = std::mem::zeroed();
            pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as DWORD;
            let mut ok = Process32FirstW(snap, &mut pe);
            let mut new_procs: Vec<(u32, u32, String)> = Vec::new();
            while ok != 0 {
                let pid = pe.th32ProcessID;
                alive.insert(pid);
                if !self.procs.contains_key(&pid) && !self.checked.contains(&pid) {
                    let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                    if !h.is_null() {
                        let mut buf = [0u16; 260];
                        let mut len = buf.len() as DWORD;
                        if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0 {
                            let path = String::from_utf16_lossy(&buf[..len as usize]);
                            self.checked.insert(pid);
                            if base_name(&path).eq_ignore_ascii_case("RobloxPlayerBeta.exe") || is_loader(&path) {
                                new_procs.push((pid, pe.th32ParentProcessID, path));
                            }
                        }
                        CloseHandle(h);
                    }
                }
                ok = Process32NextW(snap, &mut pe);
            }
            CloseHandle(snap);
            for (pid, ppid, path) in new_procs { self.start_proc(pid, ppid, path); }

            let pids: Vec<u32> = self.procs.keys().copied().collect();
            for pid in pids {
                let (gone, exit_code) = {
                    let p = &self.procs[&pid];
                    let mut code = 0u32;
                    let mut gone = !alive.contains(&pid);
                    if !p.handle.is_null() && WaitForSingleObject(p.handle, 0) == WAIT_OBJECT_0 {
                        GetExitCodeProcess(p.handle, &mut code);
                        gone = true;
                    }
                    (gone, code)
                };
                if !gone { continue; }
                let p = self.procs.remove(&pid).unwrap();
                if p.loader {
                    self.log(&format!("[loader-] pid={pid} exit={exit_code}"));
                } else if p.roblox {
                    self.log(&format!("[roblox-] pid={pid} exit={exit_code}"));
                    if self.monitor_pid == pid { self.monitor_pid = 0; self.monitor_on = false; }
                }
                if !p.handle.is_null() { CloseHandle(p.handle); }
                self.checked.remove(&pid);
                let _ = p.path;
            }
        }
    }
}

fn injected_mod(m: &Mod) -> bool {
    let p = m.path.to_ascii_lowercase();
    p.contains("\\temp\\") ||
        m.name.to_ascii_lowercase().starts_with("emu") ||
        m.name.eq_ignore_ascii_case("Module.dll")
}

fn main() {
    unsafe { SetConsoleOutputCP(65001); }
    let exe = std::env::current_exe().unwrap_or_default();
    let exe_dir = exe.parent().map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));

    let mut trace_dir = std::env::current_dir().unwrap_or_else(|_| exe_dir.clone()).join("trace");
    unsafe {
        let wide = w16(&trace_dir.to_string_lossy());
        let mut full = [0u16; 260];
        let n = GetFullPathNameW(wide.as_ptr(), full.len() as DWORD, full.as_mut_ptr(), null_mut());
        if n > 0 && (n as usize) < full.len() { trace_dir = PathBuf::from(wide_str(&full)); }
        CreateDirectoryW(wide.as_ptr(), null_mut());
    }

    let mut st = SYSTEMTIME { wYear: 0, wMonth: 0, wDayOfWeek: 0, wDay: 0,
        wHour: 0, wMinute: 0, wSecond: 0, wMilliseconds: 0 };
    unsafe { GetLocalTime(&mut st); }
    let log_path = trace_dir.join(format!(
        "codex-trace-{:04}{:02}{:02}-{:02}{:02}{:02}.log",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond));

    let mut la = [0u16; 260];
    let la_n = unsafe { GetEnvironmentVariableW(w16("LOCALAPPDATA").as_ptr(), la.as_mut_ptr(), la.len() as DWORD) } as usize;
    let inject_path = w16(&format!("{}\\Codex\\app\\bin\\log.txt", wide_str(&la[..la_n.max(1)])));

    let mut inject_offset = 0i64;
    unsafe {
        let h = CreateFileW(inject_path.as_ptr(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, null(),
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, null_mut());
        if h != INVALID_HANDLE_VALUE {
            GetFileSizeEx(h, &mut inject_offset);
            CloseHandle(h);
        }
    }

    let mut state = State {
        file: File::create(&log_path).ok(),
        exe_dir,
        inject_path,
        inject_offset,
        inject_pending: String::new(),
        temps: HashSet::new(),
        procs: HashMap::new(),
        checked: HashSet::new(),
        mods: HashMap::new(),
        monitor_pid: 0,
        monitor_on: false,
        last_monitor: 0,
        last_proc: 0,
        last_temp: 0,
        last_log: 0,
    };
    state.log(&format!("trace log: {}", log_path.display()));
    state.poll_temp(false);
    state.log("watching for injection");

    loop {
        let now = unsafe { GetTickCount64() };
        state.poll_monitor();
        if now - state.last_proc >= 50 {
            state.last_proc = now;
            state.poll_procs();
            if state.monitor_pid != 0 {
                let pid = state.monitor_pid;
                state.poll_modules(pid, false);
            }
        }
        if now - state.last_temp >= 100 { state.last_temp = now; state.poll_temp(true); }
        if now - state.last_log >= 100 { state.last_log = now; state.poll_inject(); }
        unsafe { Sleep(25); }
    }
}
