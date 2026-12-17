#![allow(non_snake_case)]

use std::ffi::c_void;
use std::fmt::Write as _;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicPtr, Ordering};

type LoadLibraryWFn = unsafe extern "system" fn(*const u16) -> *mut c_void;
static REAL: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn VirtualProtect(addr: *mut c_void, size: usize, prot: u32, old: *mut u32) -> i32;
    fn FlushInstructionCache(process: *mut c_void, addr: *mut c_void, size: usize) -> i32;
    fn GetCurrentProcess() -> *mut c_void;
    fn GetEnvironmentVariableW(name: *const u16, buf: *mut u16, size: u32) -> u32;
    fn CreateFileW(path: *const u16, access: u32, share: u32, sec: *const c_void,
        disp: u32, flags: u32, tmpl: *mut c_void) -> *mut c_void;
    fn WriteFile(file: *mut c_void, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn GetLastError() -> u32;
    fn SetLastError(err: u32);
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

unsafe fn wide_len(p: *const u16) -> usize {
    let mut n = 0;
    while n < 2048 && *p.add(n) != 0 { n += 1; }
    n
}

unsafe fn interesting(path: *const u16) -> bool {
    let s = std::slice::from_raw_parts(path, wide_len(path));
    let lower: Vec<u16> = s.iter().map(|&c| if (b'A' as u16..=b'Z' as u16).contains(&c) { c + 32 } else { c }).collect();
    let has = |needle: &[u16]| lower.windows(needle.len()).any(|w| w == needle);
    let temp = [b'\\' as u16, b't' as u16, b'e' as u16, b'm' as u16, b'p' as u16, b'\\' as u16];
    let emu = [b'e' as u16, b'm' as u16, b'u' as u16];
    let module = "module.dll".encode_utf16().collect::<Vec<_>>();
    has(&temp) || has(&emu) || has(&module)
}

unsafe fn append_log(path: *const u16, module: *mut c_void, err: u32) {
    let text = String::from_utf16_lossy(std::slice::from_raw_parts(path, wide_len(path)));
    let mut line = String::new();
    let _ = write!(line, "LoadLibraryW | path={} | returned=0x{:X} | GetLastError() = {}\r\n", text, module as usize, err);

    let mut base = [0u16; 260];
    let n = GetEnvironmentVariableW(wide("LOCALAPPDATA").as_ptr(), base.as_mut_ptr(), base.len() as u32) as usize;
    if n == 0 || n >= base.len() { return; }
    let mut full: Vec<u16> = base[..n].to_vec();
    full.extend("\\Codex\\app\\bin\\log.txt".encode_utf16());
    full.push(0);

    let file = CreateFileW(full.as_ptr(), 4, 7, null_mut(), 4, 0x80, null_mut());
    if file == !0usize as *mut c_void { return; }
    let mut written = 0u32;
    WriteFile(file, line.as_ptr(), line.len() as u32, &mut written, null_mut());
    CloseHandle(file);
}

unsafe extern "system" fn hook(path: *const u16) -> *mut c_void {
    let real = REAL.load(Ordering::SeqCst);
    if real.is_null() { return null_mut(); }
    let real: LoadLibraryWFn = std::mem::transmute(real);
    let module = real(path);
    let err = GetLastError();
    if !path.is_null() && interesting(path) {
        append_log(path, module, err);
    }
    SetLastError(err);
    module
}

unsafe fn install() {
    let k32 = GetModuleHandleW(wide("kernel32.dll").as_ptr());
    let fnp = GetProcAddress(k32, b"LoadLibraryW\0".as_ptr()) as *mut u8;
    if fnp.is_null() { return; }
    let head = std::slice::from_raw_parts(fnp, 7);
    if head[0] != 0x48 || head[1] != 0xFF || head[2] != 0x25 { return; }
    let disp = i32::from_le_bytes([head[3], head[4], head[5], head[6]]);
    let slot = fnp.offset(7 + disp as isize) as *mut *mut c_void;
    let mut old = 0u32;
    if VirtualProtect(slot as *mut c_void, 8, 4, &mut old) == 0 { return; }
    REAL.store(*slot, Ordering::SeqCst);
    *slot = hook as *const () as usize as *mut c_void;
    VirtualProtect(slot as *mut c_void, 8, old, &mut old);
    FlushInstructionCache(GetCurrentProcess(), slot as *mut c_void, 8);
}

#[no_mangle]
pub extern "system" fn DllMain(_: *mut c_void, reason: u32, _: *mut c_void) -> i32 {
    if reason == 1 { unsafe { install(); } }
    1
}
