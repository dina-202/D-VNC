//! The parts of Windows the interface toolkit doesn't cover.

use std::ffi::c_void;
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Dwm::*;
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::DataExchange::*;
use windows::Win32::System::Memory::*;
use windows::Win32::System::Ole::CF_UNICODETEXT;
use windows::Win32::System::Registry::*;
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{BOOL, HSTRING, PCWSTR, w};

pub type Handler = fn(isize, u32, usize, isize) -> Option<isize>;

/// Lets `handler` see the window's messages first. Returning a value ends them there.
pub fn watch(hwnd: isize, handler: Handler) {
    unsafe {
        let hwnd = HWND(hwnd as _);
        let _ = SetWindowSubclass(hwnd, Some(subclass), 1, handler as usize);
        AddClipboardFormatListener(hwnd).ok();
    }
}

unsafe extern "system" fn subclass(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM, _id: usize, data: usize) -> LRESULT {
    let handler: Handler = unsafe { std::mem::transmute(data) };
    match handler(hwnd.0 as isize, msg, w.0, l.0) {
        Some(result) => LRESULT(result),
        None => unsafe { DefSubclassProc(hwnd, msg, w, l) },
    }
}

/// Colours the title bar to match. `colour` is 0xRRGGBB.
pub fn paint_title_bar(hwnd: isize, dark: bool, back: u32, ink: u32) {
    let bgr = |c: u32| (c & 0xff) << 16 | c & 0xff00 | c >> 16;
    let set = |what: DWMWINDOWATTRIBUTE, value: u32| unsafe {
        // Older versions of Windows simply keep their own colours
        DwmSetWindowAttribute(HWND(hwnd as _), what, &value as *const u32 as *const c_void, 4).ok();
    };
    set(DWMWA_USE_IMMERSIVE_DARK_MODE, dark as u32);
    set(DWMWA_CAPTION_COLOR, bgr(back));
    set(DWMWA_BORDER_COLOR, bgr(back));
    set(DWMWA_TEXT_COLOR, bgr(ink));
}

pub fn windows_is_dark() -> bool {
    let (mut value, mut size) = (1u32, 4u32);
    unsafe {
        let _ = RegGetValueW(
            HKEY_CURRENT_USER,
            w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
            w!("AppsUseLightTheme"),
            RRF_RT_REG_DWORD,
            None,
            Some(&mut value as *mut u32 as *mut c_void),
            Some(&mut size),
        );
    }
    value == 0
}

/// False when Windows is set to skip animations.
pub fn animations() -> bool {
    let mut on = BOOL(1);
    unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            Some(&mut on as *mut _ as *mut c_void),
            Default::default(),
        )
        .ok();
    }
    on.as_bool()
}

pub fn clipboard_serial() -> u32 {
    unsafe { GetClipboardSequenceNumber() }
}

struct Clipboard;
impl Clipboard {
    fn open(hwnd: isize) -> Option<Clipboard> {
        // Another program may hold it for a moment
        for _ in 0..5 {
            if unsafe { OpenClipboard(Some(HWND(hwnd as _))) }.is_ok() {
                return Some(Clipboard);
            }
            std::thread::sleep(std::time::Duration::from_millis(4));
        }
        None
    }
}
impl Drop for Clipboard {
    fn drop(&mut self) {
        unsafe { CloseClipboard().ok() };
    }
}

/// The clipboard's text, unless a password manager marked it as private.
pub fn clipboard_text(hwnd: isize) -> Option<String> {
    unsafe {
        let private = RegisterClipboardFormatW(w!("ExcludeClipboardContentFromMonitorProcessing"));
        if IsClipboardFormatAvailable(private).is_ok() {
            return None;
        }
        IsClipboardFormatAvailable(CF_UNICODETEXT.0 as u32).ok()?;
        let _open = Clipboard::open(hwnd)?;
        let handle = HGLOBAL(GetClipboardData(CF_UNICODETEXT.0 as u32).ok()?.0);
        let text = GlobalLock(handle) as *const u16;
        if text.is_null() {
            return None;
        }
        let most = GlobalSize(handle) / 2;
        let all = std::slice::from_raw_parts(text, most);
        let text = String::from_utf16_lossy(&all[..all.iter().position(|c| *c == 0).unwrap_or(most)]);
        let _ = GlobalUnlock(handle);
        Some(text).filter(|t| !t.is_empty())
    }
}

/// Marks the text so that clipboard history and a connected Pi leave it alone.
pub fn set_private_text(hwnd: isize, text: &str) -> bool {
    put_clipboard_text(hwnd, text, true)
}
pub fn set_clipboard_text(hwnd: isize, text: &str) -> bool {
    put_clipboard_text(hwnd, text, false)
}
fn put_clipboard_text(hwnd: isize, text: &str, private: bool) -> bool {
    let text: Vec<u16> = text.replace("\r\n", "\n").replace('\n', "\r\n").encode_utf16().chain([0]).collect();
    unsafe {
        let Some(_open) = Clipboard::open(hwnd) else { return false };
        EmptyClipboard().ok();
        let Ok(memory) = GlobalAlloc(GMEM_MOVEABLE, text.len() * 2) else { return false };
        let to = GlobalLock(memory) as *mut u16;
        if to.is_null() {
            return false;
        }
        std::ptr::copy_nonoverlapping(text.as_ptr(), to, text.len());
        let _ = GlobalUnlock(memory);
        if private && let Ok(mark) = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 4) {
            let format = RegisterClipboardFormatW(w!("ExcludeClipboardContentFromMonitorProcessing"));
            SetClipboardData(format, Some(HANDLE(mark.0))).ok();
        }
        // Windows owns the memory once this succeeds
        SetClipboardData(CF_UNICODETEXT.0 as u32, Some(HANDLE(memory.0))).is_ok()
    }
}

/// A mouse pointer made from the Pi's own.
pub struct Pointer(HCURSOR);

impl Pointer {
    pub fn new(width: i32, height: i32, hot: (i32, i32), rgba: &[u8]) -> Option<Pointer> {
        if width <= 0
            || height <= 0
            || rgba.len() < (width * height * 4) as usize
            || rgba.chunks_exact(4).all(|p| p[3] == 0)
        {
            return Some(Pointer::dot());
        }
        unsafe {
            let info = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: width,
                    biHeight: -height,
                    biPlanes: 1,
                    biBitCount: 32,
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut bits: *mut c_void = std::ptr::null_mut();
            let colour = CreateDIBSection(None, &info, DIB_RGB_COLORS, &mut bits, None, 0).ok()?;
            let out = std::slice::from_raw_parts_mut(bits as *mut u8, (width * height * 4) as usize);
            for (to, from) in out.chunks_exact_mut(4).zip(rgba.chunks_exact(4)) {
                to.copy_from_slice(&[from[2], from[1], from[0], from[3]]);
            }
            let mask = CreateBitmap(width, height, 1, 1, None);
            let icon = ICONINFO {
                fIcon: BOOL(0),
                xHotspot: hot.0.clamp(0, width - 1) as u32,
                yHotspot: hot.1.clamp(0, height - 1) as u32,
                hbmMask: mask,
                hbmColor: colour,
            };
            let made = CreateIconIndirect(&icon);
            let _ = DeleteObject(colour.into());
            let _ = DeleteObject(mask.into());
            Some(Pointer(HCURSOR(made.ok()?.0)))
        }
    }

    /// Shown when the Pi hides its pointer, so yours is never lost.
    fn dot() -> Pointer {
        let mut rgba = vec![0u8; 5 * 5 * 4];
        for (i, p) in rgba.chunks_exact_mut(4).enumerate() {
            let edge = i % 5 == 0 || i % 5 == 4 || i / 5 == 0 || i / 5 == 4;
            p.copy_from_slice(if edge { &[255, 255, 255, 255] } else { &[0, 0, 0, 255] });
        }
        Pointer::new(5, 5, (2, 2), &rgba).unwrap_or(Pointer(HCURSOR::default()))
    }

    pub fn show(&self) {
        unsafe { SetCursor(Some(self.0)) };
    }
}

impl Drop for Pointer {
    fn drop(&mut self) {
        unsafe { DestroyCursor(self.0).ok() };
    }
}

/// Opens a file's folder with the file picked out, or a folder itself.
pub fn reveal(path: &Path) {
    let mut explorer = std::process::Command::new("explorer.exe");
    if path.is_dir() {
        explorer.arg(path);
    } else {
        use std::os::windows::process::CommandExt;
        explorer.raw_arg(format!("/select,\"{}\"", path.display()));
    }
    explorer.spawn().ok();
}

pub fn downloads() -> PathBuf {
    unsafe {
        SHGetKnownFolderPath(&FOLDERID_Downloads, KF_FLAG_DEFAULT, None)
            .ok()
            .and_then(|p| {
                let text = p.to_string().ok();
                windows::Win32::System::Com::CoTaskMemFree(Some(p.0 as _));
                text
            })
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(std::env::var_os("USERPROFILE").unwrap_or_default()).join("Downloads"))
    }
}

/// True if a window placed here would be on a monitor.
pub fn on_a_monitor(x: i32, y: i32, width: i32) -> bool {
    let bar = RECT { left: x + 40, top: y + 5, right: x + width - 40, bottom: y + 30 };
    !unsafe { MonitorFromRect(&bar, MONITOR_DEFAULTTONULL) }.is_invalid()
}

fn show_message() -> u32 {
    unsafe { RegisterWindowMessageW(w!("D-VNC.Show")) }
}

pub fn is_show_request(msg: u32) -> bool {
    msg == show_message()
}

/// False when D-VNC is already open; the open one is brought forward instead.
pub fn first_to_open(folder: &Path) -> bool {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut hash = DefaultHasher::new();
    folder.hash(&mut hash);
    let name = HSTRING::from(format!("Local\\D-VNC-{:x}", hash.finish()));
    unsafe {
        // Kept for the life of the app on purpose
        let made = CreateMutexW(None, false, PCWSTR(name.as_ptr()));
        if made.is_ok() && GetLastError() == ERROR_ALREADY_EXISTS {
            AllowSetForegroundWindow(ASFW_ANY).ok();
            PostMessageW(Some(HWND_BROADCAST), show_message(), WPARAM(0), LPARAM(0)).ok();
            return false;
        }
    }
    true
}

pub fn bring_forward(hwnd: isize) {
    unsafe {
        let hwnd = HWND(hwnd as _);
        if IsIconic(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        }
        let _ = SetForegroundWindow(hwnd);
    }
}

/// Blinks the taskbar button until the window is looked at.
pub fn call_attention(hwnd: isize) {
    if !has_focus(hwnd) {
        let info = FLASHWINFO {
            cbSize: size_of::<FLASHWINFO>() as u32,
            hwnd: HWND(hwnd as _),
            dwFlags: FLASHW_TRAY | FLASHW_TIMERNOFG,
            ..Default::default()
        };
        let _ = unsafe { FlashWindowEx(&info) };
    }
}

pub fn has_focus(hwnd: isize) -> bool {
    unsafe { GetForegroundWindow() == HWND(hwnd as _) }
}

pub fn message_time() -> u32 {
    unsafe { GetMessageTime() as u32 }
}

pub fn key_down(key: windows::Win32::UI::Input::KeyboardAndMouse::VIRTUAL_KEY) -> bool {
    unsafe { windows::Win32::UI::Input::KeyboardAndMouse::GetKeyState(key.0 as i32) < 0 }
}
