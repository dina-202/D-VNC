//! Safe wrapper over `dvnc_engine.dll`, TigerVNC's connection core.

// The keyboard functions take window handles and an opaque value, and never look behind them
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::net::TcpStream;
use std::os::windows::io::IntoRawSocket;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::{Context, Result, anyhow};
use zeroize::Zeroizing;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Picture {
    /// 0-9 JPEG quality, -1 lossless, -2 adapts to the line.
    pub quality: i32,
    pub compress: i32,
    /// 0 full, 1 256 colours, 2 64 colours.
    pub colour: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Stats {
    pub bytes_in: u64,
    pub updates: u64,
    pub pixels: u64,
    pub line_bps: u64,
    pub width: i32,
    pub height: i32,
    pub can_resize: i32,
    encoding: [c_char; 32],
}

impl Stats {
    pub fn encoding(&self) -> String {
        text(self.encoding.as_ptr())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseReason {
    Local,
    Remote,
    Auth,
    Cancelled,
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityKind {
    Certificate,
    HostKey,
}

pub struct Login {
    pub username: String,
    pub password: Zeroizing<String>,
}

/// A borrowed view of the remote screen: R, G, B, unused.
pub struct Frame<'a> {
    pub pixels: &'a [u8],
    pub stride: usize,
    pub width: i32,
    pub height: i32,
    pub rects: &'a [Rect],
}

/// Called on the session's own thread. `credentials` and `identity` may block.
pub trait Events: Send + Sync + 'static {
    fn connected(&self, name: &str, security: &str, secure: bool);
    fn closed(&self, reason: CloseReason, message: &str);
    fn credentials(&self, need_user: bool, secure: bool) -> Option<Login>;
    fn identity(&self, kind: IdentityKind, sha256: &str, details: &str) -> bool;
    fn resized(&self, width: i32, height: i32);
    fn frame(&self, frame: Frame<'_>);
    fn cursor(&self, width: i32, height: i32, hot: (i32, i32), rgba: &[u8]);
    fn clipboard(&self, text: &str);
    fn renamed(&self, _name: &str) {}
    fn bell(&self) {}
    fn leds(&self, _state: u32) {}
}

#[repr(C)]
struct Callbacks {
    user: *mut c_void,
    connected: extern "C" fn(*mut c_void, *const c_char, *const c_char, c_int),
    closed: extern "C" fn(*mut c_void, c_int, *const c_char),
    credentials: extern "C" fn(*mut c_void, c_int, c_int, *mut c_char, usize, *mut c_char, usize) -> c_int,
    identity: extern "C" fn(*mut c_void, c_int, *const c_char, *const c_char) -> c_int,
    resized: extern "C" fn(*mut c_void, c_int, c_int),
    frame: extern "C" fn(*mut c_void, *const u8, c_int, c_int, c_int, *const Rect, c_int),
    cursor: extern "C" fn(*mut c_void, c_int, c_int, c_int, c_int, *const u8),
    clipboard: extern "C" fn(*mut c_void, *const c_char),
    name: extern "C" fn(*mut c_void, *const c_char),
    bell: extern "C" fn(*mut c_void),
    leds: extern "C" fn(*mut c_void, u32),
}

type Raw = *mut c_void;
pub type KeySink = extern "C" fn(*mut c_void, c_int, u32, u32, c_int);

struct Api {
    open: unsafe extern "C" fn(usize, *const c_char, *const c_char, c_int, Picture, Callbacks) -> Raw,
    close: unsafe extern "C" fn(Raw),
    pointer: unsafe extern "C" fn(Raw, c_int, c_int, u32),
    key: unsafe extern "C" fn(Raw, c_int, u32, u32, c_int),
    release_keys: unsafe extern "C" fn(Raw),
    offer_clipboard: unsafe extern "C" fn(Raw, *const c_char),
    set_picture: unsafe extern "C" fn(Raw, Picture),
    resize_remote: unsafe extern "C" fn(Raw, c_int, c_int),
    refresh: unsafe extern "C" fn(Raw),
    get_stats: unsafe extern "C" fn(Raw, *mut Stats),
    keysym_from_unicode: unsafe extern "C" fn(u32) -> u32,
    keyboard_start: unsafe extern "C" fn(KeySink, *mut c_void),
    keyboard_message: unsafe extern "C" fn(*mut c_void, u32, usize, isize, u32) -> c_int,
    keyboard_reset: unsafe extern "C" fn(),
    keyboard_set_leds: unsafe extern "C" fn(u32),
    keyboard_grab: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    _library: libloading::Library,
}

static API: OnceLock<Api> = OnceLock::new();

fn api() -> &'static Api {
    API.get().expect("engine::load() runs before anything else")
}

/// Where the engine lives: a folder beside the app, or the development build.
pub fn default_folder() -> PathBuf {
    if let Some(folder) = std::env::var_os("DVNC_ENGINE_DIR") {
        return folder.into();
    }
    std::env::current_exe().ok().and_then(|p| Some(p.parent()?.join("engine"))).unwrap_or_default()
}

/// Loads the engine by full path, so a stray DLL elsewhere is never picked up.
pub fn load(folder: &Path) -> Result<()> {
    if API.get().is_some() {
        return Ok(());
    }
    use libloading::os::windows::{LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, Library};
    let path = folder.join("dvnc_engine.dll");
    let library: libloading::Library =
        unsafe { Library::load_with_flags(&path, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32) }
            .with_context(|| format!("Could not load {}", path.display()))?
            .into();
    macro_rules! symbol {
        ($name:literal) => {
            unsafe { *library.get(concat!($name, "\0").as_bytes()).context($name)? }
        };
    }
    let api = Api {
        open: symbol!("dvnc_open"),
        close: symbol!("dvnc_close"),
        pointer: symbol!("dvnc_pointer"),
        key: symbol!("dvnc_key"),
        release_keys: symbol!("dvnc_release_keys"),
        offer_clipboard: symbol!("dvnc_offer_clipboard"),
        set_picture: symbol!("dvnc_set_picture"),
        resize_remote: symbol!("dvnc_resize_remote"),
        refresh: symbol!("dvnc_refresh"),
        get_stats: symbol!("dvnc_get_stats"),
        keysym_from_unicode: symbol!("dvnc_keysym_from_unicode"),
        keyboard_start: symbol!("dvnc_keyboard_start"),
        keyboard_message: symbol!("dvnc_keyboard_message"),
        keyboard_reset: symbol!("dvnc_keyboard_reset"),
        keyboard_set_leds: symbol!("dvnc_keyboard_set_leds"),
        keyboard_grab: symbol!("dvnc_keyboard_grab"),
        _library: library,
    };
    let _ = API.set(api);
    Ok(())
}

/// Types that encrypt everything and prove who the server is.
pub const ENCRYPTED_ONLY: &str = "RA2_256,X509Plain,X509Vnc,X509None";
/// Adds the older types. The app warns before a password goes over one of these.
pub const ANY: &str = "RA2_256,RA2,X509Plain,X509Vnc,X509None,TLSPlain,TLSVnc,TLSNone,\
RA2ne_256,RA2ne,DH,Plain,VncAuth,None";

struct Owner(Box<dyn Events>);

/// A live connection. Dropping it hangs up and waits for its thread.
pub struct Session {
    raw: Raw,
    owner: *mut Owner,
}

// The engine queues every call onto the session's thread.
unsafe impl Send for Session {}
unsafe impl Sync for Session {}

impl Session {
    pub fn open(
        socket: TcpStream,
        server_id: &str,
        security_types: &str,
        audio: bool,
        picture: Picture,
        events: impl Events,
    ) -> Result<Session> {
        socket.set_nodelay(true).ok();
        let server = CString::new(server_id)?;
        let types = CString::new(security_types)?;
        let owner = Box::into_raw(Box::new(Owner(Box::new(events))));
        let callbacks = Callbacks {
            user: owner.cast(),
            connected: on_connected,
            closed: on_closed,
            credentials: on_credentials,
            identity: on_identity,
            resized: on_resized,
            frame: on_frame,
            cursor: on_cursor,
            clipboard: on_clipboard,
            name: on_name,
            bell: on_bell,
            leds: on_leds,
        };
        let raw = unsafe {
            (api().open)(
                socket.into_raw_socket() as usize,
                server.as_ptr(),
                types.as_ptr(),
                audio as c_int,
                picture,
                callbacks,
            )
        };
        if raw.is_null() {
            unsafe { drop(Box::from_raw(owner)) };
            return Err(anyhow!("The viewer engine could not start a session"));
        }
        Ok(Session { raw, owner })
    }

    pub fn pointer(&self, x: i32, y: i32, buttons: u32) {
        unsafe { (api().pointer)(self.raw, x, y, buttons) }
    }
    pub fn key(&self, system: i32, code: u32, keysym: u32, down: bool) {
        unsafe { (api().key)(self.raw, system, code, keysym, down as c_int) }
    }
    pub fn release_keys(&self) {
        unsafe { (api().release_keys)(self.raw) }
    }
    pub fn offer_clipboard(&self, text: &str) {
        if let Ok(text) = CString::new(text.replace('\0', "").replace("\r\n", "\n")) {
            unsafe { (api().offer_clipboard)(self.raw, text.as_ptr()) }
        }
    }
    pub fn set_picture(&self, picture: Picture) {
        unsafe { (api().set_picture)(self.raw, picture) }
    }
    pub fn resize_remote(&self, width: i32, height: i32) {
        unsafe { (api().resize_remote)(self.raw, width, height) }
    }
    pub fn refresh(&self) {
        unsafe { (api().refresh)(self.raw) }
    }
    pub fn stats(&self) -> Stats {
        let mut stats = unsafe { std::mem::zeroed() };
        unsafe { (api().get_stats)(self.raw, &mut stats) };
        stats
    }

    /// Presses the keys in order, then lets go in reverse.
    pub fn chord(&self, keysyms: &[u32]) {
        for (i, &sym) in keysyms.iter().enumerate() {
            self.key(0x1000 + i as i32, 0, sym, true);
        }
        for i in (0..keysyms.len()).rev() {
            self.key(0x1000 + i as i32, 0, 0, false);
        }
    }

    /// Types text as key presses, for places that refuse a paste.
    pub fn type_text(&self, text: &str) {
        for c in text.chars() {
            let sym = match c {
                '\r' => continue,
                '\n' => 0xff0d,
                '\t' => 0xff09,
                c => keysym(c),
            };
            if sym != 0 {
                self.chord(&[sym]);
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        unsafe {
            (api().close)(self.raw);
            drop(Box::from_raw(self.owner));
        }
    }
}

pub fn keysym(c: char) -> u32 {
    unsafe { (api().keysym_from_unicode)(c as u32) }
}
pub fn keyboard_start(sink: KeySink, user: *mut c_void) {
    unsafe { (api().keyboard_start)(sink, user) }
}
pub fn keyboard_message(hwnd: *mut c_void, msg: u32, w: usize, l: isize, time: u32) -> bool {
    unsafe { (api().keyboard_message)(hwnd, msg, w, l, time) != 0 }
}
pub fn keyboard_reset() {
    unsafe { (api().keyboard_reset)() }
}
pub fn keyboard_set_leds(state: u32) {
    unsafe { (api().keyboard_set_leds)(state) }
}
pub fn keyboard_grab(hwnd: *mut c_void, on: bool) -> bool {
    unsafe { (api().keyboard_grab)(hwnd, on as c_int) != 0 }
}

fn text(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

fn events<'a>(user: *mut c_void) -> &'a dyn Events {
    unsafe { &*(*user.cast::<Owner>()).0 }
}

fn put(out: *mut c_char, size: usize, value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() >= size || bytes.contains(&0) {
        return false;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out.cast(), bytes.len());
        *out.add(bytes.len()) = 0;
    }
    true
}

extern "C" fn on_connected(u: *mut c_void, name: *const c_char, sec: *const c_char, secure: c_int) {
    events(u).connected(&text(name), &text(sec), secure != 0);
}
extern "C" fn on_closed(u: *mut c_void, reason: c_int, message: *const c_char) {
    let reason = match reason {
        0 => CloseReason::Local,
        1 => CloseReason::Remote,
        2 => CloseReason::Auth,
        3 => CloseReason::Cancelled,
        _ => CloseReason::Error,
    };
    events(u).closed(reason, &text(message));
}
extern "C" fn on_credentials(
    u: *mut c_void,
    need_user: c_int,
    secure: c_int,
    name: *mut c_char,
    name_size: usize,
    pass: *mut c_char,
    pass_size: usize,
) -> c_int {
    match events(u).credentials(need_user != 0, secure != 0) {
        Some(login) => (put(name, name_size, &login.username) && put(pass, pass_size, &login.password)) as c_int,
        None => 0,
    }
}
extern "C" fn on_identity(u: *mut c_void, kind: c_int, sha256: *const c_char, details: *const c_char) -> c_int {
    let kind = if kind == 1 { IdentityKind::Certificate } else { IdentityKind::HostKey };
    events(u).identity(kind, &text(sha256), &text(details)) as c_int
}
extern "C" fn on_resized(u: *mut c_void, w: c_int, h: c_int) {
    events(u).resized(w, h);
}
extern "C" fn on_frame(
    u: *mut c_void,
    pixels: *const u8,
    stride: c_int,
    width: c_int,
    height: c_int,
    rects: *const Rect,
    count: c_int,
) {
    let (stride, rows) = (stride as usize, height as usize);
    let frame = unsafe {
        Frame {
            pixels: std::slice::from_raw_parts(pixels, stride * rows),
            stride,
            width,
            height,
            rects: std::slice::from_raw_parts(rects, count as usize),
        }
    };
    events(u).frame(frame);
}
extern "C" fn on_cursor(u: *mut c_void, w: c_int, h: c_int, x: c_int, y: c_int, rgba: *const u8) {
    let size = (w * h * 4) as usize;
    let data = if size == 0 { &[][..] } else { unsafe { std::slice::from_raw_parts(rgba, size) } };
    events(u).cursor(w, h, (x, y), data);
}
extern "C" fn on_clipboard(u: *mut c_void, value: *const c_char) {
    events(u).clipboard(&text(value));
}
extern "C" fn on_name(u: *mut c_void, name: *const c_char) {
    events(u).renamed(&text(name));
}
extern "C" fn on_bell(u: *mut c_void) {
    events(u).bell();
}
extern "C" fn on_leds(u: *mut c_void, state: u32) {
    events(u).leds(state);
}
