#![windows_subsystem = "windows"]

mod desk;

use desk::control::{Control, control};
use desk::{AppWindow, win};
use dvnc::{engine, store::Store};
use glow::HasContext;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use slint::winit_030::{EventResult, WinitWindowAccessor, winit::event::WindowEvent};
use slint::{CloseRequestResponse, ComponentHandle, GraphicsAPI, RenderingState};

fn main() {
    // Started by an agent: only pass its requests on to the open app
    let args: Vec<String> = std::env::args().collect();
    if let [_, flag, code, ..] = &args[..]
        && flag == "--mcp"
    {
        let failed = dvnc::mcp::run(code.clone()).is_err();
        std::process::exit(failed as i32);
    }
    if let Err(e) = run() {
        eprintln!("{e:#}");
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title("D-VNC could not start")
            .set_description(format!("{e:#}"))
            .show();
        std::process::exit(1);
    }
}

fn run() -> anyhow::Result<()> {
    let folder = Store::default_folder();
    if !win::first_to_open(&folder) {
        return Ok(());
    }
    engine::load(&engine::default_folder())?;
    let (store, warning) = Store::open(folder)?;
    let tasks = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;

    slint::BackendSelector::new().backend_name("winit".into()).renderer_name("skia-opengl".into()).select()?;
    let window = AppWindow::new()?;
    if let Some([x, y, w, h]) = store.settings().window
        && win::on_a_monitor(x, y, w)
    {
        window.window().set_position(slint::PhysicalPosition::new(x, y));
        window.window().set_size(slint::PhysicalSize::new(w.max(400) as u32, h.max(300) as u32));
    }
    if store.settings().maximized {
        window.window().set_maximized(true);
    }

    let app = Control::start(&window, store, tasks.handle().clone());
    if let Some(text) = warning {
        app.problem(&text);
    }

    let mut painter = None;
    window.window().set_rendering_notifier(move |state, api| match (state, api) {
        (RenderingState::RenderingSetup, GraphicsAPI::NativeOpenGL { get_proc_address }) => {
            let gl = unsafe { glow::Context::from_loader_function_cstr(|name| get_proc_address(name)) };
            unsafe { gl.get_error() };
            painter = Some(desk::screen::Painter::new(gl));
        }
        (RenderingState::BeforeRendering, _) => {
            if let (Some(painter), Some(c)) = (painter.as_mut(), control()) {
                c.paint(painter);
            }
        }
        #[cfg(debug_assertions)]
        (RenderingState::AfterRendering, _) => {
            if let Some(painter) = painter.as_ref() {
                painter.save_if_asked();
            }
        }
        (RenderingState::RenderingTeardown, _) => painter = None,
        _ => {}
    })?;

    window.window().on_winit_window_event(|_, event| {
        if let (WindowEvent::DroppedFile(path), Some(c)) = (event, control()) {
            c.dropped(path.clone());
        }
        EventResult::Propagate
    });
    window.window().on_close_requested(|| {
        if let Some(c) = control() {
            remember_window(&c);
            c.shut();
        }
        CloseRequestResponse::HideWindow
    });

    let weak = window.as_weak();
    slint::spawn_local(async move {
        let Some(window) = weak.upgrade() else { return };
        let Ok(native) = window.window().winit_window().await else { return };
        let Ok(RawWindowHandle::Win32(handle)) = native.window_handle().map(|h| h.as_raw()) else { return };
        drop(native);
        let (hwnd, Some(c)) = (handle.hwnd.get(), control()) else { return };
        c.hwnd.set(hwnd);
        win::watch(hwnd, Control::message);
        engine::keyboard_start(desk::session::key_sink, std::ptr::null_mut());
        c.apply_theme();
        if let Some(address) = std::env::args().nth(1) {
            c.app(|a| a.invoke_connect_address(address.into()));
        }
    })?;

    window.run()?;
    desk::agents::finish_ending();
    Ok(())
}

fn remember_window(c: &Control) {
    let window = c.window();
    let window = window.window();
    let (at, size) = (window.position(), window.size());
    let normal = !window.is_maximized() && !window.is_fullscreen() && !window.is_minimized();
    c.saved(c.store.borrow_mut().change_settings(|s| {
        s.maximized = window.is_maximized();
        if normal {
            s.window = Some([at.x, at.y, size.width as i32, size.height as i32]);
        }
    }));
}
