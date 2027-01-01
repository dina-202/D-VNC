//! The remote screen on its way from the engine's thread to the graphics card.

use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

use dvnc::engine::{Frame, Rect};
use dvnc::record::Picture;
use glow::HasContext;

#[derive(Default)]
struct Buffer {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
    dirty: Vec<Rect>,
}

#[derive(Default)]
pub struct Screen {
    buffer: Mutex<Buffer>,
    /// When a repaint was asked for that hasn't happened yet, or 0.
    waiting: AtomicU64,
    pub frames: AtomicU64,
}

impl Screen {
    /// Copies in what changed. True when the window should be woken to draw it.
    pub fn take(&self, frame: Frame<'_>) -> bool {
        let (w, h) = (frame.width.max(0) as u32, frame.height.max(0) as u32);
        if w == 0 || h == 0 {
            return false;
        }
        let whole = [Rect { x: 0, y: 0, w: w as i32, h: h as i32 }];
        let mut buffer = self.buffer.lock().unwrap();
        let mut rects = frame.rects;
        if (buffer.width, buffer.height) != (w, h) {
            buffer.width = w;
            buffer.height = h;
            buffer.rgba = vec![0; w as usize * h as usize * 4];
            buffer.dirty.clear();
            rects = &whole;
        }
        let line = w as usize * 4;
        for r in rects {
            let Some(r) = clip(*r, w, h) else { continue };
            let (x, bytes) = (r.x as usize * 4, r.w as usize * 4);
            for y in r.y as usize..(r.y + r.h) as usize {
                let from = &frame.pixels[y * frame.stride + x..][..bytes];
                let to = &mut buffer.rgba[y * line + x..][..bytes];
                for (to, from) in to.chunks_exact_mut(4).zip(from.chunks_exact(4)) {
                    let pixel = u32::from_le_bytes([from[0], from[1], from[2], from[3]]) | 0xff00_0000;
                    to.copy_from_slice(&pixel.to_le_bytes());
                }
            }
            buffer.dirty.push(r);
        }
        if buffer.dirty.len() > 64 {
            let all = buffer.dirty.iter().copied().reduce(join).unwrap();
            buffer.dirty = vec![all];
        }
        drop(buffer);
        self.frames.fetch_add(1, Ordering::Relaxed);
        let now = clock();
        let free = self.waiting.compare_exchange(0, now, Ordering::AcqRel, Ordering::Acquire).is_ok();
        free || self.overdue()
    }

    /// The window system can lose a repaint, for example while the window
    /// changes to full screen. True, once, when it is time to ask again.
    pub fn overdue(&self) -> bool {
        let (since, now) = (self.waiting.load(Ordering::Acquire), clock());
        since != 0
            && now > since + 100
            && self.waiting.compare_exchange(since, now, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    pub fn picture(&self) -> Option<Picture> {
        let buffer = self.buffer.lock().unwrap();
        (buffer.width > 0).then(|| Picture { width: buffer.width, height: buffer.height, rgba: buffer.rgba.clone() })
    }
}

/// Milliseconds since the app started, never 0.
fn clock() -> u64 {
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);
    START.elapsed().as_millis() as u64 + 1
}

fn clip(r: Rect, w: u32, h: u32) -> Option<Rect> {
    let (x, y) = (r.x.max(0), r.y.max(0));
    let (right, bottom) = ((r.x + r.w).min(w as i32), (r.y + r.h).min(h as i32));
    (right > x && bottom > y).then(|| Rect { x, y, w: right - x, h: bottom - y })
}

fn join(a: Rect, b: Rect) -> Rect {
    let (x, y) = (a.x.min(b.x), a.y.min(b.y));
    Rect { x, y, w: (a.x + a.w).max(b.x + b.w) - x, h: (a.y + a.h).max(b.y + b.h) - y }
}

/// The texture the interface draws the remote screen from.
pub struct Painter {
    gl: glow::Context,
    texture: Option<(glow::NativeTexture, u32, u32)>,
}

impl Painter {
    /// For tests without a visible desktop: writes the window's raw pixels,
    /// bottom row first, to DVNC_SHOT each time that file has been taken away.
    #[cfg(debug_assertions)]
    pub fn save_if_asked(&self) {
        let Some(path) = std::env::var_os("DVNC_SHOT").map(std::path::PathBuf::from) else { return };
        if path.exists() {
            return;
        }
        let mut view = [0i32; 4];
        unsafe {
            self.gl.get_parameter_i32_slice(glow::VIEWPORT, &mut view);
            let mut pixels = vec![0u8; (view[2] * view[3] * 4) as usize];
            let to = glow::PixelPackData::Slice(Some(&mut pixels));
            self.gl.read_pixels(0, 0, view[2], view[3], glow::RGBA, glow::UNSIGNED_BYTE, to);
            pixels.extend([view[2] as u32, view[3] as u32].iter().flat_map(|n| n.to_le_bytes()));
            let part = path.with_extension("part");
            if std::fs::write(&part, pixels).is_ok() {
                std::fs::rename(part, path).ok();
            }
        }
    }

    pub fn new(gl: glow::Context) -> Painter {
        Painter { gl, texture: None }
    }

    /// Uploads what changed. Returns the image when its size is new or `wanted`.
    pub fn paint(&mut self, screen: &Screen, wanted: bool) -> Option<slint::Image> {
        screen.waiting.store(0, Ordering::Release);
        let mut buffer = screen.buffer.lock().unwrap();
        let (w, h) = (buffer.width, buffer.height);
        if w == 0 || buffer.dirty.is_empty() {
            return None;
        }
        let gl = &self.gl;
        let mut fresh = false;
        // The renderer remembers the state it left behind, so put it all back.
        unsafe {
            let texture =
                NonZeroU32::new(gl.get_parameter_i32(glow::TEXTURE_BINDING_2D) as u32).map(glow::NativeTexture);
            let unpack =
                NonZeroU32::new(gl.get_parameter_i32(glow::PIXEL_UNPACK_BUFFER_BINDING) as u32).map(glow::NativeBuffer);
            let keep =
                [glow::UNPACK_ROW_LENGTH, glow::UNPACK_SKIP_PIXELS, glow::UNPACK_SKIP_ROWS, glow::UNPACK_ALIGNMENT]
                    .map(|name| (name, gl.get_parameter_i32(name)));
            if unpack.is_some() {
                gl.bind_buffer(glow::PIXEL_UNPACK_BUFFER, None);
            }
            gl.pixel_store_i32(glow::UNPACK_ROW_LENGTH, w as i32);
            gl.pixel_store_i32(glow::UNPACK_SKIP_PIXELS, 0);
            gl.pixel_store_i32(glow::UNPACK_SKIP_ROWS, 0);
            gl.pixel_store_i32(glow::UNPACK_ALIGNMENT, 4);

            if self.texture.is_none_or(|(_, tw, th)| (tw, th) != (w, h)) {
                if let Some((old, ..)) = self.texture.take() {
                    gl.delete_texture(old);
                }
                if let Ok(new) = gl.create_texture() {
                    gl.bind_texture(glow::TEXTURE_2D, Some(new));
                    for (name, value) in [
                        (glow::TEXTURE_MIN_FILTER, glow::LINEAR),
                        (glow::TEXTURE_MAG_FILTER, glow::LINEAR),
                        (glow::TEXTURE_WRAP_S, glow::CLAMP_TO_EDGE),
                        (glow::TEXTURE_WRAP_T, glow::CLAMP_TO_EDGE),
                    ] {
                        gl.tex_parameter_i32(glow::TEXTURE_2D, name, value as i32);
                    }
                    gl.tex_image_2d(
                        glow::TEXTURE_2D,
                        0,
                        glow::RGBA8 as i32,
                        w as i32,
                        h as i32,
                        0,
                        glow::RGBA,
                        glow::UNSIGNED_BYTE,
                        glow::PixelUnpackData::Slice(Some(&buffer.rgba)),
                    );
                    self.texture = Some((new, w, h));
                    fresh = true;
                }
            } else if let Some((texture, ..)) = self.texture {
                gl.bind_texture(glow::TEXTURE_2D, Some(texture));
                for r in &buffer.dirty {
                    let from = (r.y as usize * w as usize + r.x as usize) * 4;
                    gl.tex_sub_image_2d(
                        glow::TEXTURE_2D,
                        0,
                        r.x,
                        r.y,
                        r.w,
                        r.h,
                        glow::RGBA,
                        glow::UNSIGNED_BYTE,
                        glow::PixelUnpackData::Slice(Some(&buffer.rgba[from..])),
                    );
                }
            }

            gl.bind_texture(glow::TEXTURE_2D, texture);
            for (name, value) in keep {
                gl.pixel_store_i32(name, value);
            }
            if unpack.is_some() {
                gl.bind_buffer(glow::PIXEL_UNPACK_BUFFER, unpack);
            }
        }
        buffer.dirty.clear();
        let (texture, ..) = self.texture.filter(|_| fresh || wanted)?;
        Some(unsafe { slint::BorrowedOpenGLTextureBuilder::new_gl_2d_rgba_texture(texture.0, (w, h).into()) }.build())
    }

    pub fn forget(&mut self) {
        if let Some((texture, ..)) = self.texture.take() {
            unsafe { self.gl.delete_texture(texture) };
        }
    }
}

impl Drop for Painter {
    fn drop(&mut self) {
        self.forget();
    }
}
