//! Screenshots and MP4 recordings of the remote screen.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use windows::Win32::Media::MediaFoundation::*;
use windows::Win32::System::Com::*;
use windows::core::HSTRING;

pub const FPS: u32 = 30;

/// A copy of the remote screen: R, G, B, 255.
pub struct Picture {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

impl Picture {
    pub fn save_png(&self, path: &Path) -> Result<()> {
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder)?;
        }
        image::save_buffer_with_format(
            path,
            &self.rgba,
            self.width,
            self.height,
            image::ColorType::Rgba8,
            image::ImageFormat::Png,
        )
        .context("Could not save the picture")
    }

    /// A small JPEG for the device library.
    pub fn save_preview(&self, path: &Path) -> Result<()> {
        let full = image::RgbaImage::from_raw(self.width, self.height, self.rgba.clone()).context("No picture yet")?;
        let (w, h) =
            (self.width.min(960), (self.height as u64 * self.width.min(960) as u64 / self.width.max(1) as u64) as u32);
        let small = image::imageops::resize(&full, w.max(1), h.max(1), image::imageops::FilterType::Triangle);
        let rgb = image::DynamicImage::ImageRgba8(small).into_rgb8();
        let mut bytes = vec![];
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut bytes, 82).encode_image(&rgb)?;
        crate::store::write_atomic(path, &bytes)
    }
}

pub struct Recorder {
    send: Option<SyncSender<(Instant, Picture)>>,
    worker: Option<JoinHandle<Result<()>>>,
    pub path: PathBuf,
    pub started: Instant,
}

impl Recorder {
    /// The video keeps this size; if the screen changes size later, the
    /// picture is fitted inside it.
    pub fn start(path: PathBuf, width: u32, height: u32) -> Result<Recorder> {
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder)?;
        }
        let (send, receive) = sync_channel(4);
        let (ready, is_ready) = sync_channel(1);
        let (file, started) = (path.clone(), Instant::now());
        let worker = std::thread::Builder::new().name("recorder".into()).spawn(move || {
            let writer = unsafe {
                CoInitializeEx(None, COINIT_MULTITHREADED).ok().and_then(|_| MFStartup(MF_VERSION, MFSTARTUP_LITE))
            }
            .map_err(anyhow::Error::from)
            .and_then(|_| Writer::new(&file, width & !1, height & !1));
            match writer {
                Ok(writer) => {
                    ready.send(Ok(())).ok();
                    writer.run(receive, started)
                }
                Err(e) => {
                    ready.send(Err(anyhow!("{e:#}"))).ok();
                    Err(e)
                }
            }
        })?;
        is_ready.recv().context("The recorder stopped")?.context("Windows could not start a video")?;
        Ok(Recorder { send: Some(send), worker: Some(worker), path, started })
    }

    /// Hands over a frame. Skips it if the encoder is behind, never waits.
    pub fn push(&self, picture: Picture) -> bool {
        let Some(send) = &self.send else { return false };
        !matches!(send.try_send((Instant::now(), picture)), Err(TrySendError::Disconnected(_)))
    }

    pub fn finish(mut self) -> Result<PathBuf> {
        self.send = None;
        self.worker.take().unwrap().join().map_err(|_| anyhow!("The recorder stopped"))??;
        Ok(self.path.clone())
    }
}

struct Writer {
    sink: IMFSinkWriter,
    stream: u32,
    width: u32,
    height: u32,
}

impl Writer {
    fn new(path: &Path, width: u32, height: u32) -> Result<Writer> {
        unsafe {
            let sink = MFCreateSinkWriterFromURL(&HSTRING::from(path.as_os_str()), None, None)?;
            let pair = |a: u32, b: u32| (a as u64) << 32 | b as u64;
            let base = |sub: &windows::core::GUID| -> Result<IMFMediaType> {
                let t = MFCreateMediaType()?;
                t.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
                t.SetGUID(&MF_MT_SUBTYPE, sub)?;
                t.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)?;
                t.SetUINT64(&MF_MT_FRAME_SIZE, pair(width, height))?;
                t.SetUINT64(&MF_MT_FRAME_RATE, pair(FPS, 1))?;
                t.SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, pair(1, 1))?;
                Ok(t)
            };
            let output = base(&MFVideoFormat_H264)?;
            // Roughly 8 Mbit/s for a full HD screen keeps text sharp
            let rate = (width as u64 * height as u64 * 4).clamp(1_500_000, 20_000_000);
            output.SetUINT32(&MF_MT_AVG_BITRATE, rate as u32)?;
            let stream = sink.AddStream(&output)?;
            let input = base(&MFVideoFormat_NV12)?;
            sink.SetInputMediaType(stream, &input, None)?;
            sink.BeginWriting()?;
            Ok(Writer { sink, stream, width, height })
        }
    }

    fn write(&self, nv12: &[u8], from: i64, length: i64) -> Result<()> {
        unsafe {
            let buffer = MFCreateMemoryBuffer(nv12.len() as u32)?;
            let mut data = std::ptr::null_mut();
            buffer.Lock(&mut data, None, None)?;
            std::ptr::copy_nonoverlapping(nv12.as_ptr(), data, nv12.len());
            buffer.Unlock()?;
            buffer.SetCurrentLength(nv12.len() as u32)?;
            let sample = MFCreateSample()?;
            sample.AddBuffer(&buffer)?;
            sample.SetSampleTime(from)?;
            sample.SetSampleDuration(length)?;
            self.sink.WriteSample(self.stream, &sample)?;
        }
        Ok(())
    }

    /// Repeats the last frame through still moments, so the video runs at
    /// the speed things really happened.
    fn run(self, frames: Receiver<(Instant, Picture)>, started: Instant) -> Result<()> {
        const TICK: i64 = 10_000_000 / FPS as i64;
        let mut last: Option<Vec<u8>> = None;
        let mut index = 0i64;
        loop {
            let due = started + Duration::from_nanos((index * TICK * 100) as u64);
            let next = frames.recv_timeout(due.saturating_duration_since(Instant::now()));
            use std::sync::mpsc::RecvTimeoutError::*;
            match next {
                Ok((_, picture)) => {
                    last = Some(self.convert(picture));
                    continue;
                }
                Err(Timeout) => {}
                Err(Disconnected) => break,
            }
            if let Some(frame) = &last {
                self.write(frame, index * TICK, TICK)?;
            }
            index += 1;
        }
        if let Some(frame) = &last {
            self.write(frame, index * TICK, TICK)?;
        }
        unsafe { self.sink.Finalize().context("Could not finish the video") }
    }

    fn convert(&self, p: Picture) -> Vec<u8> {
        let (w, h) = (self.width, self.height);
        if p.width & !1 == w && p.height & !1 == h {
            return nv12(&p.rgba, p.width as usize, w as usize, h as usize);
        }
        let source = image::RgbaImage::from_raw(p.width, p.height, p.rgba).unwrap();
        let scale = (w as f64 / p.width as f64).min(h as f64 / p.height as f64);
        let (sw, sh) = ((p.width as f64 * scale) as u32, (p.height as f64 * scale) as u32);
        let small = image::imageops::resize(&source, sw.max(1), sh.max(1), image::imageops::FilterType::Triangle);
        let mut canvas = image::RgbaImage::from_pixel(w, h, image::Rgba([0, 0, 0, 255]));
        image::imageops::replace(&mut canvas, &small, ((w - sw) / 2) as i64, ((h - sh) / 2) as i64);
        nv12(&canvas, w as usize, w as usize, h as usize)
    }
}

/// RGBA to the format video encoders take (BT.709, studio range).
fn nv12(rgba: &[u8], stride: usize, w: usize, h: usize) -> Vec<u8> {
    let mut out = vec![0; w * h * 3 / 2];
    let (luma, chroma) = out.split_at_mut(w * h);
    for y in 0..h {
        let row = &rgba[y * stride * 4..][..w * 4];
        for (px, l) in row.chunks_exact(4).zip(&mut luma[y * w..][..w]) {
            let (r, g, b) = (px[0] as i32, px[1] as i32, px[2] as i32);
            *l = (16 + ((47 * r + 157 * g + 16 * b + 128) >> 8)) as u8;
        }
    }
    for y in 0..h / 2 {
        let (a, b) = (&rgba[2 * y * stride * 4..][..w * 4], &rgba[(2 * y + 1) * stride * 4..][..w * 4]);
        let row = &mut chroma[y * w..][..w];
        for x in 0..w / 2 {
            let i = x * 8;
            let sum = |c: usize| (a[i + c] as i32 + a[i + 4 + c] as i32 + b[i + c] as i32 + b[i + 4 + c] as i32) / 4;
            let (r, g, bl) = (sum(0), sum(1), sum(2));
            row[2 * x] = (128 + ((-26 * r - 86 * g + 112 * bl + 128) >> 8)) as u8;
            row[2 * x + 1] = (128 + ((112 * r - 102 * g - 10 * bl + 128) >> 8)) as u8;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colours() {
        let px = |c: [u8; 4]| nv12(&c.repeat(4), 2, 2, 2);
        assert_eq!(px([0, 0, 0, 255]), [16, 16, 16, 16, 128, 128]);
        let white = px([255, 255, 255, 255]);
        assert!((234..=236).contains(&white[0]) && white[4] == 128 && white[5] == 128, "{white:?}");
        let red = px([255, 0, 0, 255]);
        assert!(red[5] > 230 && red[4] < 110, "{red:?}");
    }

    #[test]
    fn makes_a_video() {
        let path = std::env::temp_dir().join(format!("dvnc-rec-{}.mp4", std::process::id()));
        let r = Recorder::start(path.clone(), 321, 240).unwrap();
        for i in 0..12u32 {
            // Size changes half way through, as when the remote screen is resized
            let (w, h) = if i < 6 { (321, 240) } else { (200, 300) };
            r.push(Picture { width: w, height: h, rgba: [i as u8 * 20, 90, 200, 255].repeat((w * h) as usize) });
            std::thread::sleep(Duration::from_millis(60));
        }
        r.finish().unwrap();
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(&bytes[4..8], b"ftyp");
        assert!(bytes.windows(4).any(|w| w == b"moov") && bytes.windows(4).any(|w| w == b"avc1"));
    }
}
