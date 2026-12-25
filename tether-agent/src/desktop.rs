#[cfg(feature = "desktop")]
use jpeg_encoder::{ColorType, Encoder as JpegEncoder};
#[cfg(feature = "desktop")]
use openh264::encoder::{
    BitRate, Complexity, Encoder as H264Encoder, EncoderConfig, FrameRate,
    FrameType as H264FrameType, QpRange, RateControlMode, UsageType,
};
#[cfg(feature = "desktop")]
use openh264::formats::{BgraSliceU8, RgbaSliceU8, YUVBuffer};
#[cfg(feature = "desktop")]
use openh264::{OpenH264API, Timestamp};
#[cfg(feature = "desktop")]
use tether_core::{FrameType, DESKTOP_WIRE_CODEC_H264, DESKTOP_WIRE_CODEC_JPEG_TILES};
use tether_core::{ClientMessage, DesktopCodec, MonitorInfo, WireFrame};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(feature = "desktop")]
use std::thread;
#[cfg(feature = "desktop")]
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// 256x256 tiles keep small desktop updates (typing, menus, cursor hover) tiny while
/// cutting per-tile JPEG header + browser `createImageBitmap` overhead by ~3.4x vs 128x128.
#[cfg(feature = "desktop")]
const TILE_SIZE: u32 = 256;

/// Default maximum capture width (1080p) so 1440p/4K displays stream smoothly out of the box
/// unless the operator explicitly selects "Native" (0) in the session toolbar.
pub const DEFAULT_MAX_WIDTH: u16 = 1920;

#[cfg(feature = "desktop")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PixelFormat {
    Bgra,
    Rgba,
}

#[cfg(all(feature = "desktop", target_os = "linux"))]
fn has_graphical_display() -> bool {
    std::env::var_os("DISPLAY")
        .map(|v| !v.is_empty())
        .unwrap_or(false)
        || std::env::var_os("WAYLAND_DISPLAY")
            .map(|v| !v.is_empty())
            .unwrap_or(false)
}

#[cfg(all(feature = "desktop", not(target_os = "linux")))]
fn has_graphical_display() -> bool {
    true
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct DesktopParams {
    pub monitor_index: usize,
    pub codec: DesktopCodec,
    pub quality: u8,
    pub fps: u8,
    pub max_width: u16,
    pub force_keyframe: bool,
}

pub struct ActiveDesktop {
    pub session_id: u32,
    stop_flag: Arc<AtomicBool>,
    streaming_active: Arc<AtomicBool>,
    params: Arc<Mutex<DesktopParams>>,
}

impl ActiveDesktop {
    pub fn update(
        &self,
        monitor_index: Option<usize>,
        codec: Option<DesktopCodec>,
        quality: Option<u8>,
        fps: Option<u8>,
        max_width: Option<u16>,
    ) {
        if let Ok(mut g) = self.params.lock() {
            if let Some(m) = monitor_index {
                if g.monitor_index != m {
                    g.monitor_index = m;
                    g.force_keyframe = true;
                }
            }
            if let Some(c) = codec {
                if g.codec != c {
                    g.codec = c;
                    g.force_keyframe = true;
                }
            }
            if let Some(q) = quality {
                g.quality = q.clamp(30, 95);
            }
            if let Some(f) = fps {
                g.fps = f.clamp(2, 60);
            }
            if let Some(mw) = max_width {
                let normalized = normalize_max_width(mw);
                if g.max_width != normalized {
                    g.max_width = normalized;
                    g.force_keyframe = true;
                }
            }
        }
    }

    pub fn request_keyframe(&self) {
        if let Ok(mut g) = self.params.lock() {
            g.force_keyframe = true;
        }
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        self.streaming_active.store(false, Ordering::SeqCst);
    }
}

impl Drop for ActiveDesktop {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn normalize_max_width(raw: u16) -> u16 {
    if raw == 0 {
        0 // Native resolution (no scaling)
    } else {
        raw.clamp(640, 3840)
    }
}

#[cfg(not(feature = "desktop"))]
pub fn enumerate_monitors() -> Result<Vec<MonitorInfo>, String> {
    Err("Remote desktop capture is disabled in this headless client build".to_string())
}

#[cfg(feature = "desktop")]
pub fn enumerate_monitors() -> Result<Vec<MonitorInfo>, String> {
    #[cfg(windows)]
    crate::win_service::sync_thread_to_input_desktop();
    if !has_graphical_display() {
        return Err(
            "No graphical display session detected (DISPLAY/WAYLAND_DISPLAY unset)".to_string(),
        );
    }
    let monitors = xcap::Monitor::all().map_err(|e| format!("Failed to list monitors: {}", e))?;
    let mut out = Vec::with_capacity(monitors.len());
    for (idx, m) in monitors.into_iter().enumerate() {
        let name = m.name().unwrap_or_else(|_| format!("Monitor {}", idx + 1));
        let x = m.x().unwrap_or(0);
        let y = m.y().unwrap_or(0);
        let width = m.width().unwrap_or(0);
        let height = m.height().unwrap_or(0);
        let is_primary = m.is_primary().unwrap_or(idx == 0);
        let scale_factor = m.scale_factor().unwrap_or(1.0);
        if width > 0 && height > 0 {
            out.push(MonitorInfo {
                index: idx,
                name,
                x,
                y,
                width,
                height,
                is_primary,
                scale_factor,
            });
        }
    }
    Ok(out)
}

pub fn start_desktop_capture(
    session_id: u32,
    initial_params: DesktopParams,
    control_tx: mpsc::Sender<WireFrame>,
    video_tx: mpsc::Sender<WireFrame>,
    active_monitor_bounds: Arc<Mutex<Option<MonitorInfo>>>,
    streaming_active: Arc<AtomicBool>,
) -> ActiveDesktop {
    let stop_flag = Arc::new(AtomicBool::new(false));
    let params = Arc::new(Mutex::new(initial_params));
    streaming_active.store(true, Ordering::SeqCst);

    #[cfg(feature = "desktop")]
    {
        let stop_clone = Arc::clone(&stop_flag);
        let params_clone = Arc::clone(&params);
        let streaming_clone = Arc::clone(&streaming_active);

        thread::spawn(move || {
            run_capture_loop(
                session_id,
                stop_clone,
                params_clone,
                control_tx,
                video_tx,
                active_monitor_bounds,
            );
            streaming_clone.store(false, Ordering::SeqCst);
        });
    }

    #[cfg(not(feature = "desktop"))]
    {
        let _ = (video_tx, active_monitor_bounds);
        streaming_active.store(false, Ordering::SeqCst);
        send_desktop_error(
            &control_tx,
            session_id,
            "Remote desktop is not included in headless client builds (use File Transfer or Terminal)",
        );
    }

    ActiveDesktop {
        session_id,
        stop_flag,
        streaming_active,
        params,
    }
}

#[cfg(feature = "desktop")]
struct JpegScratch {
    tile_buf: Vec<u8>,
    jpeg_buf: Vec<u8>,
    tiles_data: Vec<u8>,
    dirty_coords: Vec<(u32, u32, u32, u32)>,
}

#[cfg(feature = "desktop")]
impl JpegScratch {
    fn new() -> Self {
        Self {
            tile_buf: Vec::with_capacity((TILE_SIZE * TILE_SIZE * 4) as usize),
            jpeg_buf: Vec::with_capacity(64 * 1024),
            tiles_data: Vec::with_capacity(128 * 1024),
            dirty_coords: Vec::with_capacity(64),
        }
    }
}

#[cfg(feature = "desktop")]
fn compute_target_dims(src_w: u32, src_h: u32, max_width: u16, even_dims: bool) -> (u32, u32) {
    let (mut dst_w, mut dst_h) = if max_width > 0 && src_w > (max_width as u32) {
        let mw = max_width as u32;
        let scaled_h = (((src_h as u64) * (mw as u64)) + ((src_w as u64) / 2)) / (src_w as u64);
        (mw, (scaled_h as u32).max(2))
    } else {
        (src_w, src_h)
    };
    if even_dims {
        dst_w &= !1;
        dst_h &= !1;
    }
    (dst_w, dst_h)
}

/// Fast nearest/stride downscale (or even-crop) of a 32-bit BGRA/RGBA frame into a reusable buffer.
/// Precomputes the X lookup table once per call so the inner loop performs zero integer divisions.
#[cfg(feature = "desktop")]
fn scale_or_crop_pixels(
    src: &[u8],
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
    x_lut: &mut Vec<usize>,
    dst: &mut Vec<u8>,
) {
    let sw = src_w as usize;
    let sh = src_h as usize;
    let dw = dst_w as usize;
    let dh = dst_h as usize;
    let needed = dw * dh * 4;
    if dst.len() != needed {
        dst.resize(needed, 0);
    }

    // Fast path: pure even-dimension crop (e.g., odd 1365 -> 1364)
    if dw <= sw && dh <= sh && (sw - dw) <= 1 && (sh - dh) <= 1 {
        let row_bytes = dw * 4;
        let src_stride = sw * 4;
        for row in 0..dh {
            let s_off = row * src_stride;
            let d_off = row * row_bytes;
            dst[d_off..d_off + row_bytes].copy_from_slice(&src[s_off..s_off + row_bytes]);
        }
        return;
    }

    x_lut.clear();
    x_lut.reserve(dw);
    for dx in 0..dw {
        let sx = (((dx as u64) * (sw as u64)) / (dw as u64)).min((sw - 1) as u64) as usize;
        x_lut.push(sx * 4);
    }

    let src_stride = sw * 4;
    let dst_stride = dw * 4;
    for dy in 0..dh {
        let sy = (((dy as u64) * (sh as u64)) / (dh as u64)).min((sh - 1) as u64) as usize;
        let s_row = &src[sy * src_stride..(sy + 1) * src_stride];
        let d_row = &mut dst[dy * dst_stride..(dy + 1) * dst_stride];
        for (dx, &sx_off) in x_lut.iter().enumerate() {
            let d_off = dx * 4;
            d_row[d_off..d_off + 4].copy_from_slice(&s_row[sx_off..sx_off + 4]);
        }
    }
}

#[cfg(feature = "desktop")]
fn build_h264_encoder(quality: u8, fps: u8) -> Result<H264Encoder, openh264::Error> {
    let q = quality.clamp(30, 95);
    let bps = ((q as u32) * 55_000).clamp(800_000, 6_000_000);
    // Map UI quality (30..=95) to H.264 QP bounds (lower QP = sharper text/edges).
    let max_qp = (50u32.saturating_sub(((q as u32 - 30) * 22) / 65)).clamp(26, 48) as u8;
    let min_qp = max_qp.saturating_sub(14).max(16);
    let threads = std::thread::available_parallelism()
        .map(|n| (n.get().clamp(1, 4)) as u16)
        .unwrap_or(2);
    let cfg = EncoderConfig::new()
        .usage_type(UsageType::ScreenContentRealTime)
        .complexity(Complexity::Low)
        .rate_control_mode(RateControlMode::Bufferbased)
        .bitrate(BitRate::from_bps(bps))
        .qp(QpRange::new(min_qp, max_qp))
        .max_frame_rate(FrameRate::from_hz(fps.clamp(2, 60) as f32))
        .skip_frames(false)
        .background_detection(false)
        .adaptive_quantization(false)
        .scene_change_detect(true)
        .num_threads(threads);
    H264Encoder::with_api_config(OpenH264API::from_source(), cfg)
}

#[cfg(all(feature = "desktop", windows))]
fn capture_windows_frame<'a>(
    gdi_capturer: &'a mut Option<crate::win_service::Win32GdiCapturer>,
    fallback_buf: &'a mut Vec<u8>,
    mon_info: &MonitorInfo,
    mon_idx: usize,
    sync: &crate::win_service::DesktopSyncStatus,
) -> Result<(u32, u32, PixelFormat, &'a [u8]), String> {
    let mut last_err: Option<(u32, String)> = None;

    // 1. Primary fast path: persistent CreateDIBSection + BitBlt(SRCCOPY) -> zero-copy BGRA slice.
    if !sync.access_denied && sync.set_desktop_error.is_none() {
        let need_recreate = gdi_capturer
            .as_ref()
            .map(|c| c.dimensions() != (mon_info.width, mon_info.height))
            .unwrap_or(true);
        if need_recreate {
            *gdi_capturer = None;
            match crate::win_service::Win32GdiCapturer::new(mon_info.width, mon_info.height) {
                Ok(c) => *gdi_capturer = Some(c),
                Err(e) => last_err = Some(e),
            }
        }
        let blt_res = if let Some(cap) = gdi_capturer.as_mut() {
            Some(cap.capture_into_dib(mon_info.x, mon_info.y))
        } else {
            None
        };
        match blt_res {
            Some(Ok(())) => {
                if let Some(cap) = gdi_capturer.as_ref() {
                    return Ok((
                        mon_info.width,
                        mon_info.height,
                        PixelFormat::Bgra,
                        cap.as_bgra_slice(),
                    ));
                }
            }
            Some(Err(e)) => {
                last_err = Some(e);
                *gdi_capturer = None;
            }
            None => {}
        }
    }

    // 2. Fallback: fresh OS thread with zero prior USER/GDI affinity (for WinSta0\Winlogon / UAC).
    if !sync.access_denied {
        match crate::win_service::capture_rect_on_fresh_desktop_thread_bgra(
            mon_info.x,
            mon_info.y,
            mon_info.width,
            mon_info.height,
        ) {
            Ok(bgra) => {
                *fallback_buf = bgra;
                return Ok((
                    mon_info.width,
                    mon_info.height,
                    PixelFormat::Bgra,
                    fallback_buf.as_slice(),
                ));
            }
            Err(e) => last_err = Some(e),
        }
    }

    // 3. Final fallback to xcap's capture_image (returns RGBA).
    if !sync.access_denied {
        let xcap_img = xcap::Monitor::all()
            .ok()
            .and_then(|list| list.into_iter().nth(mon_idx))
            .and_then(|m| m.capture_image().ok());
        if let Some(img) = xcap_img {
            let (iw, ih) = (img.width(), img.height());
            *fallback_buf = img.into_raw();
            return Ok((iw, ih, PixelFormat::Rgba, fallback_buf.as_slice()));
        }
    }

    let (code, detail) = last_err.unwrap_or_else(|| {
        if sync.access_denied {
            (5, "OpenInputDesktop denied (secure desktop active)".to_string())
        } else {
            (6, "The handle is invalid. (0x80070006)".to_string())
        }
    });
    Err(format_win32_capture_error(
        code,
        &detail,
        sync.access_denied,
        crate::win_service::is_running_as_system(),
    ))
}

#[cfg(feature = "desktop")]
fn run_capture_loop(
    session_id: u32,
    stop_flag: Arc<AtomicBool>,
    params: Arc<Mutex<DesktopParams>>,
    control_tx: mpsc::Sender<WireFrame>,
    video_tx: mpsc::Sender<WireFrame>,
    active_monitor_bounds: Arc<Mutex<Option<MonitorInfo>>>,
) {
    let mut cached_monitors = match enumerate_monitors() {
        Ok(m) if !m.is_empty() => m,
        Ok(_) => {
            send_desktop_error(&control_tx, session_id, "No displays detected on client");
            return;
        }
        Err(e) => {
            send_desktop_error(&control_tx, session_id, &e);
            return;
        }
    };
    let mut last_monitor_refresh = Instant::now();

    #[cfg(not(windows))]
    let mut cached_xcap_monitors: Vec<xcap::Monitor> = xcap::Monitor::all().unwrap_or_default();

    let init_snap = params.lock().map(|g| g.clone()).unwrap_or(DesktopParams {
        monitor_index: 0,
        codec: DesktopCodec::JpegTiles,
        quality: 70,
        fps: 30,
        max_width: DEFAULT_MAX_WIDTH,
        force_keyframe: true,
    });
    let initial_mon_idx = init_snap.monitor_index.min(cached_monitors.len() - 1);
    if let Ok(mut b) = active_monitor_bounds.lock() {
        *b = Some(cached_monitors[initial_mon_idx].clone());
    }

    let resolved_codec = match init_snap.codec {
        DesktopCodec::H264 => DesktopCodec::H264,
        DesktopCodec::Auto | DesktopCodec::JpegTiles => DesktopCodec::JpegTiles,
    };

    if let Ok(frame) = WireFrame::control(&ClientMessage::DesktopMonitors {
        session_id,
        monitors: cached_monitors.clone(),
        active_monitor: initial_mon_idx,
        active_codec: resolved_codec,
    }) {
        let _ = control_tx.try_send(frame);
    }

    let mut prev_pixels: Vec<u8> = Vec::new();
    let mut prev_dims: (u32, u32) = (0, 0);
    let mut prev_fmt: Option<PixelFormat> = None;
    let mut scaled_buf: Vec<u8> = Vec::new();
    let mut x_lut: Vec<usize> = Vec::new();
    let mut jpeg_scratch = JpegScratch::new();

    let mut h264_encoder: Option<H264Encoder> = None;
    let mut h264_cfg_key: (usize, usize, u8, u8) = (0, 0, 0, 0);
    let mut yuv_buf: Option<YUVBuffer> = None;
    let mut nal_buf: Vec<u8> = Vec::with_capacity(64 * 1024);
    let stream_start = Instant::now();

    #[cfg(windows)]
    let mut gdi_capturer: Option<crate::win_service::Win32GdiCapturer> = None;
    #[cfg(windows)]
    let mut fallback_buf: Vec<u8> = Vec::new();
    #[cfg(not(windows))]
    let mut non_win_buf: Vec<u8> = Vec::new();

    let mut active_mon_idx = initial_mon_idx;
    let mut h264_frame_counter: u64 = 0;
    let mut last_error_msg: Option<String> = None;
    let mut last_error_sent: Option<Instant> = None;
    let mut force_recovery_keyframe = false;

    while !stop_flag.load(Ordering::SeqCst) {
        let tick_start = Instant::now();

        #[cfg(windows)]
        let desktop_sync = {
            let sync = crate::win_service::sync_thread_to_input_desktop_detailed();
            if sync.switched {
                gdi_capturer = None;
                prev_pixels.clear();
                prev_dims = (0, 0);
                force_recovery_keyframe = true;
            }
            sync
        };

        let mut snap = {
            let mut g = match params.lock() {
                Ok(g) => g,
                Err(_) => break,
            };
            let s = g.clone();
            g.force_keyframe = false;
            s
        };
        if force_recovery_keyframe {
            snap.force_keyframe = true;
            force_recovery_keyframe = false;
        }

        // Pre-encode backpressure: if the outbound video channel is already full and
        // we don't need a forced keyframe, pause briefly instead of burning CPU to encode
        // a frame that would be dropped (which would also corrupt the H.264 reference chain).
        if !snap.force_keyframe && video_tx.capacity() == 0 {
            thread::sleep(Duration::from_millis(5));
            continue;
        }

        // Refresh monitor metadata only every 3 seconds (instead of every frame) or on switch.
        let mon_changed =
            snap.monitor_index.min(cached_monitors.len().saturating_sub(1)) != active_mon_idx;
        if mon_changed || last_monitor_refresh.elapsed() >= Duration::from_secs(3) {
            if let Ok(fresh) = enumerate_monitors() {
                if !fresh.is_empty() {
                    cached_monitors = fresh;
                }
            }
            #[cfg(not(windows))]
            if let Ok(fresh_xcap) = xcap::Monitor::all() {
                if !fresh_xcap.is_empty() {
                    cached_xcap_monitors = fresh_xcap;
                }
            }
            last_monitor_refresh = Instant::now();
        }

        if cached_monitors.is_empty() {
            thread::sleep(Duration::from_millis(250));
            continue;
        }

        let mon_idx = snap.monitor_index.min(cached_monitors.len() - 1);
        let mon_info = cached_monitors[mon_idx].clone();
        if mon_idx != active_mon_idx {
            active_mon_idx = mon_idx;
            prev_pixels.clear();
            prev_dims = (0, 0);
            h264_encoder = None;
            #[cfg(windows)]
            {
                gdi_capturer = None;
            }
            if let Ok(mut b) = active_monitor_bounds.lock() {
                *b = Some(mon_info.clone());
            }
        } else if let Ok(mut b) = active_monitor_bounds.lock() {
            let needs_bounds_update = b
                .as_ref()
                .map(|cur| {
                    cur.x != mon_info.x
                        || cur.y != mon_info.y
                        || cur.width != mon_info.width
                        || cur.height != mon_info.height
                })
                .unwrap_or(true);
            if needs_bounds_update {
                *b = Some(mon_info.clone());
            }
        }

        #[cfg(windows)]
        let captured = capture_windows_frame(
            &mut gdi_capturer,
            &mut fallback_buf,
            &mon_info,
            mon_idx,
            &desktop_sync,
        );

        #[cfg(not(windows))]
        let captured: Result<(u32, u32, PixelFormat, &[u8]), String> = {
            if cached_xcap_monitors.is_empty() {
                cached_xcap_monitors = xcap::Monitor::all().unwrap_or_default();
            }
            if cached_xcap_monitors.is_empty() {
                Err("No displays detected on client".to_string())
            } else {
                let x_idx = mon_idx.min(cached_xcap_monitors.len() - 1);
                match cached_xcap_monitors[x_idx].capture_image() {
                    Ok(img) => {
                        let (iw, ih) = (img.width(), img.height());
                        non_win_buf = img.into_raw();
                        Ok((iw, ih, PixelFormat::Rgba, non_win_buf.as_slice()))
                    }
                    Err(e) => Err(format!("Capture failed: {}", e)),
                }
            }
        };

        let (src_w, src_h, pix_fmt, raw_pixels) = match captured {
            Ok(frame) => {
                if last_error_msg.is_some() {
                    last_error_msg = None;
                    last_error_sent = None;
                    prev_pixels.clear();
                    prev_dims = (0, 0);
                    snap.force_keyframe = true;
                }
                frame
            }
            Err(err_msg) => {
                let should_send = match (&last_error_msg, last_error_sent) {
                    (Some(prev), Some(ts))
                        if prev == &err_msg && ts.elapsed() < Duration::from_secs(5) =>
                    {
                        false
                    }
                    _ => true,
                };
                if should_send {
                    send_desktop_error(&control_tx, session_id, &err_msg);
                    last_error_msg = Some(err_msg);
                    last_error_sent = Some(Instant::now());
                }
                last_monitor_refresh = Instant::now() - Duration::from_secs(10);
                thread::sleep(Duration::from_millis(400));
                continue;
            }
        };

        if src_w == 0 || src_h == 0 || raw_pixels.len() < (src_w as usize) * (src_h as usize) * 4 {
            thread::sleep(Duration::from_millis(100));
            continue;
        }

        let use_h264 = matches!(snap.codec, DesktopCodec::H264);
        let (width, height) = compute_target_dims(src_w, src_h, snap.max_width, use_h264);
        if width < 16 || height < 16 {
            thread::sleep(Duration::from_millis(100));
            continue;
        }

        let pixels: &[u8] = if width == src_w && height == src_h {
            raw_pixels
        } else {
            scale_or_crop_pixels(
                raw_pixels,
                src_w,
                src_h,
                width,
                height,
                &mut x_lut,
                &mut scaled_buf,
            );
            scaled_buf.as_slice()
        };

        if use_h264 {
            let ew = width as usize;
            let eh = height as usize;
            let cfg_key = (ew, eh, snap.quality, snap.fps);
            if h264_encoder.is_none() || h264_cfg_key != cfg_key {
                match build_h264_encoder(snap.quality, snap.fps) {
                    Ok(enc) => {
                        h264_encoder = Some(enc);
                        h264_cfg_key = cfg_key;
                        h264_frame_counter = 0;
                        snap.force_keyframe = true;
                    }
                    Err(e) => {
                        send_desktop_error(
                            &control_tx,
                            session_id,
                            &format!("H.264 encoder init failed: {}", e),
                        );
                        thread::sleep(Duration::from_millis(300));
                        continue;
                    }
                }
            }

            // Skip static frames (unless keyframe requested) to save bandwidth/CPU.
            let is_static = !snap.force_keyframe
                && h264_frame_counter > 0
                && prev_dims == (width, height)
                && prev_fmt == Some(pix_fmt)
                && prev_pixels.as_slice() == pixels;

            if !is_static {
                if let Some(enc) = h264_encoder.as_mut() {
                    if snap.force_keyframe || h264_frame_counter == 0 {
                        enc.force_intra_frame();
                    }

                    let need_new_yuv = yuv_buf
                        .as_ref()
                        .map(|b| openh264::formats::YUVSource::dimensions(b) != (ew, eh))
                        .unwrap_or(true);
                    if need_new_yuv {
                        yuv_buf = Some(YUVBuffer::new(ew, eh));
                    }
                    let yuv = yuv_buf.as_mut().unwrap();
                    match pix_fmt {
                        PixelFormat::Bgra => yuv.read_bgra8(BgraSliceU8::new(pixels, (ew, eh))),
                        PixelFormat::Rgba => yuv.read_rgba8(RgbaSliceU8::new(pixels, (ew, eh))),
                    }

                    let ts = Timestamp::from_millis(stream_start.elapsed().as_millis() as u64);
                    match enc.encode_at(yuv, ts) {
                        Ok(bitstream) => {
                            nal_buf.clear();
                            bitstream.write_vec(&mut nal_buf);
                            if !nal_buf.is_empty() {
                                let is_key = matches!(
                                    bitstream.frame_type(),
                                    H264FrameType::IDR | H264FrameType::I
                                );
                                let frame = pack_h264_frame(
                                    session_id,
                                    width as u16,
                                    height as u16,
                                    is_key,
                                    &nal_buf,
                                );
                                let sent = if is_key {
                                    video_tx.blocking_send(frame).is_ok()
                                } else {
                                    match video_tx.try_send(frame) {
                                        Ok(()) => true,
                                        Err(_) => {
                                            // If a delta frame was dropped at the queue boundary,
                                            // force an IDR on the next tick so the browser never
                                            // stalls waiting for a keyframe.
                                            force_recovery_keyframe = true;
                                            false
                                        }
                                    }
                                };
                                if sent {
                                    h264_frame_counter += 1;
                                    if prev_pixels.len() != pixels.len() {
                                        prev_pixels.resize(pixels.len(), 0);
                                    }
                                    prev_pixels.copy_from_slice(pixels);
                                    prev_dims = (width, height);
                                    prev_fmt = Some(pix_fmt);
                                }
                            }
                        }
                        Err(e) => {
                            send_desktop_error(
                                &control_tx,
                                session_id,
                                &format!("H.264 encode error: {}", e),
                            );
                        }
                    }
                }
            }
        } else {
            // Dirty-Tile JPEG encoding (SIMD-accelerated pure Rust, native BGRA/RGBA,
            // auto-coalescing to single full-frame JPEG when >=50% of the screen changes).
            let force_full = snap.force_keyframe
                || prev_dims != (width, height)
                || prev_fmt != Some(pix_fmt)
                || prev_pixels.len() != pixels.len();
            if let Some(frame) = encode_dirty_jpeg_tiles(
                session_id,
                pixels,
                if force_full { None } else { Some(&prev_pixels) },
                width,
                height,
                snap.quality,
                pix_fmt,
                &mut jpeg_scratch,
            ) {
                let sent = if force_full {
                    video_tx.blocking_send(frame).is_ok()
                } else {
                    video_tx.try_send(frame).is_ok()
                };
                if sent {
                    if prev_pixels.len() != pixels.len() {
                        prev_pixels.resize(pixels.len(), 0);
                    }
                    prev_pixels.copy_from_slice(pixels);
                    prev_dims = (width, height);
                    prev_fmt = Some(pix_fmt);
                }
            }
        }

        let target = Duration::from_micros(1_000_000 / (snap.fps.clamp(2, 60) as u64));
        let elapsed = tick_start.elapsed();
        if elapsed < target {
            thread::sleep(target - elapsed);
        }
    }
}

fn send_desktop_error(control_tx: &mpsc::Sender<WireFrame>, session_id: u32, err: &str) {
    if let Ok(f) = WireFrame::control(&ClientMessage::DesktopError {
        session_id,
        error: err.to_string(),
    }) {
        let _ = control_tx.try_send(f);
    }
}

/// Binary layout for `FrameType::DesktopFrame` (H.264):
/// `[session_id u32][codec=2 u8][flags u8 (bit0=keyframe)][width u16][height u16][nal_bytes...]`
#[cfg(feature = "desktop")]
fn pack_h264_frame(
    session_id: u32,
    width: u16,
    height: u16,
    is_keyframe: bool,
    nal_bytes: &[u8],
) -> WireFrame {
    let mut payload = Vec::with_capacity(10 + nal_bytes.len());
    payload.extend_from_slice(&session_id.to_be_bytes());
    payload.push(DESKTOP_WIRE_CODEC_H264);
    payload.push(if is_keyframe { 1 } else { 0 });
    payload.extend_from_slice(&width.to_be_bytes());
    payload.extend_from_slice(&height.to_be_bytes());
    payload.extend_from_slice(nal_bytes);
    WireFrame {
        frame_type: FrameType::DesktopFrame,
        payload,
    }
}

/// Binary layout for `FrameType::DesktopFrame` (Dirty-Tile JPEG):
/// `[session_id u32][codec=1 u8][flags u8 (bit0=full)][width u16][height u16][tile_count u16]`
/// followed by `tile_count` entries of:
/// `[x u16][y u16][w u16][h u16][jpeg_len u32][jpeg_bytes...]`
#[cfg(feature = "desktop")]
#[allow(clippy::too_many_arguments)]
fn encode_dirty_jpeg_tiles(
    session_id: u32,
    curr: &[u8],
    prev: Option<&[u8]>,
    width: u32,
    height: u32,
    quality: u8,
    pix_fmt: PixelFormat,
    scratch: &mut JpegScratch,
) -> Option<WireFrame> {
    let stride = (width as usize) * 4;
    let color_type = match pix_fmt {
        PixelFormat::Bgra => ColorType::Bgra,
        PixelFormat::Rgba => ColorType::Rgba,
    };

    let cols = width.div_ceil(TILE_SIZE);
    let rows = height.div_ceil(TILE_SIZE);
    let total_tiles = (cols * rows) as usize;

    let mut send_full_single = prev.is_none();
    scratch.dirty_coords.clear();

    if let Some(p) = prev {
        let mut ty = 0u32;
        while ty < height {
            let th = TILE_SIZE.min(height - ty);
            let mut tx = 0u32;
            while tx < width {
                let tw = TILE_SIZE.min(width - tx);
                if tile_changed(curr, p, stride, tx as usize, ty as usize, tw as usize, th as usize) {
                    scratch.dirty_coords.push((tx, ty, tw, th));
                }
                tx += TILE_SIZE;
            }
            ty += TILE_SIZE;
        }
        if scratch.dirty_coords.is_empty() {
            return None;
        }
        // When >= 50% of the screen changed (scrolling, dragging, video), encoding ONE full-frame
        // JPEG eliminates per-tile JPEG header overhead and reduces browser decode calls from
        // dozens of `createImageBitmap` invocations down to 1.
        if scratch.dirty_coords.len() * 2 >= total_tiles {
            send_full_single = true;
        }
    }

    scratch.tiles_data.clear();
    let mut tile_count: u16 = 0;

    if send_full_single {
        scratch.jpeg_buf.clear();
        let encoder = JpegEncoder::new(&mut scratch.jpeg_buf, quality);
        if encoder
            .encode(curr, width as u16, height as u16, color_type)
            .is_ok()
        {
            scratch.tiles_data.extend_from_slice(&0u16.to_be_bytes());
            scratch.tiles_data.extend_from_slice(&0u16.to_be_bytes());
            scratch
                .tiles_data
                .extend_from_slice(&(width as u16).to_be_bytes());
            scratch
                .tiles_data
                .extend_from_slice(&(height as u16).to_be_bytes());
            scratch
                .tiles_data
                .extend_from_slice(&(scratch.jpeg_buf.len() as u32).to_be_bytes());
            scratch.tiles_data.extend_from_slice(&scratch.jpeg_buf);
            tile_count = 1;
        }
    } else {
        for &(tx, ty, tw, th) in &scratch.dirty_coords {
            scratch.tile_buf.clear();
            let row_bytes = (tw as usize) * 4;
            for row in ty..(ty + th) {
                let row_start = (row as usize) * stride + (tx as usize) * 4;
                scratch
                    .tile_buf
                    .extend_from_slice(&curr[row_start..row_start + row_bytes]);
            }
            scratch.jpeg_buf.clear();
            let encoder = JpegEncoder::new(&mut scratch.jpeg_buf, quality);
            if encoder
                .encode(&scratch.tile_buf, tw as u16, th as u16, color_type)
                .is_ok()
            {
                scratch
                    .tiles_data
                    .extend_from_slice(&(tx as u16).to_be_bytes());
                scratch
                    .tiles_data
                    .extend_from_slice(&(ty as u16).to_be_bytes());
                scratch
                    .tiles_data
                    .extend_from_slice(&(tw as u16).to_be_bytes());
                scratch
                    .tiles_data
                    .extend_from_slice(&(th as u16).to_be_bytes());
                scratch
                    .tiles_data
                    .extend_from_slice(&(scratch.jpeg_buf.len() as u32).to_be_bytes());
                scratch.tiles_data.extend_from_slice(&scratch.jpeg_buf);
                tile_count = tile_count.saturating_add(1);
            }
        }
    }

    if tile_count == 0 {
        return None;
    }

    let mut payload = Vec::with_capacity(12 + scratch.tiles_data.len());
    payload.extend_from_slice(&session_id.to_be_bytes());
    payload.push(DESKTOP_WIRE_CODEC_JPEG_TILES);
    payload.push(if send_full_single { 1 } else { 0 });
    payload.extend_from_slice(&(width as u16).to_be_bytes());
    payload.extend_from_slice(&(height as u16).to_be_bytes());
    payload.extend_from_slice(&tile_count.to_be_bytes());
    payload.extend_from_slice(&scratch.tiles_data);

    Some(WireFrame {
        frame_type: FrameType::DesktopFrame,
        payload,
    })
}

#[cfg(feature = "desktop")]
fn tile_changed(
    curr: &[u8],
    prev: &[u8],
    stride: usize,
    tx: usize,
    ty: usize,
    tw: usize,
    th: usize,
) -> bool {
    let row_bytes = tw * 4;
    for r in 0..th {
        let off = (ty + r) * stride + tx * 4;
        if curr[off..off + row_bytes] != prev[off..off + row_bytes] {
            return true;
        }
    }
    false
}

/// Capture a compact scaled-down JPEG screenshot of the primary monitor for the Devices dashboard.
#[cfg(feature = "desktop")]
pub fn capture_primary_thumbnail_jpeg(max_width: u32, quality: u8) -> Result<Vec<u8>, String> {
    #[cfg(windows)]
    let sync = crate::win_service::sync_thread_to_input_desktop_detailed();
    if !has_graphical_display() {
        return Err("No graphical display session".to_string());
    }
    let monitors = xcap::Monitor::all().map_err(|e| format!("Monitor enumeration failed: {}", e))?;
    if monitors.is_empty() {
        return Err("No displays available".to_string());
    }
    let primary = monitors
        .iter()
        .find(|m| m.is_primary().unwrap_or(false))
        .unwrap_or(&monitors[0]);

    #[cfg(windows)]
    let (src_w, src_h, pix_fmt, src_buf) = capture_monitor_once_win(primary, &sync)
        .map_err(|e| format!("Thumbnail {}", e))?;
    #[cfg(not(windows))]
    let (src_w, src_h, pix_fmt, src_buf) = primary
        .capture_image()
        .map(|img| (img.width(), img.height(), PixelFormat::Rgba, img.into_raw()))
        .map_err(|e| format!("Thumbnail capture failed: {}", e))?;

    if src_w == 0 || src_h == 0 {
        return Err("Empty capture image".to_string());
    }

    let (dst_w, dst_h) = if src_w > max_width {
        let scale = max_width as f64 / src_w as f64;
        (max_width, ((src_h as f64 * scale).round() as u32).max(1))
    } else {
        (src_w, src_h)
    };

    let mut x_lut = Vec::with_capacity(dst_w as usize);
    let mut scaled = Vec::with_capacity((dst_w as usize) * (dst_h as usize) * 4);
    scale_or_crop_pixels(&src_buf, src_w, src_h, dst_w, dst_h, &mut x_lut, &mut scaled);

    let color_type = match pix_fmt {
        PixelFormat::Bgra => ColorType::Bgra,
        PixelFormat::Rgba => ColorType::Rgba,
    };
    let mut jpeg = Vec::with_capacity(24 * 1024);
    let enc = JpegEncoder::new(&mut jpeg, quality.clamp(30, 90));
    enc.encode(&scaled, dst_w as u16, dst_h as u16, color_type)
        .map_err(|e| format!("Thumbnail JPEG encode failed: {}", e))?;
    Ok(jpeg)
}

#[cfg(all(feature = "desktop", windows))]
fn capture_monitor_once_win(
    monitor: &xcap::Monitor,
    sync: &crate::win_service::DesktopSyncStatus,
) -> Result<(u32, u32, PixelFormat, Vec<u8>), String> {
    let x = monitor.x().unwrap_or(0);
    let y = monitor.y().unwrap_or(0);
    let width = monitor.width().unwrap_or(0);
    let height = monitor.height().unwrap_or(0);
    if width == 0 || height == 0 {
        return Err("Display reported 0x0 resolution".to_string());
    }
    let mut last_err: Option<(u32, String)> = None;
    if !sync.access_denied && sync.set_desktop_error.is_none() {
        match crate::win_service::capture_rect_win32_bgra(x, y, width, height) {
            Ok(bgra) => return Ok((width, height, PixelFormat::Bgra, bgra)),
            Err(e) => last_err = Some(e),
        }
    }
    if !sync.access_denied {
        match crate::win_service::capture_rect_on_fresh_desktop_thread_bgra(x, y, width, height) {
            Ok(bgra) => return Ok((width, height, PixelFormat::Bgra, bgra)),
            Err(e) => last_err = Some(e),
        }
    }
    if !sync.access_denied {
        if let Ok(img) = monitor.capture_image() {
            return Ok((img.width(), img.height(), PixelFormat::Rgba, img.into_raw()));
        }
    }
    let (code, detail) = last_err.unwrap_or_else(|| {
        if sync.access_denied {
            (5, "OpenInputDesktop denied (secure desktop active)".to_string())
        } else {
            (6, "The handle is invalid. (0x80070006)".to_string())
        }
    });
    Err(format_win32_capture_error(
        code,
        &detail,
        sync.access_denied,
        crate::win_service::is_running_as_system(),
    ))
}

#[cfg(any(all(feature = "desktop", windows), test))]
fn format_win32_capture_error(
    win32_code: u32,
    detail: &str,
    access_denied: bool,
    is_system_service: bool,
) -> String {
    let is_invalid_handle = win32_code == 6
        || detail.contains("0x80070006")
        || detail.to_ascii_lowercase().contains("handle is invalid");
    let is_access_denied = access_denied || win32_code == 5;

    if is_access_denied || (is_invalid_handle && !is_system_service) {
        return "Screen is locked, on a UAC prompt, or on another desktop. Install Tether as a Windows Service (run installer as Administrator) to control lock/logon screens and UAC prompts. Retrying automatically...".to_string();
    }
    if is_invalid_handle {
        return "Display surface temporarily unavailable (screen asleep, switching desktops, or no active console display). Retrying automatically...".to_string();
    }
    format!("Capture failed: {}", detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win32_capture_error_messages_are_actionable() {
        let user_locked = format_win32_capture_error(6, "BitBlt failed (Win32 error 6)", false, false);
        assert!(user_locked.contains("Windows Service"));
        assert!(user_locked.contains("locked"));

        let user_uac = format_win32_capture_error(5, "OpenInputDesktop denied", true, false);
        assert!(user_uac.contains("Windows Service"));

        let svc_asleep = format_win32_capture_error(6, "BitBlt failed (Win32 error 6)", false, true);
        assert!(svc_asleep.contains("Display surface temporarily unavailable"));
        assert!(!svc_asleep.contains("0x80070006"));
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn target_dims_downscale_and_even_align() {
        assert_eq!(compute_target_dims(3840, 2160, 1920, true), (1920, 1080));
        assert_eq!(compute_target_dims(2560, 1440, 1920, true), (1920, 1080));
        assert_eq!(compute_target_dims(1920, 1080, 1920, true), (1920, 1080));
        assert_eq!(compute_target_dims(1920, 1080, 1280, true), (1280, 720));
        assert_eq!(compute_target_dims(3840, 2160, 0, true), (3840, 2160));
        assert_eq!(compute_target_dims(1365, 767, 1920, true), (1364, 766));
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn jpeg_tiles_coalesce_full_frame_on_large_changes() {
        let w = 512u32;
        let h = 512u32;
        let prev = vec![10u8; (w * h * 4) as usize];
        let mut curr = prev.clone();
        let mut scratch = JpegScratch::new();

        // Single-pixel change in top-left tile -> 1 partial tile (flags=0).
        curr[0] = 240;
        let partial = encode_dirty_jpeg_tiles(
            7,
            &curr,
            Some(&prev),
            w,
            h,
            70,
            PixelFormat::Bgra,
            &mut scratch,
        )
        .expect("partial frame expected");
        assert_eq!(partial.payload[4], DESKTOP_WIRE_CODEC_JPEG_TILES);
        assert_eq!(partial.payload[5], 0); // not full
        let tile_count = u16::from_be_bytes([partial.payload[10], partial.payload[11]]);
        assert_eq!(tile_count, 1);

        // Change all 4 tiles (>=50% dirty) -> coalesces to 1 full-frame JPEG (flags=1).
        for b in curr.iter_mut() {
            *b = 200;
        }
        let coalesced = encode_dirty_jpeg_tiles(
            7,
            &curr,
            Some(&prev),
            w,
            h,
            70,
            PixelFormat::Bgra,
            &mut scratch,
        )
        .expect("coalesced frame expected");
        assert_eq!(coalesced.payload[5], 1); // full-frame coalesced
        let full_tile_count = u16::from_be_bytes([coalesced.payload[10], coalesced.payload[11]]);
        assert_eq!(full_tile_count, 1);
        let tile_w = u16::from_be_bytes([coalesced.payload[16], coalesced.payload[17]]);
        let tile_h = u16::from_be_bytes([coalesced.payload[18], coalesced.payload[19]]);
        assert_eq!((tile_w, tile_h), (w as u16, h as u16));
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn h264_screen_content_encoder_produces_key_and_delta_without_skipping() {
        let (w, h) = (640usize, 360usize);
        let mut enc = build_h264_encoder(75, 30).expect("openh264 encoder init");
        let mut yuv = YUVBuffer::new(w, h);
        let mut frame_bgra = vec![30u8; w * h * 4];
        let mut nal = Vec::new();

        enc.force_intra_frame();
        yuv.read_bgra8(BgraSliceU8::new(&frame_bgra, (w, h)));
        let bs0 = enc.encode_at(&yuv, Timestamp::from_millis(0)).expect("keyframe encode");
        bs0.write_vec(&mut nal);
        assert!(!nal.is_empty());
        assert!(matches!(bs0.frame_type(), H264FrameType::IDR | H264FrameType::I));

        // Second frame with motion must not be silently skipped.
        for chunk in frame_bgra.chunks_exact_mut(4).take(w * 100) {
            chunk[0] = 220;
            chunk[1] = 110;
            chunk[2] = 40;
        }
        nal.clear();
        yuv.read_bgra8(BgraSliceU8::new(&frame_bgra, (w, h)));
        let bs1 = enc.encode_at(&yuv, Timestamp::from_millis(33)).expect("delta encode");
        bs1.write_vec(&mut nal);
        assert!(!nal.is_empty(), "OpenH264 must not skip frames with skip_frames(false)");
    }
}
