use crate::error::HelperError;
use jpeg_encoder::{ColorType, Encoder as JpegEncoder};
use std::sync::atomic::{AtomicUsize, Ordering};

/// In-memory JPEG desktop snapshot (never written unencrypted to disk).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedSnapshot {
    pub jpeg_bytes: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

/// Platform abstraction for alert-triggered primary-monitor JPEG capture.
pub trait SnapshotCapturer: Send + Sync {
    fn capture_primary_jpeg(
        &self,
        max_width: u32,
        quality: u8,
        max_bytes: usize,
    ) -> Result<CapturedSnapshot, HelperError>;
}

/// Production primary-monitor capturer backed by `xcap` + in-memory `jpeg-encoder`.
#[derive(Default)]
pub struct NativeSnapshotCapturer;

impl NativeSnapshotCapturer {
    pub fn new() -> Self {
        Self
    }
}

impl SnapshotCapturer for NativeSnapshotCapturer {
    fn capture_primary_jpeg(
        &self,
        max_width: u32,
        quality: u8,
        max_bytes: usize,
    ) -> Result<CapturedSnapshot, HelperError> {
        let monitors = xcap::Monitor::all()
            .map_err(|e| HelperError::Capture(format!("Failed to enumerate monitors: {}", e)))?;
        if monitors.is_empty() {
            return Err(HelperError::Capture(
                "No monitors available in current desktop session".to_string(),
            ));
        }

        let primary = monitors
            .iter()
            .find(|m| m.is_primary().unwrap_or(false))
            .unwrap_or(&monitors[0]);

        let img = primary
            .capture_image()
            .map_err(|e| HelperError::Capture(format!("Monitor capture failed: {}", e)))?;
        let width = img.width();
        let height = img.height();
        let raw_rgba = img.into_raw();

        encode_rgba_downscaled_jpeg(&raw_rgba, width, height, max_width, quality, max_bytes)
    }
}

/// Deterministic mock snapshot capturer producing a valid in-memory JPEG without touching display hardware.
pub struct MockSnapshotCapturer {
    captures: AtomicUsize,
}

impl Default for MockSnapshotCapturer {
    fn default() -> Self {
        Self::new()
    }
}

impl MockSnapshotCapturer {
    pub fn new() -> Self {
        Self {
            captures: AtomicUsize::new(0),
        }
    }

    pub fn capture_count(&self) -> usize {
        self.captures.load(Ordering::SeqCst)
    }
}

impl SnapshotCapturer for MockSnapshotCapturer {
    fn capture_primary_jpeg(
        &self,
        max_width: u32,
        quality: u8,
        max_bytes: usize,
    ) -> Result<CapturedSnapshot, HelperError> {
        self.captures.fetch_add(1, Ordering::SeqCst);
        let w = 64u32;
        let h = 36u32;
        let mut rgba = vec![0u8; (w * h * 4) as usize];
        for y in 0..h {
            for x in 0..w {
                let idx = ((y * w + x) * 4) as usize;
                rgba[idx] = (x * 4) as u8;
                rgba[idx + 1] = (y * 6) as u8;
                rgba[idx + 2] = 160;
                rgba[idx + 3] = 255;
            }
        }
        encode_rgba_downscaled_jpeg(&rgba, w, h, max_width, quality, max_bytes)
    }
}

/// Downscale an RGBA frame in memory to `<= max_width` and encode as JPEG strictly `<= max_bytes`.
pub fn encode_rgba_downscaled_jpeg(
    rgba: &[u8],
    src_w: u32,
    src_h: u32,
    max_width: u32,
    quality: u8,
    max_bytes: usize,
) -> Result<CapturedSnapshot, HelperError> {
    if src_w == 0 || src_h == 0 {
        return Err(HelperError::Capture(
            "Source image has zero width or height".to_string(),
        ));
    }
    let expected = (src_w as usize)
        .checked_mul(src_h as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| HelperError::Capture("Image dimensions overflow".to_string()))?;
    if rgba.len() < expected {
        return Err(HelperError::Capture(format!(
            "RGBA buffer too small: got {} bytes, expected {}",
            rgba.len(),
            expected
        )));
    }

    let (mut dst_w, mut dst_h) = compute_scaled_dims(src_w, src_h, max_width);
    let mut scaled_buf = Vec::new();
    let mut pixels_slice: &[u8] = if dst_w == src_w && dst_h == src_h {
        &rgba[..expected]
    } else {
        downscale_rgba(rgba, src_w, src_h, dst_w, dst_h, &mut scaled_buf);
        &scaled_buf
    };

    let mut q = quality.clamp(25, 95);
    let quality_steps = [q, q.min(50), 35, 25];
    let mut last_jpeg = Vec::new();

    for attempt_scale in 0..2 {
        for &step_q in &quality_steps {
            q = step_q;
            let mut jpeg_buf = Vec::with_capacity(64 * 1024);
            let encoder = JpegEncoder::new(&mut jpeg_buf, q);
            encoder
                .encode(pixels_slice, dst_w as u16, dst_h as u16, ColorType::Rgba)
                .map_err(|e| HelperError::Capture(format!("JPEG encode failed: {}", e)))?;
            if jpeg_buf.len() <= max_bytes {
                return Ok(CapturedSnapshot {
                    jpeg_bytes: jpeg_buf,
                    width: dst_w,
                    height: dst_h,
                });
            }
            last_jpeg = jpeg_buf;
        }
        if attempt_scale == 0 && dst_w > 320 {
            dst_w = (dst_w / 2).max(320);
            dst_h = (((src_h as u64) * (dst_w as u64)) / (src_w as u64)).max(180) as u32;
            downscale_rgba(rgba, src_w, src_h, dst_w, dst_h, &mut scaled_buf);
            pixels_slice = &scaled_buf;
        }
    }

    Err(HelperError::Capture(format!(
        "Encoded JPEG ({} bytes) still exceeded limit ({} bytes)",
        last_jpeg.len(),
        max_bytes
    )))
}

fn compute_scaled_dims(src_w: u32, src_h: u32, max_width: u32) -> (u32, u32) {
    let clamped_max = max_width.clamp(16, u16::MAX as u32);
    if src_w > clamped_max {
        let dst_w = clamped_max;
        let scaled_h = (((src_h as u64) * (dst_w as u64)) + ((src_w as u64) / 2)) / (src_w as u64);
        (dst_w, (scaled_h as u32).clamp(16, u16::MAX as u32))
    } else if src_h > u16::MAX as u32 {
        let dst_h = u16::MAX as u32;
        let scaled_w = (((src_w as u64) * (dst_h as u64)) / (src_h as u64)).max(16) as u32;
        (scaled_w, dst_h)
    } else {
        (src_w, src_h)
    }
}

fn downscale_rgba(
    src: &[u8],
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
    dst: &mut Vec<u8>,
) {
    let sw = src_w as usize;
    let sh = src_h as usize;
    let dw = dst_w as usize;
    let dh = dst_h as usize;
    dst.resize(dw * dh * 4, 0);

    let mut x_lut = Vec::with_capacity(dw);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn downscales_2560x1440_rgba_to_1280x720_valid_jpeg_under_cap() {
        let w = 2560u32;
        let h = 1440u32;
        let mut rgba = vec![0u8; (w * h * 4) as usize];
        // Synthetic high-contrast gradient + checkerboard pattern to stress JPEG encoder.
        for y in 0..h {
            for x in 0..w {
                let idx = ((y * w + x) * 4) as usize;
                let block = (((x / 32) + (y / 32)) % 2) as u8;
                rgba[idx] = ((x * 255) / w) as u8;
                rgba[idx + 1] = ((y * 255) / h) as u8;
                rgba[idx + 2] = if block == 0 { 40 } else { 215 };
                rgba[idx + 3] = 255;
            }
        }

        let cap = 512 * 1024;
        let snap = encode_rgba_downscaled_jpeg(&rgba, w, h, 1280, 65, cap)
            .expect("encode downscaled snapshot");
        assert_eq!(snap.width, 1280);
        assert_eq!(snap.height, 720);
        assert!(snap.jpeg_bytes.len() > 256);
        assert!(snap.jpeg_bytes.len() <= cap);
        // Valid JPEG SOI (FF D8) and EOI (FF D9) markers.
        assert_eq!(&snap.jpeg_bytes[..2], &[0xFF, 0xD8]);
        assert_eq!(
            &snap.jpeg_bytes[snap.jpeg_bytes.len() - 2..],
            &[0xFF, 0xD9]
        );
    }
}
