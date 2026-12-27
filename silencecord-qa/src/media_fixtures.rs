use std::io::Cursor;
use std::process::Command;

use image::codecs::gif::{GifEncoder, Repeat};
use image::{Delay, Frame, ImageBuffer, ImageFormat, Rgba};

pub const EXIF_MARKER: &str = "SILENCECORD_QA_SECRET_GPS_CAMERA_EXIF";

/// Generates a real JPEG image containing an embedded EXIF APP1 segment with `EXIF_MARKER`.
/// Tests send this through SilenceCord and assert the recipient receives a valid decoded image
/// whose raw bytes NO LONGER contain `EXIF_MARKER`.
pub fn make_jpeg_with_exif(width: u32, height: u32) -> Vec<u8> {
    let img = ImageBuffer::from_fn(width, height, |x, y| {
        let r = ((x * 255) / width.max(1)) as u8;
        let g = ((y * 255) / height.max(1)) as u8;
        let b = (((x + y) * 127) / (width + height).max(1)) as u8;
        image::Rgb([r, g, b])
    });
    let mut raw_jpeg = Vec::new();
    img.write_to(&mut Cursor::new(&mut raw_jpeg), ImageFormat::Jpeg)
        .expect("encode base jpeg");

    // Inject APP1 EXIF segment right after SOI (0xFF, 0xD8).
    let mut exif_payload = Vec::new();
    exif_payload.extend_from_slice(b"Exif\0\0");
    exif_payload.extend_from_slice(b"II*\0\x08\0\0\0");
    exif_payload.extend_from_slice(EXIF_MARKER.as_bytes());
    let seg_len = (exif_payload.len() + 2) as u16;

    let mut out = Vec::with_capacity(raw_jpeg.len() + 4 + exif_payload.len());
    out.extend_from_slice(&raw_jpeg[..2]);
    out.extend_from_slice(&[0xFF, 0xE1]);
    out.extend_from_slice(&seg_len.to_be_bytes());
    out.extend_from_slice(&exif_payload);
    out.extend_from_slice(&raw_jpeg[2..]);
    out
}

/// Generates a valid 3-frame animated GIF with distinct solid colors.
pub fn make_animated_gif(width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut encoder = GifEncoder::new(&mut out);
        encoder.set_repeat(Repeat::Infinite).expect("set repeat");
        let colors = [
            Rgba([88, 101, 242, 255]),
            Rgba([34, 197, 94, 255]),
            Rgba([245, 158, 11, 255]),
        ];
        for c in colors {
            let img = ImageBuffer::from_pixel(width, height, c);
            let frame = Frame::from_parts(img, 0, 0, Delay::from_numer_denom_ms(120, 1));
            encoder.encode_frame(frame).expect("encode gif frame");
        }
    }
    out
}

/// Generates a real H.264/yuv420p MP4 clip via `ffmpeg` if available on `PATH`.
pub fn make_test_mp4(duration_secs: u32) -> Option<Vec<u8>> {
    let tmp = std::env::temp_dir().join(format!(
        "silencecord-qa-vid-{}-{}.mp4",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let status = Command::new("ffmpeg")
        .args([
            "-y",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            &format!("testsrc=duration={duration_secs}:size=320x240:rate=10"),
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-movflags",
            "+faststart",
        ])
        .arg(&tmp)
        .status()
        .ok()?;
    if !status.success() {
        let _ = std::fs::remove_file(&tmp);
        return None;
    }
    let bytes = std::fs::read(&tmp).ok();
    let _ = std::fs::remove_file(&tmp);
    bytes
}

/// Generates a deterministic binary blob of `size_bytes` for testing resumable streaming.
pub fn make_large_blob(size_bytes: usize) -> Vec<u8> {
    (0..size_bytes)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xFF) as u8)
        .collect()
}
