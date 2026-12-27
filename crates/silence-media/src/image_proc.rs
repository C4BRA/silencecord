use std::io::Cursor;

use image::codecs::gif::{GifDecoder, GifEncoder, Repeat};
use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::{AnimationDecoder, GenericImageView, ImageEncoder, ImageFormat};

use crate::Result;

#[derive(Clone, Debug)]
pub struct PreparedImage {
    pub clean_bytes: Vec<u8>,
    pub mime: String,
    pub width: u32,
    pub height: u32,
    pub thumbnail_png: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct GifFrame {
    pub rgba: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub delay_ms: u64,
}

pub fn guess_mime(filename: &str, bytes: &[u8]) -> String {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return "image/png".into();
    }
    if bytes.starts_with(b"\xff\xd8\xff") {
        return "image/jpeg".into();
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return "image/gif".into();
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return "image/webp".into();
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        return "video/mp4".into();
    }
    if bytes.starts_with(b"\x1a\x45\xdf\xa3") {
        return "video/webm".into();
    }

    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "webm" => "video/webm",
        "mkv" => "video/x-matroska",
        "pdf" => "application/pdf",
        "txt" | "md" => "text/plain",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
    .into()
}

/// Decodes and cleanly re-encodes images/GIFs in pure Rust to strip ALL EXIF, GPS,
/// camera serial, and comment metadata before encryption.
pub fn strip_exif_and_prepare(bytes: &[u8], mime: &str) -> Result<PreparedImage> {
    if mime == "image/gif" {
        let decoder = GifDecoder::new(Cursor::new(bytes))?;
        let frames = decoder.into_frames().collect_frames()?;
        let (width, height) = frames
            .first()
            .map(|f| f.buffer().dimensions())
            .unwrap_or((1, 1));

        let mut clean = Vec::new();
        {
            let mut enc = GifEncoder::new(&mut clean);
            enc.set_repeat(Repeat::Infinite)?;
            for f in &frames {
                enc.encode_frame(f.clone())?;
            }
        }

        let thumb = if let Some(first) = frames.first() {
            let dyn_img = image::DynamicImage::ImageRgba8(first.buffer().clone());
            encode_thumbnail_png(&dyn_img, 240)?
        } else {
            Vec::new()
        };

        return Ok(PreparedImage {
            clean_bytes: clean,
            mime: "image/gif".into(),
            width,
            height,
            thumbnail_png: thumb,
        });
    }

    let img = image::load_from_memory(bytes)?;
    let (width, height) = img.dimensions();
    let thumb = encode_thumbnail_png(&img, 240)?;

    let (clean_bytes, out_mime) = match mime {
        "image/jpeg" => {
            let rgb = img.to_rgb8();
            let mut out = Vec::new();
            let mut enc = JpegEncoder::new_with_quality(&mut out, 88);
            enc.encode_image(&rgb)?;
            (out, "image/jpeg".to_string())
        }
        _ => {
            let mut out = Vec::new();
            let rgba = img.to_rgba8();
            let enc = PngEncoder::new(&mut out);
            enc.write_image(&rgba, width, height, image::ExtendedColorType::Rgba8)?;
            (out, "image/png".to_string())
        }
    };

    let _ = ImageFormat::Png;
    Ok(PreparedImage {
        clean_bytes,
        mime: out_mime,
        width,
        height,
        thumbnail_png: thumb,
    })
}

pub fn encode_thumbnail_png(img: &image::DynamicImage, max_dim: u32) -> Result<Vec<u8>> {
    let thumb = img.thumbnail(max_dim, max_dim);
    let rgba = thumb.to_rgba8();
    let (w, h) = rgba.dimensions();
    let mut out = Vec::new();
    let enc = PngEncoder::new(&mut out);
    enc.write_image(&rgba, w, h, image::ExtendedColorType::Rgba8)?;
    Ok(out)
}

pub fn decode_animated_gif(bytes: &[u8]) -> Result<Vec<GifFrame>> {
    let decoder = GifDecoder::new(Cursor::new(bytes))?;
    let frames = decoder.into_frames().collect_frames()?;
    let mut out = Vec::with_capacity(frames.len());
    for f in frames {
        let (num, den) = f.delay().numer_denom_ms();
        let delay_ms = if den == 0 {
            100
        } else {
            ((num as u64) / (den as u64)).max(20)
        };
        let buf = f.into_buffer();
        let (width, height) = buf.dimensions();
        out.push(GifFrame {
            rgba: buf.into_raw(),
            width,
            height,
            delay_ms,
        });
    }
    Ok(out)
}
