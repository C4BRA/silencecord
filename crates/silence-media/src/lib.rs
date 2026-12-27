pub mod embed;
pub mod image_proc;
pub mod video;

pub use embed::{extract_urls, fetch_private_embed, parse_og_html};
pub use image_proc::{decode_animated_gif, guess_mime, strip_exif_and_prepare, GifFrame, PreparedImage};
pub use video::{InMemoryVideoPlayer, RgbaFrame};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum MediaError {
    #[error("image error: {0}")]
    Image(#[from] image::ImageError),
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] silence_crypto::CryptoError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("video playback unavailable: {0}")]
    Video(String),
    #[error("invalid media: {0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, MediaError>;

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageBuffer, Rgba};
    use std::io::Cursor;

    #[test]
    fn strip_exif_removes_synthetic_gps_comment() {
        // Create tiny valid PNG then convert to JPEG and inject a synthetic APP1 EXIF segment
        let img: ImageBuffer<Rgba<u8>, Vec<u8>> =
            ImageBuffer::from_fn(8, 8, |x, y| Rgba([(x * 30) as u8, (y * 30) as u8, 128, 255]));
        let mut raw_jpg = Vec::new();
        {
            let rgb = image::DynamicImage::ImageRgba8(img).to_rgb8();
            let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut raw_jpg, 90);
            enc.encode_image(&rgb).unwrap();
        }
        // Inject APP1 marker (0xFF 0xE1) with secret GPS marker right after SOI (0xFF 0xD8)
        let canary = b"Exif\0\0GPS_SECRET_LAT_40_7128_LON_74_0060";
        let seg_len = (canary.len() + 2) as u16;
        let mut dirty = Vec::new();
        dirty.extend_from_slice(&raw_jpg[..2]);
        dirty.push(0xFF);
        dirty.push(0xE1);
        dirty.extend_from_slice(&seg_len.to_be_bytes());
        dirty.extend_from_slice(canary);
        dirty.extend_from_slice(&raw_jpg[2..]);

        assert!(dirty.windows(10).any(|w| w == b"GPS_SECRET"));

        let cleaned = strip_exif_and_prepare(&dirty, "image/jpeg").unwrap();
        assert!(!cleaned.clean_bytes.windows(10).any(|w| w == b"GPS_SECRET"));
        assert_eq!(cleaned.width, 8);
        assert_eq!(cleaned.height, 8);
        assert!(!cleaned.thumbnail_png.is_empty());
        let _ = Cursor::new(&cleaned.thumbnail_png);
    }

    #[test]
    fn url_extraction_and_og_parsing() {
        let urls = extract_urls("check https://example.com/post?a=1 and (http://rust-lang.org).");
        assert_eq!(urls.len(), 2);
        let html = r#"<html><head>
            <meta property="og:title" content="Rust &amp; Privacy" />
            <meta property="og:description" content="Zero-touch E2EE" />
            <meta property="og:site_name" content="Example" />
            <meta property="og:image" content="/thumb.png" />
        </head></html>"#;
        let (embed, img) = parse_og_html("https://example.com/post", html);
        assert_eq!(embed.title.as_deref(), Some("Rust & Privacy"));
        assert_eq!(embed.description.as_deref(), Some("Zero-touch E2EE"));
        assert_eq!(embed.site_name.as_deref(), Some("Example"));
        assert_eq!(img.as_deref(), Some("/thumb.png"));
    }
}
