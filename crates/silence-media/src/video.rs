use std::io::{Cursor, Read, Seek, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;

use silence_crypto::DecryptingReader;

use crate::{MediaError, Result};

#[derive(Clone, Debug)]
pub struct RgbaFrame {
    pub rgba: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

/// Pure-memory video frame extractor/player operating over encrypted `SCMF` streams.
/// Decrypted video bytes are NEVER written to disk — they are streamed via `DecryptingReader`
/// directly into an `ffmpeg` subprocess stdin pipe (`pipe:0`) and read back as raw RGBA frames.
pub struct InMemoryVideoPlayer {
    encrypted_scmf: Arc<[u8]>,
    file_key: [u8; 32],
    pub width: u32,
    pub height: u32,
    pub duration_ms: u64,
}

impl InMemoryVideoPlayer {
    pub fn ffmpeg_available() -> bool {
        Command::new("ffmpeg")
            .arg("-version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    pub fn from_encrypted_bytes(encrypted_scmf: Vec<u8>, file_key: [u8; 32]) -> Result<Self> {
        let (width, height, duration_ms) = probe_via_stdin(&encrypted_scmf, &file_key)
            .unwrap_or((320, 180, 0));
        Ok(Self {
            encrypted_scmf: Arc::from(encrypted_scmf),
            file_key,
            width,
            height,
            duration_ms,
        })
    }

    /// Extracts a preview thumbnail from an encrypted SCMF video stream strictly in memory.
    pub fn extract_thumbnail_png(encrypted_scmf: &[u8], file_key: &[u8; 32]) -> Result<(Vec<u8>, u32, u32, u64)> {
        let player = Self::from_encrypted_bytes(encrypted_scmf.to_vec(), *file_key)?;
        let seek_ms = if player.duration_ms > 2000 { 500 } else { 0 };
        let frame = player.decode_frame_at(seek_ms, 320)?;
        let rgba = image::RgbaImage::from_raw(frame.width, frame.height, frame.rgba)
            .ok_or_else(|| MediaError::Video("invalid rgba buffer".into()))?;
        let png = crate::image_proc::encode_thumbnail_png(&image::DynamicImage::ImageRgba8(rgba), 240)?;
        Ok((png, player.width, player.height, player.duration_ms))
    }

    /// Decodes a single frame at `timestamp_ms`, scaled to fit `max_width` while keeping aspect ratio.
    pub fn decode_frame_at(&self, timestamp_ms: u64, max_width: u32) -> Result<RgbaFrame> {
        if !Self::ffmpeg_available() {
            return Err(MediaError::Video(
                "ffmpeg not found on PATH — install ffmpeg for inline video playback".into(),
            ));
        }

        let target_w = max_width.min(self.width.max(2));
        let target_w = target_w - (target_w % 2);
        let aspect = (self.height.max(1) as f32) / (self.width.max(1) as f32);
        let target_h = ((target_w as f32) * aspect).round().max(2.0) as u32;
        let target_h = target_h - (target_h % 2);

        let seek_sec = (timestamp_ms as f64) / 1000.0;
        let mut child = Command::new("ffmpeg")
            .args([
                "-hide_banner",
                "-loglevel",
                "error",
                "-i",
                "pipe:0",
                "-ss",
                &format!("{seek_sec:.3}"),
                "-frames:v",
                "1",
                "-vf",
                &format!("scale={target_w}:{target_h}"),
                "-f",
                "rawvideo",
                "-pix_fmt",
                "rgba",
                "pipe:1",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| MediaError::Video(format!("spawn ffmpeg: {e}")))?;

        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| MediaError::Video("failed to open ffmpeg stdin".into()))?;
        let mut reader = DecryptingReader::new(Cursor::new(Arc::clone(&self.encrypted_scmf)), &self.file_key)?;

        let writer_handle = std::thread::spawn(move || {
            let mut buf = [0u8; 32768];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if stdin.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        });

        let mut rgba = Vec::new();
        if let Some(mut stdout) = child.stdout.take() {
            stdout.read_to_end(&mut rgba)?;
        }
        let _ = writer_handle.join();
        let _ = child.wait()?;

        let expected = (target_w * target_h * 4) as usize;
        if rgba.len() < expected {
            return Err(MediaError::Video(format!(
                "short video frame ({} < {expected} bytes)",
                rgba.len()
            )));
        }
        rgba.truncate(expected);
        Ok(RgbaFrame {
            rgba,
            width: target_w,
            height: target_h,
        })
    }
}

fn probe_via_stdin(encrypted_scmf: &[u8], file_key: &[u8; 32]) -> Result<(u32, u32, u64)> {
    let mut reader = DecryptingReader::new(Cursor::new(encrypted_scmf), file_key)?;
    let _ = reader.seek(std::io::SeekFrom::Start(0));

    let mut child = Command::new("ffprobe")
        .args([
            "-v",
            "error",
            "-select_streams",
            "v:0",
            "-show_entries",
            "stream=width,height:format=duration",
            "-of",
            "default=noprint_wrappers=1",
            "pipe:0",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| MediaError::Video(format!("spawn ffprobe: {e}")))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| MediaError::Video("ffprobe stdin missing".into()))?;
    let mut owned = encrypted_scmf.to_vec();
    let key = *file_key;
    let writer = std::thread::spawn(move || {
        if let Ok(mut dec) = DecryptingReader::new(Cursor::new(&mut owned), &key) {
            let mut buf = [0u8; 32768];
            while let Ok(n) = dec.read(&mut buf) {
                if n == 0 || stdin.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    });

    let mut out = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        stdout.read_to_string(&mut out)?;
    }
    let _ = writer.join();
    let _ = child.wait();

    let mut w = 320u32;
    let mut h = 180u32;
    let mut dur_ms = 0u64;
    for line in out.lines() {
        if let Some(v) = line.strip_prefix("width=") {
            w = v.trim().parse().unwrap_or(w);
        } else if let Some(v) = line.strip_prefix("height=") {
            h = v.trim().parse().unwrap_or(h);
        } else if let Some(v) = line.strip_prefix("duration=") {
            if let Ok(secs) = v.trim().parse::<f64>() {
                dur_ms = (secs * 1000.0) as u64;
            }
        }
    }
    Ok((w, h, dur_ms))
}
