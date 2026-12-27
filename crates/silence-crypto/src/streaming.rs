use std::io::{self, Read, Seek, SeekFrom, Write};

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use serde::{Deserialize, Serialize};

use crate::{CryptoError, Result};

pub const SCMF_MAGIC: &[u8; 4] = b"SCMF";
pub const SCMF_VERSION: u8 = 1;
pub const SCMF_HEADER_LEN: usize = 4 + 1 + 4 + 8 + 16; // 33 bytes
pub const AEAD_TAG_LEN: usize = 16;
pub const DEFAULT_CHUNK_SIZE: u32 = 65536;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MediaCryptoSummary {
    pub blake3_hash: [u8; 32],
    pub plaintext_len: u64,
    pub ciphertext_len: u64,
    pub chunk_size: u32,
}

fn derive_chunk_nonce(salt: &[u8; 16], chunk_idx: u64) -> XNonce {
    let mut input = [0u8; 24];
    input[..16].copy_from_slice(salt);
    input[16..24].copy_from_slice(&chunk_idx.to_le_bytes());
    let derived = blake3::derive_key("silencecord-scmf-nonce-v1", &input);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&derived[..24]);
    XNonce::from(nonce)
}

fn chunk_aad(chunk_idx: u64, is_final: bool, total_plaintext_len: u64) -> [u8; 17] {
    let mut aad = [0u8; 17];
    aad[..8].copy_from_slice(&chunk_idx.to_le_bytes());
    aad[8] = u8::from(is_final);
    aad[9..17].copy_from_slice(&total_plaintext_len.to_le_bytes());
    aad
}

/// Encrypts an arbitrary byte stream into the seekable SCMF chunked XChaCha20-Poly1305 format.
/// Note: `total_plaintext_len` is written into the header so random-access seek decoders know
/// exact bounds without scanning the entire encrypted file.
pub fn encrypt_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    file_key: &[u8; 32],
    chunk_size: u32,
    total_plaintext_len: u64,
) -> Result<MediaCryptoSummary> {
    if chunk_size == 0 {
        return Err(CryptoError::InvalidFormat("chunk_size cannot be 0".into()));
    }
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|e| CryptoError::Rng(e.to_string()))?;

    let mut header = [0u8; SCMF_HEADER_LEN];
    header[0..4].copy_from_slice(SCMF_MAGIC);
    header[4] = SCMF_VERSION;
    header[5..9].copy_from_slice(&chunk_size.to_le_bytes());
    header[9..17].copy_from_slice(&total_plaintext_len.to_le_bytes());
    header[17..33].copy_from_slice(&salt);

    let mut hasher = blake3::Hasher::new();
    writer.write_all(&header)?;
    hasher.update(&header);
    let mut ciphertext_len = header.len() as u64;

    let cipher = XChaCha20Poly1305::new(&Key::from(*file_key));
    let mut buf = vec![0u8; chunk_size as usize];
    let mut written_plain = 0u64;
    let mut chunk_idx = 0u64;

    loop {
        let mut filled = 0;
        while filled < buf.len() {
            let n = reader.read(&mut buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            if chunk_idx == 0 && total_plaintext_len == 0 {
                // Empty file produces 1 final empty authenticated chunk
                let nonce = derive_chunk_nonce(&salt, 0);
                let aad = chunk_aad(0, true, 0);
                let ct = cipher
                    .encrypt(&nonce, Payload { msg: &[], aad: &aad })
                    .map_err(|_| CryptoError::EncryptFailed)?;
                writer.write_all(&ct)?;
                hasher.update(&ct);
                ciphertext_len += ct.len() as u64;
            }
            break;
        }

        written_plain += filled as u64;
        let is_final = written_plain >= total_plaintext_len;
        let nonce = derive_chunk_nonce(&salt, chunk_idx);
        let aad = chunk_aad(chunk_idx, is_final, total_plaintext_len);
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &buf[..filled],
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::EncryptFailed)?;
        writer.write_all(&ct)?;
        hasher.update(&ct);
        ciphertext_len += ct.len() as u64;
        chunk_idx += 1;

        if is_final {
            break;
        }
    }

    if written_plain != total_plaintext_len {
        return Err(CryptoError::InvalidFormat(format!(
            "plaintext length mismatch: expected {total_plaintext_len}, got {written_plain}"
        )));
    }

    let hash = *hasher.finalize().as_bytes();
    Ok(MediaCryptoSummary {
        blake3_hash: hash,
        plaintext_len: written_plain,
        ciphertext_len,
        chunk_size,
    })
}

pub fn encrypt_bytes(
    plaintext: &[u8],
    file_key: &[u8; 32],
    chunk_size: u32,
) -> Result<(Vec<u8>, MediaCryptoSummary)> {
    let mut out = Vec::with_capacity(
        SCMF_HEADER_LEN + plaintext.len() + ((plaintext.len() / chunk_size as usize) + 1) * AEAD_TAG_LEN,
    );
    let summary = encrypt_stream(
        io::Cursor::new(plaintext),
        &mut out,
        file_key,
        chunk_size,
        plaintext.len() as u64,
    )?;
    Ok((out, summary))
}

/// Random-access streaming decryptor implementing `Read + Seek`.
/// Decrypts only the requested chunk in memory — never writes plaintext to disk.
pub struct DecryptingReader<R: Read + Seek> {
    inner: R,
    cipher: XChaCha20Poly1305,
    chunk_size: u64,
    total_plaintext_len: u64,
    salt: [u8; 16],
    pos: u64,
    cached_chunk_idx: Option<u64>,
    cached_plain: Vec<u8>,
}

impl<R: Read + Seek> DecryptingReader<R> {
    pub fn new(mut inner: R, file_key: &[u8; 32]) -> Result<Self> {
        inner.seek(SeekFrom::Start(0))?;
        let mut header = [0u8; SCMF_HEADER_LEN];
        inner.read_exact(&mut header)?;
        if &header[0..4] != SCMF_MAGIC {
            return Err(CryptoError::InvalidFormat("bad SCMF magic".into()));
        }
        if header[4] != SCMF_VERSION {
            return Err(CryptoError::InvalidFormat(format!(
                "unsupported SCMF version {}",
                header[4]
            )));
        }
        let chunk_size = u32::from_le_bytes(header[5..9].try_into().unwrap()) as u64;
        if chunk_size == 0 {
            return Err(CryptoError::InvalidFormat("zero chunk_size".into()));
        }
        let total_plaintext_len = u64::from_le_bytes(header[9..17].try_into().unwrap());
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&header[17..33]);

        let cipher = XChaCha20Poly1305::new(&Key::from(*file_key));
        Ok(Self {
            inner,
            cipher,
            chunk_size,
            total_plaintext_len,
            salt,
            pos: 0,
            cached_chunk_idx: None,
            cached_plain: Vec::new(),
        })
    }

    pub fn total_len(&self) -> u64 {
        self.total_plaintext_len
    }

    pub fn read_all(mut self) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(self.total_plaintext_len as usize);
        self.read_to_end(&mut buf)?;
        Ok(buf)
    }

    fn load_chunk(&mut self, chunk_idx: u64) -> io::Result<()> {
        if self.cached_chunk_idx == Some(chunk_idx) {
            return Ok(());
        }
        let num_chunks = if self.total_plaintext_len == 0 {
            1
        } else {
            self.total_plaintext_len.div_ceil(self.chunk_size)
        };
        if chunk_idx >= num_chunks {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "chunk out of range",
            ));
        }

        let is_final = chunk_idx + 1 == num_chunks;
        let expected_plain_len = if self.total_plaintext_len == 0 {
            0
        } else if is_final {
            let rem = self.total_plaintext_len % self.chunk_size;
            if rem == 0 {
                self.chunk_size
            } else {
                rem
            }
        } else {
            self.chunk_size
        };

        let ct_chunk_stride = self.chunk_size + AEAD_TAG_LEN as u64;
        let offset = SCMF_HEADER_LEN as u64 + chunk_idx * ct_chunk_stride;
        let ct_len = expected_plain_len as usize + AEAD_TAG_LEN;

        self.inner.seek(SeekFrom::Start(offset))?;
        let mut ct = vec![0u8; ct_len];
        self.inner.read_exact(&mut ct)?;

        let nonce = derive_chunk_nonce(&self.salt, chunk_idx);
        let aad = chunk_aad(chunk_idx, is_final, self.total_plaintext_len);
        let plain = self
            .cipher
            .decrypt(&nonce, Payload { msg: &ct, aad: &aad })
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SCMF chunk authentication failed",
                )
            })?;

        self.cached_plain = plain;
        self.cached_chunk_idx = Some(chunk_idx);
        Ok(())
    }
}

impl<R: Read + Seek> Read for DecryptingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.total_plaintext_len {
            return Ok(0);
        }
        let chunk_idx = self.pos / self.chunk_size;
        let in_chunk = (self.pos % self.chunk_size) as usize;
        self.load_chunk(chunk_idx)?;
        let avail = self.cached_plain.len().saturating_sub(in_chunk);
        let n = avail.min(buf.len());
        buf[..n].copy_from_slice(&self.cached_plain[in_chunk..in_chunk + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for DecryptingReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let new_pos = match pos {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::End(n) => self.total_plaintext_len as i128 + n as i128,
            SeekFrom::Current(n) => self.pos as i128 + n as i128,
        };
        if new_pos < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek before start of stream",
            ));
        }
        self.pos = new_pos as u64;
        Ok(self.pos)
    }
}
