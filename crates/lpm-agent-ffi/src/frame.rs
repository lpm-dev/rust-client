//! `"LPMF"` v1 binary framing helpers for secret-bearing C ABI calls.
//!
//! ```text
//! frame = "LPMF" || u8 version=1 || u32be count || count * (u32be length || bytes)
//! ```
//!
//! Field 0 is UTF-8 JSON containing non-secret metadata and 1-based blob
//! indices. Fields `1..count` hold raw secret byte slices so secrets never
//! enter JSON strings or logs.

use serde::Serialize;
use zeroize::Zeroizing;

pub const FRAME_MAGIC: [u8; 4] = *b"LPMF";
pub const FRAME_VERSION: u8 = 1;

pub struct DecodedFrame<'a> {
    pub json: &'a [u8],
    pub blobs: Vec<&'a [u8]>,
}

pub fn decode_frame(bytes: &[u8], max_blobs: usize) -> Option<DecodedFrame<'_>> {
    let rest = bytes.strip_prefix(&FRAME_MAGIC)?;
    let (&version, rest) = rest.split_first()?;
    if version != FRAME_VERSION {
        return None;
    }
    let (count_bytes, mut rest) = rest.split_first_chunk::<4>()?;
    let count = u32::from_be_bytes(*count_bytes) as usize;
    if count == 0 || count - 1 > max_blobs || count > rest.len() / 4 + 1 {
        return None;
    }
    let mut fields = Vec::with_capacity(count);
    for _ in 0..count {
        let (len_bytes, after) = rest.split_first_chunk::<4>()?;
        let len = u32::from_be_bytes(*len_bytes) as usize;
        if len > after.len() {
            return None;
        }
        let (field, after) = after.split_at(len);
        fields.push(field);
        rest = after;
    }
    if !rest.is_empty() {
        return None;
    }
    let json = fields.remove(0);
    Some(DecodedFrame {
        json,
        blobs: fields,
    })
}

pub fn get_blob<'a>(blobs: &[&'a [u8]], index: usize) -> Option<&'a [u8]> {
    index.checked_sub(1).and_then(|i| blobs.get(i).copied())
}

pub struct OutputFrame {
    blobs: Vec<Zeroizing<Vec<u8>>>,
}

impl OutputFrame {
    pub fn new() -> Self {
        Self { blobs: Vec::new() }
    }

    pub fn push_blob(&mut self, bytes: Vec<u8>) -> usize {
        self.blobs.push(Zeroizing::new(bytes));
        self.blobs.len()
    }

    pub fn push_zeroizing_bytes(&mut self, mut bytes: Zeroizing<Vec<u8>>) -> usize {
        self.push_blob(std::mem::take(&mut *bytes))
    }

    pub fn push_zeroizing_str(&mut self, mut value: Zeroizing<String>) -> usize {
        self.push_blob(std::mem::take(&mut *value).into_bytes())
    }

    pub fn encode(self, header: &impl Serialize) -> Result<Vec<u8>, serde_json::Error> {
        let json = serde_json::to_vec(header)?;
        let total =
            4 + 1 + 4 + 4 + json.len() + self.blobs.iter().map(|b| 4 + b.len()).sum::<usize>();
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&FRAME_MAGIC);
        out.push(FRAME_VERSION);
        out.extend_from_slice(&((self.blobs.len() + 1) as u32).to_be_bytes());
        out.extend_from_slice(&(json.len() as u32).to_be_bytes());
        out.extend_from_slice(&json);
        for blob in &self.blobs {
            out.extend_from_slice(&(blob.len() as u32).to_be_bytes());
            out.extend_from_slice(blob);
        }
        debug_assert_eq!(out.len(), total);
        debug_assert_eq!(out.len(), out.capacity());
        Ok(out)
    }
}
