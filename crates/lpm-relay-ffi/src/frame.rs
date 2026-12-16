//! `"LPMF"` v1 binary frame decoder for secret-bearing Agent -> Relay grants.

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
