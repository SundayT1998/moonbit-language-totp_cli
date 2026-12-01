///|
/// Append the Merkle–Damgård padding shared by SHA-256 and SHA-512: a single
/// `0x80` byte, zeros up to `block_size - length_field` mod `block_size`, then
/// the message bit length as a big-endian integer of `length_field` bytes.
///
/// Returns the tail starting at `full_blocks * block_size`, i.e. only the
/// partial block plus padding, never the whole message.
///
/// A `Bytes` can hold at most `2^32` bytes, so its bit length always fits the
/// low 8 bytes; the remaining high bytes of SHA-512's 16-byte length field stay
/// zero.
fn pad_tail(data : Bytes, block_size : Int32, length_field : Int32) -> Bytes {
  let length = data.length()
  let full_blocks = length / block_size
  let tail_len = length - full_blocks * block_size
  // At least one padding block, plus a second one when the length field no
  // longer fits after the 0x80 byte.
  let tail_blocks = if tail_len + 1 + length_field <= block_size {
    1
  } else {
    2
  }
  let tail : FixedArray[Byte] = FixedArray::make(
    tail_blocks * block_size,
    b'\x00',
  )
  for i in 0..<tail_len {
    tail[i] = data[full_blocks * block_size + i]
  }
  tail[tail_len] = b'\x80'
  let bit_len : UInt64 = length.to_uint64() * 8UL
  let length_offset = tail_blocks * block_size - length_field
  let low_bytes = if length_field < 8 { length_field } else { 8 }
  for i in 0..<low_bytes {
    let shift = (low_bytes - 1 - i) * 8
    tail[length_offset + length_field - low_bytes + i] = ((bit_len >> shift) &
    0xFFUL).to_byte()
  }
  tail.unsafe_reinterpret_as_bytes()
}
