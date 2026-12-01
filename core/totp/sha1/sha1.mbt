///|
/// Round constants of SHA-1 (FIPS 180-4 section 4.2.1).
let round_constants : FixedArray[UInt32] = [
  0x5A827999U, 0x6ED9EBA1U, 0x8F1BBCDCU, 0xCA62C1D6U,
]

///|
/// `rotl(x, n)` — rotate a 32-bit word left by `n` bits.
fn rotl(x : UInt32, n : Int32) -> UInt32 {
  if n == 0 {
    x
  } else {
    (x << n) | (x >> (32 - n))
  }
}

///|
/// Big-endian read of a 32-bit word from `data[offset..offset+4]`.
fn read_u32_be(data : Bytes, offset : Int32) -> UInt32 {
  (data[offset].to_int().reinterpret_as_uint() << 24) |
  (data[offset + 1].to_int().reinterpret_as_uint() << 16) |
  (data[offset + 2].to_int().reinterpret_as_uint() << 8) |
  data[offset + 3].to_int().reinterpret_as_uint()
}

///|
/// Process one 512-bit block, updating the five state words in place.
///
/// The message schedule lives in a `FixedArray` and is reused across the 80
/// rounds; nothing is allocated per block.
fn compress(state : FixedArray[UInt32], block : Bytes, offset : Int32) -> Unit {
  let w : FixedArray[UInt32] = FixedArray::make(80, 0U)
  for i in 0..<16 {
    w[i] = read_u32_be(block, offset + i * 4)
  }
  for i in 16..<80 {
    w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1)
  }
  let mut a = state[0]
  let mut b = state[1]
  let mut c = state[2]
  let mut d = state[3]
  let mut e = state[4]
  for i in 0..<80 {
    let f = if i < 20 {
      (b & c) | ((b ^ 0xFFFFFFFFU) & d)
    } else if i < 40 {
      b ^ c ^ d
    } else if i < 60 {
      (b & c) | (b & d) | (c & d)
    } else {
      b ^ c ^ d
    }
    let temp = rotl(a, 5) + f + e + round_constants[i / 20] + w[i]
    e = d
    d = c
    c = rotl(b, 30)
    b = a
    a = temp
  }
  state[0] = state[0] + a
  state[1] = state[1] + b
  state[2] = state[2] + c
  state[3] = state[3] + d
  state[4] = state[4] + e
}

///|
/// SHA-1 digest (FIPS 180-4), returned as 20 raw bytes.
///
/// ```text
/// sha1(b"abc") == b"\xa9\x99\x3e\x36\x47\x06\x81\x6a\xba\x3e\x25\x71\x78\x50\xc2\x6c\x9c\xd0\xd8\x9d"
/// ```
pub fn sha1(data : Bytes) -> Bytes {
  let state : FixedArray[UInt32] = [
    0x67452301U, 0xEFCDAB89U, 0x98BADCFEU, 0x10325476U, 0xC3D2E1F0U,
  ]
  let length = data.length()
  let full_blocks = length / 64
  for i in 0..<full_blocks {
    compress(state, data, i * 64)
  }
  // Tail: the remaining bytes, a single 0x80, zero padding to 56 mod 64, then
  // the message bit length as a 64-bit big-endian integer.
  let tail_len = length - full_blocks * 64
  let tail : FixedArray[Byte] = FixedArray::make(128, b'\x00')
  for i in 0..<tail_len {
    tail[i] = data[full_blocks * 64 + i]
  }
  tail[tail_len] = b'\x80'
  let tail_blocks = if tail_len + 1 + 8 <= 64 { 1 } else { 2 }
  let length_offset = tail_blocks * 64 - 8
  let bit_len : UInt64 = length.to_uint64() * 8UL
  for i in 0..<8 {
    let shift = (7 - i) * 8
    tail[length_offset + i] = ((bit_len >> shift) & 0xFFUL).to_byte()
  }
  let tail_bytes : Bytes = tail.unsafe_reinterpret_as_bytes()
  for i in 0..<tail_blocks {
    compress(state, tail_bytes, i * 64)
  }
  let out : FixedArray[Byte] = FixedArray::make(20, b'\x00')
  for i in 0..<5 {
    for j in 0..<4 {
      let shift = (3 - j) * 8
      out[i * 4 + j] = ((state[i] >> shift) & 0xFFU).to_byte()
    }
  }
  out.unsafe_reinterpret_as_bytes()
}

///|
/// SHA-1 of a UTF-8 string.
pub fn sha1_string(s : String) -> Bytes {
  sha1(@utf8.encode(s))
}
