///|
/// Round constants: the first 64 bits of the fractional parts of the cube roots
/// of the first 80 primes (FIPS 180-4 section 4.2.3). All arithmetic below is
/// `UInt64`, so "+" wraps modulo 2^64 as the standard requires.
let round_constants : FixedArray[UInt64] = [
  0x428A2F98D728AE22UL, 0x7137449123EF65CDUL, 0xB5C0FBCFEC4D3B2FUL, 0xE9B5DBA58189DBBCUL,
  0x3956C25BF348B538UL, 0x59F111F1B605D019UL, 0x923F82A4AF194F9BUL, 0xAB1C5ED5DA6D8118UL,
  0xD807AA98A3030242UL, 0x12835B0145706FBEUL, 0x243185BE4EE4B28CUL, 0x550C7DC3D5FFB4E2UL,
  0x72BE5D74F27B896FUL, 0x80DEB1FE3B1696B1UL, 0x9BDC06A725C71235UL, 0xC19BF174CF692694UL,
  0xE49B69C19EF14AD2UL, 0xEFBE4786384F25E3UL, 0x0FC19DC68B8CD5B5UL, 0x240CA1CC77AC9C65UL,
  0x2DE92C6F592B0275UL, 0x4A7484AA6EA6E483UL, 0x5CB0A9DCBD41FBD4UL, 0x76F988DA831153B5UL,
  0x983E5152EE66DFABUL, 0xA831C66D2DB43210UL, 0xB00327C898FB213FUL, 0xBF597FC7BEEF0EE4UL,
  0xC6E00BF33DA88FC2UL, 0xD5A79147930AA725UL, 0x06CA6351E003826FUL, 0x142929670A0E6E70UL,
  0x27B70A8546D22FFCUL, 0x2E1B21385C26C926UL, 0x4D2C6DFC5AC42AEDUL, 0x53380D139D95B3DFUL,
  0x650A73548BAF63DEUL, 0x766A0ABB3C77B2A8UL, 0x81C2C92E47EDAEE6UL, 0x92722C851482353BUL,
  0xA2BFE8A14CF10364UL, 0xA81A664BBC423001UL, 0xC24B8B70D0F89791UL, 0xC76C51A30654BE30UL,
  0xD192E819D6EF5218UL, 0xD69906245565A910UL, 0xF40E35855771202AUL, 0x106AA07032BBD1B8UL,
  0x19A4C116B8D2D0C8UL, 0x1E376C085141AB53UL, 0x2748774CDF8EEB99UL, 0x34B0BCB5E19B48A8UL,
  0x391C0CB3C5C95A63UL, 0x4ED8AA4AE3418ACBUL, 0x5B9CCA4F7763E373UL, 0x682E6FF3D6B2B8A3UL,
  0x748F82EE5DEFB2FCUL, 0x78A5636F43172F60UL, 0x84C87814A1F0AB72UL, 0x8CC702081A6439ECUL,
  0x90BEFFFA23631E28UL, 0xA4506CEBDE82BDE9UL, 0xBEF9A3F7B2C67915UL, 0xC67178F2E372532BUL,
  0xCA273ECEEA26619CUL, 0xD186B8C721C0C207UL, 0xEADA7DD6CDE0EB1EUL, 0xF57D4F7FEE6ED178UL,
  0x06F067AA72176FBAUL, 0x0A637DC5A2C898A6UL, 0x113F9804BEF90DAEUL, 0x1B710B35131C471BUL,
  0x28DB77F523047D84UL, 0x32CAAB7B40C72493UL, 0x3C9EBE0A15C9BEBCUL, 0x431D67C49C100D4CUL,
  0x4CC5D4BECB3E42B6UL, 0x597F299CFC657E2AUL, 0x5FCB6FAB3AD6FAECUL, 0x6C44198C4A475817UL,
]

///|
/// Initial hash value `H(0)` (FIPS 180-4 section 5.3.5).
let initial_state : FixedArray[UInt64] = [
  0x6A09E667F3BCC908UL, 0xBB67AE8584CAA73BUL, 0x3C6EF372FE94F82BUL, 0xA54FF53A5F1D36F1UL,
  0x510E527FADE682D1UL, 0x9B05688C2B3E6C1FUL, 0x1F83D9ABFB41BD6BUL, 0x5BE0CD19137E2179UL,
]

///|
/// `rotl(x, n)` — rotate a 64-bit word left by `n` bits.
fn rotl(x : UInt64, n : Int32) -> UInt64 {
  if n == 0 {
    x
  } else {
    (x << n) | (x >> (64 - n))
  }
}

///|
/// `rotr(x, n)` — rotate a 64-bit word right by `n` bits.
fn rotr(x : UInt64, n : Int32) -> UInt64 {
  rotl(x, 64 - n)
}

///|
/// Big-endian read of a 64-bit word from `data[offset..offset+8]`.
fn read_u64_be(data : Bytes, offset : Int32) -> UInt64 {
  let mut value : UInt64 = 0UL
  for i in 0..<8 {
    value = (value << 8) |
      data[offset + i].to_int().reinterpret_as_uint().to_uint64()
  }
  value
}

///|
/// Process one 1024-bit block, updating the eight state words in place.
///
/// The message schedule lives in a `FixedArray` and is reused across the 80
/// rounds; nothing is allocated per block.
fn compress(state : FixedArray[UInt64], block : Bytes, offset : Int32) -> Unit {
  let w : FixedArray[UInt64] = FixedArray::make(80, 0UL)
  for i in 0..<16 {
    w[i] = read_u64_be(block, offset + i * 8)
  }
  for i in 16..<80 {
    let x = w[i - 15]
    let y = w[i - 2]
    let s0 = rotr(x, 1) ^ rotr(x, 8) ^ (x >> 7)
    let s1 = rotr(y, 19) ^ rotr(y, 61) ^ (y >> 6)
    w[i] = w[i - 16] + s0 + w[i - 7] + s1
  }
  let mut a = state[0]
  let mut b = state[1]
  let mut c = state[2]
  let mut d = state[3]
  let mut e = state[4]
  let mut f = state[5]
  let mut g = state[6]
  let mut h = state[7]
  for i in 0..<80 {
    let s1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41)
    let ch = (e & f) ^ ((e ^ 0xFFFFFFFFFFFFFFFFUL) & g)
    let temp1 = h + s1 + ch + round_constants[i] + w[i]
    let s0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39)
    let maj = (a & b) ^ (a & c) ^ (b & c)
    let temp2 = s0 + maj
    h = g
    g = f
    f = e
    e = d + temp1
    d = c
    c = b
    b = a
    a = temp1 + temp2
  }
  state[0] = state[0] + a
  state[1] = state[1] + b
  state[2] = state[2] + c
  state[3] = state[3] + d
  state[4] = state[4] + e
  state[5] = state[5] + f
  state[6] = state[6] + g
  state[7] = state[7] + h
}

///|
/// Write the eight state words out as 64 big-endian bytes.
fn state_to_bytes(state : FixedArray[UInt64]) -> Bytes {
  let out : FixedArray[Byte] = FixedArray::make(64, b'\x00')
  for i in 0..<8 {
    for j in 0..<8 {
      let shift = (7 - j) * 8
      out[i * 8 + j] = ((state[i] >> shift) & 0xFFUL).to_byte()
    }
  }
  out.unsafe_reinterpret_as_bytes()
}

///|
/// Streaming SHA-512 (FIPS 180-4).
///
/// A 1024-bit block and a 128-bit length field, so unlike SHA-256 the padding
/// needs up to two extra blocks.
pub(all) struct Sha512Hasher {
  mut state : FixedArray[UInt64]
  mut buffer : FixedArray[Byte]
  mut buffered : Int32
  mut total_bytes : Int64
}

///|
/// A hasher that has consumed no data yet.
pub fn Sha512Hasher::new() -> Sha512Hasher {
  {
    state: initial_state.copy(),
    buffer: FixedArray::make(128, b'\x00'),
    buffered: 0,
    total_bytes: 0L,
  }
}

///|
/// Feed another chunk of the message.
pub fn Sha512Hasher::update(self : Sha512Hasher, data : Bytes) -> Unit {
  for i in 0..<data.length() {
    self.buffer[self.buffered] = data[i]
    self.buffered += 1
    if self.buffered == 128 {
      compress(self.state, self.buffer.unsafe_reinterpret_as_bytes(), 0)
      self.buffered = 0
    }
  }
  self.total_bytes = self.total_bytes + data.length().to_int64()
}

///|
/// Finish and return the 64 byte digest. The hasher must not be reused.
pub fn Sha512Hasher::finalize(self : Sha512Hasher) -> Bytes {
  // A single 0x80, zeros up to 112 mod 128, then the 128-bit big-endian bit
  // length. The high half is always zero for a 64-bit `total_bytes`.
  let pad_len = if self.buffered >= 112 {
    256 - self.buffered
  } else {
    128 - self.buffered
  }
  let pad : FixedArray[Byte] = FixedArray::make(pad_len, b'\x00')
  pad[0] = b'\x80'
  let bit_len : UInt64 = self.total_bytes.reinterpret_as_uint64() * 8UL
  for i in 0..<8 {
    let shift = (7 - i) * 8
    pad[pad_len - 8 + i] = ((bit_len >> shift) & 0xFFUL).to_byte()
  }
  self.update(pad.unsafe_reinterpret_as_bytes())
  state_to_bytes(self.state)
}

///|
/// SHA-512 digest (FIPS 180-4), returned as 64 raw bytes.
///
/// ```text
/// sha512(b"abc")
///   == b"\xdd\xaf\x35\xa1\x93\x61\x7a\xba\xcc\x41\x73\x49\xae\x20\x41\x31..."
/// ```
pub fn sha512(data : Bytes) -> Bytes {
  let hasher = Sha512Hasher::new()
  hasher.update(data)
  hasher.finalize()
}
