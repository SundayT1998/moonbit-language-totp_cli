///|
/// Round constants: the first 32 bits of the fractional parts of the cube roots
/// of the first 64 primes (FIPS 180-4 section 4.2.2). All arithmetic below is
/// `UInt32`, so "+" wraps modulo 2^32 as the standard requires.
let round_constants : FixedArray[UInt32] = [
  0x428A2F98U, 0x71374491U, 0xB5C0FBCFU, 0xE9B5DBA5U, 0x3956C25BU, 0x59F111F1U, 0x923F82A4U,
  0xAB1C5ED5U, 0xD807AA98U, 0x12835B01U, 0x243185BEU, 0x550C7DC3U, 0x72BE5D74U, 0x80DEB1FEU,
  0x9BDC06A7U, 0xC19BF174U, 0xE49B69C1U, 0xEFBE4786U, 0x0FC19DC6U, 0x240CA1CCU, 0x2DE92C6FU,
  0x4A7484AAU, 0x5CB0A9DCU, 0x76F988DAU, 0x983E5152U, 0xA831C66DU, 0xB00327C8U, 0xBF597FC7U,
  0xC6E00BF3U, 0xD5A79147U, 0x06CA6351U, 0x14292967U, 0x27B70A85U, 0x2E1B2138U, 0x4D2C6DFCU,
  0x53380D13U, 0x650A7354U, 0x766A0ABBU, 0x81C2C92EU, 0x92722C85U, 0xA2BFE8A1U, 0xA81A664BU,
  0xC24B8B70U, 0xC76C51A3U, 0xD192E819U, 0xD6990624U, 0xF40E3585U, 0x106AA070U, 0x19A4C116U,
  0x1E376C08U, 0x2748774CU, 0x34B0BCB5U, 0x391C0CB3U, 0x4ED8AA4AU, 0x5B9CCA4FU, 0x682E6FF3U,
  0x748F82EEU, 0x78A5636FU, 0x84C87814U, 0x8CC70208U, 0x90BEFFFAU, 0xA4506CEBU, 0xBEF9A3F7U,
  0xC67178F2U,
]

///|
/// Initial hash value `H(0)` (FIPS 180-4 section 5.3.3).
let initial_state : FixedArray[UInt32] = [
  0x6A09E667U, 0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU, 0x510E527FU, 0x9B05688CU, 0x1F83D9ABU,
  0x5BE0CD19U,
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
/// `rotr(x, n)` — rotate a 32-bit word right by `n` bits.
fn rotr(x : UInt32, n : Int32) -> UInt32 {
  rotl(x, 32 - n)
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
/// Process one 512-bit block, updating the eight state words in place.
///
/// The message schedule lives in a `FixedArray` and is reused across the 64
/// rounds; nothing is allocated per block.
fn compress(state : FixedArray[UInt32], block : Bytes, offset : Int32) -> Unit {
  let w : FixedArray[UInt32] = FixedArray::make(64, 0U)
  for i in 0..<16 {
    w[i] = read_u32_be(block, offset + i * 4)
  }
  for i in 16..<64 {
    let x = w[i - 15]
    let y = w[i - 2]
    let s0 = rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)
    let s1 = rotr(y, 17) ^ rotr(y, 19) ^ (y >> 10)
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
  for i in 0..<64 {
    let s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
    let ch = (e & f) ^ ((e ^ 0xFFFFFFFFU) & g)
    let temp1 = h + s1 + ch + round_constants[i] + w[i]
    let s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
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
/// Streaming SHA-256 (FIPS 180-4).
///
/// HMAC hashes `ipad || message`, and a message is often already at hand in
/// pieces, so the padding step is kept away from callers instead of forcing
/// them to concatenate first. Feed chunks with `update`, get the 32 byte
/// digest from `finalize`.
pub(all) struct Sha256Hasher {
  mut state : FixedArray[UInt32]
  mut buffer : FixedArray[Byte]
  mut buffered : Int32
  mut total_bytes : Int64
}

///|
/// A hasher that has consumed no data yet.
pub fn Sha256Hasher::new() -> Sha256Hasher {
  {
    state: initial_state.copy(),
    buffer: FixedArray::make(64, b'\x00'),
    buffered: 0,
    total_bytes: 0L,
  }
}

///|
/// Feed another chunk of the message.
pub fn Sha256Hasher::update(self : Sha256Hasher, data : Bytes) -> Unit {
  for i in 0..<data.length() {
    self.buffer[self.buffered] = data[i]
    self.buffered += 1
    if self.buffered == 64 {
      compress(self.state, self.buffer.unsafe_reinterpret_as_bytes(), 0)
      self.buffered = 0
    }
  }
  self.total_bytes = self.total_bytes + data.length().to_int64()
}

///|
/// Finish and return the 32 byte digest. The hasher must not be reused.
pub fn Sha256Hasher::finalize(self : Sha256Hasher) -> Bytes {
  // A single 0x80, zeros up to 56 mod 64, then the 64-bit big-endian bit
  // length of everything fed so far.
  let pad_len = if self.buffered >= 56 {
    128 - self.buffered
  } else {
    64 - self.buffered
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
/// Write the eight state words out as 32 big-endian bytes.
fn state_to_bytes(state : FixedArray[UInt32]) -> Bytes {
  let out : FixedArray[Byte] = FixedArray::make(32, b'\x00')
  for i in 0..<8 {
    for j in 0..<4 {
      let shift = (3 - j) * 8
      out[i * 4 + j] = ((state[i] >> shift) & 0xFFU).to_byte()
    }
  }
  out.unsafe_reinterpret_as_bytes()
}

///|
/// SHA-256 digest (FIPS 180-4), returned as 32 raw bytes.
///
/// ```text
/// sha256(b"abc")
///   == b"\xba\x78\x16\xbf\x8f\x01\xcf\xea\x41\x41\x40\xde\x5d\xae\x22\x23..."
/// ```
pub fn sha256(data : Bytes) -> Bytes {
  let hasher = Sha256Hasher::new()
  hasher.update(data)
  hasher.finalize()
}
