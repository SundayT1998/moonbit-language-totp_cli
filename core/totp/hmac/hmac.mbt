///|
/// SHA-1 block size in bytes (RFC 2104 uses the underlying hash block size).
let sha1_block_size : Int32 = 64

///|

///|
/// Build a `block_size` byte pad, then XOR the key into its prefix in place.
fn pad_with(key : Bytes, block_size : Int32, pad : Int32) -> Bytes {
  let out : FixedArray[Byte] = FixedArray::make(block_size, pad.to_byte())
  for i in 0..<key.length() {
    out[i] = (out[i].to_int() ^ key[i].to_int()).to_byte()
  }
  out.unsafe_reinterpret_as_bytes()
}

///|
/// HMAC-SHA1 as defined by RFC 2104.
///
/// `HMAC(K, m) = H((K' ^ opad) || H((K' ^ ipad) || m))`, where `K'` is the key
/// reduced to the 64-byte SHA-1 block size: hashed first when longer, zero
/// padded when shorter.
///
/// ```text
/// hmac_sha1(b"key", b"The quick brown fox jumps over the lazy dog")
///   == b"\xde\x7c\x9b\x85\xb8\xb7\x8a\xa6\xbc\x8a\x7c\x75\x71\x54\x0d\x7f\xa3\xb7\x5f\x4f"
/// ```
pub fn hmac_sha1(key : Bytes, message : Bytes) -> Bytes {
  let block_key = if key.length() > sha1_block_size {
    @sha1_impl.sha1(key)
  } else {
    key
  }
  let inner_pad = pad_with(block_key, sha1_block_size, 0x36)
  let inner = @sha1_impl.sha1(inner_pad + message)
  let outer_pad = pad_with(block_key, sha1_block_size, 0x5C)
  @sha1_impl.sha1(outer_pad + inner)
}
