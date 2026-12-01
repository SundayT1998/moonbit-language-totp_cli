///|
/// Block sizes of the underlying hashes (RFC 2104 uses the hash's block size,
/// not its digest size).
let sha1_block_size : Int32 = 64

///|
/// See `sha1_block_size`.
let sha256_block_size : Int32 = 64

///|
/// See `sha1_block_size`.
let sha512_block_size : Int32 = 128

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
/// Reduce `key` to the hash block size the way RFC 2104 section 2 prescribes:
/// hash it first when longer than a block, leave it alone otherwise (the zero
/// padding is applied while XORing into the pad). `hash` is the digest to use,
/// so long keys are hashed with the same algorithm as the message.
fn reduce_key(
  key : Bytes,
  block_size : Int32,
  hash : (Bytes) -> Bytes,
) -> Bytes {
  if key.length() > block_size {
    hash(key)
  } else {
    key
  }
}

///|
/// Generic RFC 2104 HMAC: `H((K' ^ opad) || H((K' ^ ipad) || m))`.
fn hmac(
  key : Bytes,
  message : Bytes,
  block_size : Int32,
  hash : (Bytes) -> Bytes,
) -> Bytes {
  let block_key = reduce_key(key, block_size, hash)
  let inner_pad = pad_with(block_key, block_size, 0x36)
  let inner = hash(inner_pad + message)
  let outer_pad = pad_with(block_key, block_size, 0x5C)
  hash(outer_pad + inner)
}

///|
/// HMAC-SHA1 as defined by RFC 2104, with the 64-byte SHA-1 block size.
///
/// ```text
/// hmac_sha1(b"key", b"The quick brown fox jumps over the lazy dog")
///   == b"\xde\x7c\x9b\x85\xb8\xb7\x8a\xa6\xbc\x8a\x7c\x75\x71\x54\x0d\x7f\xa3\xb7\x5f\x4f"
/// ```
pub fn hmac_sha1(key : Bytes, message : Bytes) -> Bytes {
  hmac(key, message, sha1_block_size, @sha1_impl.sha1)
}

///|
/// HMAC-SHA256 as defined by RFC 2104, with the 64-byte SHA-256 block size.
///
/// ```text
/// hmac_sha256(b"Jefe", b"what do ya want for nothing?")
///   == b"\x5b\xdc\xc1\x46\xbf\x60\x75\x4e\x6a\x04\x24\x26\x08\x95\x75\xc7\x5a\x00\x3f\x08\xf5\xa0\x0d\x08\x21\xa4\xc7\x50\x5d\x39\xe5\x19"
/// ```
pub fn hmac_sha256(key : Bytes, message : Bytes) -> Bytes {
  hmac(key, message, sha256_block_size, @sha256_impl.sha256)
}

///|
/// HMAC-SHA512 as defined by RFC 2104, with the 128-byte SHA-512 block size.
///
/// The block size differs from SHA-1 / SHA-256, so a 64-byte key is *not*
/// hashed here even though it would be for the other two algorithms.
pub fn hmac_sha512(key : Bytes, message : Bytes) -> Bytes {
  hmac(key, message, sha512_block_size, @sha256_impl.sha512)
}
