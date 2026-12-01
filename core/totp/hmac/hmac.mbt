///|
/// Hash functions HMAC can be built on.
///
/// This mirrors `@hotp.Algorithm` but lives at the primitive layer: the OTP
/// layer owns the user-facing enum, HMAC owns the block sizes, and `hotp` maps
/// one to the other. Keeping them apart lets the digest implementations stay
/// free of any OTP concepts.
#derive(Eq, Debug)
pub(all) enum HashFunction {
  Sha1
  Sha256
  Sha512
}

///|
/// Block size in bytes (RFC 2104 uses the underlying hash block size) and the
/// base/final hash used to build the inner and outer digests.
fn hash_block_size(hash : HashFunction) -> Int32 {
  match hash {
    Sha1 => 64
    Sha256 => 64
    Sha512 => 128
  }
}

///|
/// `H(data)` for the one-shot case.
fn hash_data(hash : HashFunction, data : Bytes) -> Bytes {
  match hash {
    Sha1 => @sha1_impl.sha1(data)
    Sha256 => @sha256_impl.sha256(data)
    Sha512 => @sha512_impl.sha512(data)
  }
}

///|
/// `H(prefix || data)` without materialising `prefix || data`.
///
/// HMAC always hashes `<pad> || something`, and the pad is a full block, so
/// feeding it through the streaming hasher keeps the per-call allocation down to
/// the digest itself.
fn hash_concat(hash : HashFunction, prefix : Bytes, data : Bytes) -> Bytes {
  match hash {
    Sha1 => @sha1_impl.sha1(prefix + data)
    Sha256 => {
      let hasher = @sha256_impl.Sha256Hasher::new()
      hasher.update(prefix)
      hasher.update(data)
      hasher.finalize()
    }
    Sha512 => {
      let hasher = @sha512_impl.Sha512Hasher::new()
      hasher.update(prefix)
      hasher.update(data)
      hasher.finalize()
    }
  }
}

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
/// HMAC as defined by RFC 2104, parameterised over the hash.
///
/// `HMAC(K, m) = H((K' ^ opad) || H((K' ^ ipad) || m))`, where `K'` is the key
/// reduced to the hash block size: hashed first when longer, zero padded when
/// shorter.
///
/// ```text
/// hmac(Sha1, b"key", b"The quick brown fox jumps over the lazy dog")
///   == b"\xde\x7c\x9b\x85\xb8\xb7\x8a\xa6\xbc\x8a\x7c\x75\x71\x54\x0d\x7f\xa3\xb7\x5f\x4f"
/// ```
pub fn hmac(hash : HashFunction, key : Bytes, message : Bytes) -> Bytes {
  let block_size = hash_block_size(hash)
  let block_key = if key.length() > block_size {
    hash_data(hash, key)
  } else {
    key
  }
  let inner_pad = pad_with(block_key, block_size, 0x36)
  let inner = hash_concat(hash, inner_pad, message)
  let outer_pad = pad_with(block_key, block_size, 0x5C)
  hash_concat(hash, outer_pad, inner)
}

///|
/// HMAC-SHA1. Kept as a named entry point because it is the RFC 4226 / 6238
/// default and reads better at the call site than `hmac(Sha1, ...)`.
pub fn hmac_sha1(key : Bytes, message : Bytes) -> Bytes {
  hmac(Sha1, key, message)
}
