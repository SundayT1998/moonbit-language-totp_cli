///|
/// A key of exactly one block is used as-is for every algorithm; one byte more
/// makes it longer than SHA-1 / SHA-256's 64-byte block but still shorter than
/// SHA-512's 128-byte block, so the three disagree on whether to hash it.
test "key reduction follows each algorithm's block size" {
  let key64 = Bytes::make(64, b'k')
  assert_eq(reduce_key(key64, sha1_block_size, @sha1_impl.sha1), key64)
  assert_eq(reduce_key(key64, sha256_block_size, @sha256_impl.sha256), key64)
  assert_eq(reduce_key(key64, sha512_block_size, @sha256_impl.sha512), key64)
  let key65 = Bytes::make(65, b'k')
  assert_eq(
    reduce_key(key65, sha1_block_size, @sha1_impl.sha1),
    @sha1_impl.sha1(key65),
  )
  assert_eq(
    reduce_key(key65, sha256_block_size, @sha256_impl.sha256),
    @sha256_impl.sha256(key65),
  )
  // SHA-512 keeps a 65-byte key intact; only 129 bytes would be hashed.
  assert_eq(reduce_key(key65, sha512_block_size, @sha256_impl.sha512), key65)
  let key129 = Bytes::make(129, b'k')
  assert_eq(
    reduce_key(key129, sha512_block_size, @sha256_impl.sha512),
    @sha256_impl.sha512(key129),
  )
}

///|
test "an empty key is all zeros after padding" {
  let empty : Bytes = b""
  let expected = @sha256_impl.sha256(
    Bytes::make(64, b'\x5c') + @sha256_impl.sha256(Bytes::make(64, b'\x36')),
  )
  assert_eq(hmac_sha256(empty, b""), expected)
}

///|
test "block sizes differ per algorithm" {
  assert_eq(sha1_block_size, 64)
  assert_eq(sha256_block_size, 64)
  assert_eq(sha512_block_size, 128)
}
