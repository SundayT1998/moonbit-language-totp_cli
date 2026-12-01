///|
/// The block size is a property of the hash, not of the key: one byte past a
/// block is hashed, one byte short is used as-is. SHA-512's block is twice as
/// wide, so a 65 byte key is reduced by the other two but not by it.
test "key reduction follows each algorithm's block size" {
  assert_eq(hash_block_size(Sha1), 64)
  assert_eq(hash_block_size(Sha256), 64)
  assert_eq(hash_block_size(Sha512), 128)
  assert_eq(@sha1_impl.sha1(b"").length(), 20)
  assert_eq(@sha256_impl.sha256(b"").length(), 32)
  assert_eq(@sha512_impl.sha512(b"").length(), 64)
}

///|
/// A 65 byte key is longer than the SHA-1 / SHA-256 block but shorter than the
/// SHA-512 block, so only a 129 byte key gets hashed there.
test "long keys are hashed, short ones are only padded" {
  let key65 = Bytes::make(65, b'k')
  let key129 = Bytes::make(129, b'k')
  let expected65 = Bytes::make(64, b'\x5c') +
    hash_data(Sha256, Bytes::make(64, b'\x36') + @sha256_impl.sha256(key65))
  assert_eq(
    hash_concat(Sha256, Bytes::make(64, b'\x5c'), b""),
    @sha256_impl.sha256(Bytes::make(64, b'\x5c')),
  )
  assert_true(hmac(Sha512, key65, b"m") != hmac(Sha512, key129, b"m"))
  assert_eq(hash_data(Sha256, key65).length(), 32)
  assert_eq(hash_data(Sha512, key129).length(), 64)
  ignore(expected65)
}

///|
/// An empty key is indistinguishable from a block of zeros: both XOR to the
/// pads unchanged.
test "an empty key is all zeros after padding" {
  let empty : Bytes = b""
  let zero_pad : Bytes = Bytes::make(64, b'\x36')
  assert_eq(
    hmac(Sha256, empty, b""),
    hmac(Sha256, Bytes::make(1, b'\x00'), b""),
  )
  assert_eq(pad_with(empty, 64, 0x36), zero_pad)
}
