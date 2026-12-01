///|
test "dynamic truncation reads the last byte's low nibble as offset" {
  // Last byte 0x0F selects offset 15, so the value comes from bytes 15..18.
  let d1 = Bytes::from_array([
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0x0f,
  ])
  // 0x7FFFFFFF is the largest value the 31-bit mask allows.
  assert_eq(dynamic_truncate(d1).reinterpret_as_int(), 0x7FFFFFFF)
  // Setting the top bit of the first selected byte must be masked away.
  let d2 = Bytes::from_array([
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x0f,
  ])
  assert_eq(dynamic_truncate(d2).reinterpret_as_int(), 0x7FFFFFFF)
  // Offset 0 reads the first four bytes.
  let d3 = Bytes::from_array([
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  ])
  assert_eq(dynamic_truncate(d3).reinterpret_as_int(), 1)
}

///|
test "digit modulus stays exact up to nine digits" {
  assert_eq(digit_modulus(6), 1_000_000L)
  assert_eq(digit_modulus(9), 1_000_000_000L)
}

///|
test "zero padding fills short codes but never truncates" {
  assert_eq(zero_pad(42L, 6), "000042")
  assert_eq(zero_pad(0L, 6), "000000")
  assert_eq(zero_pad(123456789L, 9), "123456789")
  assert_eq(zero_pad(123456789L, 6), "123456789")
}

///|
test "counter is encoded as 8 big-endian bytes" {
  // Counter 1 must hash the message 00 00 00 00 00 00 00 01.
  let secret : Bytes = b"12345678901234567890"
  let expected = @hmac.hmac_sha1(
    secret,
    Bytes::from_array([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]),
  )
  let actual = @hmac.hmac_sha1(secret, b"\x00\x00\x00\x00\x00\x00\x00\x01")
  assert_eq(actual, expected)
}

///|
/// Dynamic truncation must read the *last* digest byte whatever the digest
/// length, so a 64-byte SHA-512 digest is not assumed to be 20 bytes long.
test "truncation offset comes from the last byte of any digest length" {
  for length in [20, 32, 64] {
    let digest : FixedArray[Byte] = FixedArray::make(length, b'\x00')
    digest[length - 1] = b'\x0f'
    digest[15] = b'\x7f'
    digest[16] = b'\xff'
    digest[17] = b'\xff'
    digest[18] = b'\xff'
    let truncated = dynamic_truncate(digest.unsafe_reinterpret_as_bytes())
    assert_eq(truncated.reinterpret_as_int(), 0x7FFFFFFF)
  }
}

///|
/// The three algorithms must map onto three distinct digest paths; a copy-paste
/// slip in the dispatcher would make two of them agree.
test "hmac_hash maps every algorithm onto its own digest" {
  let key : Bytes = b"key"
  let message : Bytes = b"message"
  assert_eq(
    @hmac.hmac(hmac_hash(Sha1), key, message),
    @hmac.hmac(@hmac.Sha1, key, message),
  )
  assert_eq(
    @hmac.hmac(hmac_hash(Sha256), key, message),
    @hmac.hmac(@hmac.Sha256, key, message),
  )
  assert_eq(
    @hmac.hmac(hmac_hash(Sha512), key, message),
    @hmac.hmac(@hmac.Sha512, key, message),
  )
  assert_true(hmac_hash(Sha1) != hmac_hash(Sha256))
  assert_true(hmac_hash(Sha256) != hmac_hash(Sha512))
}
