///|
fn hex(bytes : Bytes) -> String {
  let digits = "0123456789abcdef"
  let sb = StringBuilder()
  for i in 0..<bytes.length() {
    let v = bytes[i].to_int()
    sb.write_char(
      Int32::unsafe_to_char(digits[v >> 4].to_uint().reinterpret_as_int()),
    )
    sb.write_char(
      Int32::unsafe_to_char(digits[v & 0xF].to_uint().reinterpret_as_int()),
    )
  }
  sb.to_string()
}

///|
/// RFC 2202 section 3, HMAC-SHA1 test cases 1-7. Cases 6 and 7 cover keys
/// longer than the 64-byte block size, which must be hashed before use.
test "RFC 2202 HMAC-SHA1 vectors" {
  assert_eq(
    hex(@hmac.hmac_sha1(Bytes::make(20, b'\x0b'), b"Hi There")),
    "b617318655057264e28bc0b6fb378c8ef146be00",
  )
  assert_eq(
    hex(@hmac.hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
    "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
  )
  assert_eq(
    hex(@hmac.hmac_sha1(Bytes::make(20, b'\xaa'), Bytes::make(50, b'\xdd'))),
    "125d7342b9ac11cd91a39af48aa17b4f63f175d3",
  )
  assert_eq(
    hex(@hmac.hmac_sha1(Bytes::make(25, b'\x01'), Bytes::make(50, b'\xcd'))),
    "670533a7f5744501896994316aef42de4fccfa53",
  )
  assert_eq(
    hex(@hmac.hmac_sha1(Bytes::make(25, b'\x0c'), b"Test With Truncation")),
    "1ed3ad5e46259972ee77d446590e7019ea5dc6e1",
  )
  assert_eq(
    hex(
      @hmac.hmac_sha1(
        Bytes::make(80, b'\xaa'),
        b"Test Using Larger Than Block-Size Key - Hash Key First",
      ),
    ),
    "aa4ae5e15272d00e95705637ce8a3b55ed402112",
  )
  assert_eq(
    hex(
      @hmac.hmac_sha1(
        Bytes::make(80, b'\xaa'),
        b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data",
      ),
    ),
    "e8e99d0f45237d786d6bbaa7965c7808bbff1a91",
  )
}
