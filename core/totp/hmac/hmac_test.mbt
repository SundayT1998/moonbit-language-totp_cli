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

///|
/// RFC 4231 section 4, HMAC-SHA-224/256/384/512. Only the SHA-256 and SHA-512
/// columns apply here; each case is a (key, data, HMAC-SHA256, HMAC-SHA512) row.
///
/// Cases 1 and 2 are the basic ones; 3 and 4 are both short keys; 5 hashes a
/// key longer than the block size; 6 is a 131 byte key (longer than the 128 byte
/// SHA-512 block but shorter than 256 after hashing); 7 has an empty key.
test "RFC 4231 HMAC-SHA256 and HMAC-SHA512 vectors" {
  let cases : Array[(Bytes, Bytes, String, String)] = [
    (
      Bytes::from_array([b'\x0b'].repeat(20)),
      b"Hi There",
      "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
      "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
    ),
    (
      b"Jefe", b"what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
      "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
    ),
    (
      Bytes::from_array([b'\xaa'].repeat(20)),
      Bytes::from_array([b'\xdd'].repeat(50)),
      "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
      "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
    ),
    (
      // RFC 4231 case 4 key: 0x01 0x02 ... 0x19.
      Bytes::from_array(
        [
          1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
          21, 22, 23, 24, 25,
        ].map(b => b.to_byte()),
      ),
      Bytes::from_array([b'\xcd'].repeat(50)),
      "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
      "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
    ),
    (
      Bytes::from_array([b'\xaa'].repeat(131)),
      b"Test Using Larger Than Block-Size Key - Hash Key First",
      "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
      "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
    ),
    (
      Bytes::from_array([b'\xaa'].repeat(131)),
      b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
      "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
      "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
    ),
  ]
  for c in cases {
    let (key, data, expected256, expected512) = c
    assert_eq(hex(@hmac.hmac(@hmac.Sha256, key, data)), expected256)
    assert_eq(hex(@hmac.hmac(@hmac.Sha512, key, data)), expected512)
  }
}

///|
test "RFC 4231 case 7 empty key and data" {
  assert_eq(
    hex(@hmac.hmac(@hmac.Sha256, b"", b"")),
    "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad",
  )
  assert_eq(
    hex(@hmac.hmac(@hmac.Sha512, b"", b"")),
    "b936cee86c9f87aa5d3c6f2e84cb5a4239a5fe50480a6ec66b70ab5b1f4ac6730c6c515421b327ec1d69402e53dfb49ad7381eb067b338fd7b0cb22247225d47",
  )
}

///|
/// The named SHA-1 entry point must stay equivalent to the generic one.
test "hmac_sha1 is hmac(Sha1, ...)" {
  let key = b"key"
  let message = b"The quick brown fox jumps over the lazy dog"
  assert_eq(@hmac.hmac_sha1(key, message), @hmac.hmac(@hmac.Sha1, key, message))
}
