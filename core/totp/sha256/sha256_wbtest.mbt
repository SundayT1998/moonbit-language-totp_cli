///|
/// Render bytes as lowercase hex, the form NIST test vectors are written in.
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
test "sha256 NIST short vectors" {
  assert_eq(
    hex(sha256(b"")),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  )
  assert_eq(
    hex(sha256(b"abc")),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  )
  assert_eq(
    hex(sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
  )
  assert_eq(
    hex(
      sha256(
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
      ),
    ),
    "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
  )
}

///|
test "sha512 NIST short vectors" {
  assert_eq(
    hex(sha512(b"")),
    "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
  )
  assert_eq(
    hex(sha512(b"abc")),
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
  )
  assert_eq(
    hex(
      sha512(
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
      ),
    ),
    "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
  )
}

///|
/// Feed the same input to the independent implementation of the vectors to
/// confirm the boundaries that decide whether padding spills into a second
/// block: 55/56 for SHA-256 and 111/112 for SHA-512.
test "block boundary lengths hash without truncation" {
  for n in [0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128] {
    let digest = sha256(Bytes::make(n, b'a'))
    assert_eq(digest.length(), 32)
    let long = sha512(Bytes::make(n, b'a'))
    assert_eq(long.length(), 64)
  }
  assert_eq(
    hex(sha256(Bytes::make(55, b'a'))),
    "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
  )
  assert_eq(
    hex(sha256(Bytes::make(56, b'a'))),
    "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
  )
  assert_eq(
    hex(sha512(Bytes::make(111, b'a'))),
    "fa9121c7b32b9e01733d034cfc78cbf67f926c7ed83e82200ef86818196921760b4beff48404df811b953828274461673c68d04e297b0eb7b2b4d60fc6b566a2",
  )
  assert_eq(
    hex(sha512(Bytes::make(112, b'a'))),
    "c01d080efd492776a1c43bd23dd99d0a2e626d481e16782e75d54c2503b5dc32bd05f0f1ba33e568b88fd2d970929b719ecbb152f58f130a407c8830604b70ca",
  )
  assert_eq(
    hex(sha512(Bytes::make(119, b'a'))),
    "130396a75cb483f2eee8c56d8a668bb3d2641f5243212c0bee2bd33da096ad9eb8179fe18f9eaacf76e09fae9de4c3f14ba13341e345be05bf76c182cc3468cb",
  )
  assert_eq(
    hex(sha512(Bytes::make(120, b'a'))),
    "f241de612b01aa2fa3cf01531d2a8e5e17fc761dfd48a704a834a47f57d6eade7804ecc39be42fdef16ec6adeaf7c01c2fd0c4cc97d3860907cfa4a3b36d0c05",
  )
}

///|
test "one million 'a' (FIPS 180-4 memo vectors)" {
  assert_eq(
    hex(sha256(Bytes::make(1_000_000, b'a'))),
    "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
  )
  assert_eq(
    hex(sha512(Bytes::make(1_000_000, b'a'))),
    "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b",
  )
}

///|
test "sha512 pads with a 128-bit length field" {
  // A 128-byte input is exactly one full block, so the tail is a single
  // padding block: 0x80, zeros, then the 16-byte length.
  let tail = pad_tail(Bytes::make(128, b'a'), 128, 16)
  assert_eq(tail.length(), 128)
  assert_eq(tail[0].to_int(), 0x80)
  // 128 bytes = 1024 bits, the only non-zero byte of the length field.
  assert_eq(tail[126].to_int(), 0x04)
  assert_eq(tail[127].to_int(), 0x00)
  // The high half of the 128-bit length field stays zero for any Bytes input.
  for i in 112..<126 {
    assert_eq(tail[i].to_int(), 0)
  }
}

///|
test "rotate by zero is the identity" {
  // `n == 0` cannot fold to `x >> 32` (undefined for 32-bit words), so the
  // short-circuit branch is load-bearing, not a micro-optimisation.
  assert_eq(rotr(0xDEADBEEFU, 0), 0xDEADBEEFU)
  assert_eq(rotr(0xDEADBEEFU, 1), 0xEF56DF77U)
  assert_eq(rotr64(0x0123456789ABCDEFUL, 0), 0x0123456789ABCDEFUL)
  assert_eq(rotr64(0x0123456789ABCDEFUL, 8), 0xEF0123456789ABCDUL)
}
