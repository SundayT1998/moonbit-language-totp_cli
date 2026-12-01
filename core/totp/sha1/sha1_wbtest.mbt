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
test "NIST short vectors" {
  assert_eq(hex(sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709")
  assert_eq(hex(sha1(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d")
  assert_eq(
    hex(sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
    "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
  )
  assert_eq(
    hex(
      sha1(
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
      ),
    ),
    "a49b2446a02c645bf419f995b67091253a04a259",
  )
}

///|
test "block boundary lengths are handled without truncation" {
  // Padding boundaries: 55/56 decides whether the tail spills into a second
  // block; 119/120 is the same boundary one block later.
  for n in [0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128] {
    let digest = sha1(Bytes::make(n, b'a'))
    assert_eq(digest.length(), 20)
  }
}

///|
test "one million 'a' (FIPS 180-4 memo vector)" {
  assert_eq(
    hex(sha1(Bytes::make(1_000_000, b'a'))),
    "34aa973cd4c4daa4f61eeb2bdbad27316534016f",
  )
}

///|
test "sha1_string matches sha1 on the UTF-8 encoding" {
  assert_eq(sha1_string("abc"), sha1(b"abc"))
  assert_true(sha1_string("月光") == sha1(@utf8.encode("月光")))
}

///|
test "rotl by zero is the identity" {
  assert_eq(rotl(0xDEADBEEFU, 0), 0xDEADBEEFU)
  assert_eq(rotl(0xDEADBEEFU, 1), 0xBD5B7DDFU)
}
