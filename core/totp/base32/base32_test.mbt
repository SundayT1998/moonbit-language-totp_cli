///|
/// RFC 4648 section 10 test vectors, applied in both directions.
test "RFC 4648 section 10 vectors" {
  let cases : Array[(Bytes, String)] = [
    (b"", ""),
    (b"f", "MY"),
    (b"fo", "MZXQ"),
    (b"foo", "MZXW6"),
    (b"foob", "MZXW6YQ"),
    (b"fooba", "MZXW6YTB"),
    (b"foobar", "MZXW6YTBOI"),
  ]
  for pair in cases {
    let (raw, b32) = pair
    assert_eq(@base32.encode(raw), b32)
    assert_eq(@base32.decode(b32).unwrap(), raw)
  }
}

///|
test "RFC 4648 padded encoding" {
  assert_eq(@base32.encode_with_padding(b"f"), "MY======")
  assert_eq(@base32.encode_with_padding(b"fo"), "MZXQ====")
  assert_eq(@base32.encode_with_padding(b"foo"), "MZXW6===")
  assert_eq(@base32.encode_with_padding(b"foob"), "MZXW6YQ=")
  assert_eq(@base32.encode_with_padding(b"fooba"), "MZXW6YTB")
  assert_eq(@base32.encode_with_padding(b"foobar"), "MZXW6YTBOI======")
  for s in ["MY======", "MZXQ====", "MZXW6===", "MZXW6YQ=", "MZXW6YTB"] {
    assert_eq(
      @base32.encode_with_padding(@base32.decode(s).unwrap()).length(),
      s.length(),
    )
  }
}

///|
test "decode is case-insensitive" {
  assert_eq(
    @base32.decode("MZXW6YTBOI").unwrap(),
    @base32.decode("mzxw6ytboi").unwrap(),
  )
  assert_eq(@base32.decode("mzxw6ytboi").unwrap(), b"foobar")
  assert_eq(@base32.decode("mZxW6yTbOi").unwrap(), b"foobar")
}

///|
test "decode tolerates whitespace and padding" {
  assert_eq(@base32.decode("MZXW 6YTB OI").unwrap(), b"foobar")
  assert_eq(@base32.decode(" MZXW6YTBOI\n").unwrap(), b"foobar")
  assert_eq(@base32.decode("MY======").unwrap(), b"f")
  assert_eq(@base32.decode("MZXW6YTB").unwrap(), b"fooba")
  assert_eq(@base32.decode("MY").unwrap(), b"f")
}

///|
test "decode rejects characters outside the alphabet" {
  assert_true(
    @base32.decode("MZXW6YTB0I") is Err(InvalidChar(c, 8)) && c == '0',
  )
  assert_true(@base32.decode("MZXW1") is Err(InvalidChar(_, 4)))
  assert_true(@base32.decode("MZ-XW") is Err(InvalidChar(_, 2)))
}

///|
test "decode rejects data after padding" {
  assert_true(@base32.decode("MY=A====") is Err(InvalidChar(_, 3)))
}

///|
test "decode rejects non-zero residual bits" {
  assert_true(@base32.decode("MZXW6YTBOR") is Err(InvalidLength(_)))
}
