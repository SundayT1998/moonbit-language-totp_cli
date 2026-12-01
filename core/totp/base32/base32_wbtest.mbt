///|
test "alphabet characters map to their index" {
  let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
  for i in 0..<32 {
    let code = alphabet[i].to_uint().reinterpret_as_int()
    assert_eq(decode_value(code), Some(i))
    assert_eq(decode_value(code | 0x20), Some(i))
  }
  assert_eq(decode_value(48), None)
  assert_eq(decode_value(56), None)
  assert_eq(decode_value(45), None)
}

///|
test "encoding is byte-length aware around the 5-bit boundary" {
  let raw : Bytes = b"\x00\x00\x00\x00\x00"
  assert_eq(encode(raw), "AAAAAAAA")
  assert_eq(decode(encode(raw)).unwrap(), raw)
  let full : Bytes = b"\xff\xff\xff\xff\xff"
  assert_eq(encode(full), "77777777")
  assert_eq(decode(encode(full)).unwrap(), full)
}
