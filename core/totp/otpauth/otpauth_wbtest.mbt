// Whitebox tests: the pieces `parse` / `to_string` are built from. The public
// behaviour is covered by `otpauth_test.mbt`; here the escaping and the label
// split get pinned down on their own.

///|
test "percent round trip keeps unreserved characters literal" {
  for text in ["me", "me@example.com", "a:b", "中文 空格", "a+b", "100%"] {
    let encoded = percent_encode(text)
    assert_eq(percent_decode(encoded), text)
  }
  assert_eq(percent_encode("me@example.com"), "me%40example.com")
  assert_eq(percent_encode("a:b"), "a%3Ab")
  // Reserved characters stay escaped so a label separator cannot leak in.
  assert_eq(percent_encode("a/b"), "a%2Fb")
  assert_eq(percent_encode("a b"), "a%20b")
}

///|
test "percent decoding accepts plus and rejects broken escapes" {
  assert_eq(percent_decode("a+b"), "a b")
  assert_eq(percent_decode("%41%42"), "AB")
  for text in ["%4", "%zz", "a%", "%A4", "%4z"] {
    let caught = try {
      ignore(percent_decode(text))
      false
    } catch {
      InvalidEncoding => true
      _ => false
    }
    assert_true(caught)
  }
}

///|
test "labels split on the first colon only" {
  let (issuer, name) = split_label("GitHub:me")
  assert_eq(issuer, "GitHub")
  assert_eq(name, "me")
  let (issuer2, name2) = split_label("A:B:C")
  assert_eq(issuer2, "A")
  assert_eq(name2, "B:C")
  let (issuer3, name3) = split_label("just-a-name")
  assert_eq(issuer3, "")
  assert_eq(name3, "just-a-name")
}

///|
test "algorithm names fold dashes, underscores and case" {
  assert_true(algorithm_of("SHA-1") is Some(Sha1))
  assert_true(algorithm_of(" sha_1 ") is Some(Sha1))
  assert_true(algorithm_of("Sha256") is Some(Sha256))
  assert_true(algorithm_of("sha512") is Some(Sha512))
  assert_true(algorithm_of("sha384") is None)
  assert_true(algorithm_of("") is None)
}

///|
test "parameter splitting skips empty segments" {
  let params = parse_params("a=1&&b=2&")
  assert_eq(params.length(), 2)
  assert_eq(find_param(params, "a"), Some("1"))
  assert_eq(find_param(params, "b"), Some("2"))
  assert_eq(find_param(params, "c"), None)
  // A key without a value is still a key, with an empty value.
  let (_, empty) = parse_params("a")[0]
  assert_eq(empty, "")
}

///|
test "numeric parameters reject non-digits and overflow" {
  assert_eq(parse_uint("30"), Some(30))
  assert_eq(parse_uint(" 7 "), Some(7))
  assert_eq(parse_uint("-1"), None)
  assert_eq(parse_uint("3o"), None)
  assert_eq(parse_uint(""), None)
  assert_eq(parse_uint("99999999999"), None)
}

///|
test "lowercase percent escapes are decoded" {
  // Generators differ on the case of `%xx`; both spellings must land on the
  // same byte, so `%3a` is the same as `%3A`.
  assert_eq(percent_decode("%3a"), ":")
  assert_eq(percent_decode("%3A"), ":")
}

///|
test "a truncated escape at the end is refused" {
  // The `%` has no room for two hex digits left in the string.
  let caught = try {
    ignore(percent_decode("%4"))
    false
  } catch {
    InvalidEncoding => true
    _ => false
  }
  assert_true(caught)
}
