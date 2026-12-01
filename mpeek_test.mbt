///|
test "algorithm names are parsed case-insensitively" {
  assert_eq(@mpeek.parse_algorithm("sha1"), @hotp.Sha1)
  assert_eq(@mpeek.parse_algorithm("SHA1"), @hotp.Sha1)
  assert_eq(@mpeek.parse_algorithm("Sha256"), @hotp.Sha256)
  assert_eq(@mpeek.parse_algorithm("SHA512"), @hotp.Sha512)
  assert_eq(@mpeek.parse_algorithm(" sha256 "), @hotp.Sha256)
}

///|
/// Returns the rejected text, or `None` when the value parsed cleanly.
fn rejection(text : String) -> String? {
  try @mpeek.parse_algorithm(text) catch {
    @mpeek.UnknownAlgorithm(v) => Some(v)
    @mpeek.MissingValue(name) => Some(name)
  } noraise {
    _ => None
  }
}

///|
test "unknown algorithms are a usage error, not a silent default" {
  assert_eq(rejection("sha384"), Some("sha384"))
  assert_eq(rejection(""), Some(""))
  assert_eq(rejection("SHA-1"), Some("SHA-1"))
  assert_eq(rejection("sha256"), None)
}

///|
test "algorithm_name round-trips through parse_algorithm" {
  for algorithm in [@hotp.Sha1, @hotp.Sha256, @hotp.Sha512] {
    assert_eq(
      @mpeek.parse_algorithm(@mpeek.algorithm_name(algorithm)),
      algorithm,
    )
  }
  assert_eq(@mpeek.algorithm_name(@hotp.Sha256), "sha256")
}
