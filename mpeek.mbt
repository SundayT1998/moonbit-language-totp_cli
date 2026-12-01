// mpeek library code: argument parsing and the account-facing TOTP helpers.
// Terminal I/O stays in cmd/main so everything here is testable.

///|
/// Usage errors. The CLI maps these to exit code 2, everything else to 1.
pub(all) suberror UsageError {
  /// The `--algorithm` value is not one of `sha1` / `sha256` / `sha512`.
  UnknownAlgorithm(String)
  /// A flag was given without the value it needs.
  MissingValue(String)
}

///|
/// Parse an `--algorithm` value into an `Algorithm`.
///
/// The match is case-insensitive and ignores surrounding whitespace, so `SHA1`,
/// `sha-1` and ` sha1 ` all mean the same thing. Anything else is a usage
/// error; silently falling back to SHA-1 would hand out codes that never match
/// the server's.
///
/// ```text
/// parse_algorithm("SHA256") == @hotp.Sha256
/// parse_algorithm("sha384") raises UnknownAlgorithm("sha384")
/// ```
pub fn parse_algorithm(text : String) -> @hotp.Algorithm raise UsageError {
  let normalized = text[:].trim().to_lower().to_owned()
  match normalized {
    "sha1" => @hotp.Sha1
    "sha256" => @hotp.Sha256
    "sha512" => @hotp.Sha512
    _ => raise UnknownAlgorithm(text)
  }
}

///|
/// Render an `Algorithm` as the lowercase name accepted by `--algorithm`, the
/// same spelling written to the config file.
pub fn algorithm_name(algorithm : @hotp.Algorithm) -> String {
  match algorithm {
    @hotp.Sha1 => "sha1"
    @hotp.Sha256 => "sha256"
    @hotp.Sha512 => "sha512"
  }
}
