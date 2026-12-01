///|
/// Value range accepted for `digits`: 6 to 9 inclusive.
///
/// `10^9` still fits an `Int`; the modulus is computed in `Int64` anyway so the
/// bound is a policy decision rather than an overflow one.
pub const MIN_DIGITS : Int32 = 6

///|
/// See `MIN_DIGITS`.
pub const MAX_DIGITS : Int32 = 9

///|
/// Errors raised by the OTP layer.
///
/// Error messages never contain the secret, at most its length.
pub(all) suberror OtpError {
  InvalidBase32(@base32.Base32Error)
  InvalidDigits(Int32)
  InvalidPeriod(Int32)
  NegativeTime(Int64)
  /// A verification found no matching step. Distinct from the validation
  /// errors above: the inputs were fine, the code simply did not match.
  CodeMismatch
}

///|
/// Hash algorithm used to derive the HMAC digest.
///
/// The RFC 6238 trio: SHA-1 (the interop default, and the one every authenticator
/// app supports), SHA-256 and SHA-512. The variant maps onto
/// `@hmac.HashFunction` inside `hotp`, so the digest layer stays unaware of OTP.
#derive(Eq, Debug)
pub(all) enum Algorithm {
  Sha1
  Sha256
  Sha512
}

///|
/// Bridge to the primitive layer's hash selector.
fn hmac_hash(algorithm : Algorithm) -> @hmac.HashFunction {
  match algorithm {
    Sha1 => @hmac.Sha1
    Sha256 => @hmac.Sha256
    Sha512 => @hmac.Sha512
  }
}

///|
/// OTP parameters shared by HOTP and TOTP.
#derive(Eq, Debug)
pub(all) struct OtpConfig {
  digits : Int32
  period : Int32
  algorithm : Algorithm
}

///|
/// Defaults: 6 digits, 30 second period, SHA-1 (RFC 6238 interop defaults).
pub fn OtpConfig::default() -> OtpConfig {
  { digits: 6, period: 30, algorithm: Sha1, }
}

///|
/// Validate a config, returning the first offending field.
pub fn OtpConfig::validate(self : OtpConfig) -> Unit raise OtpError {
  if self.digits < MIN_DIGITS || self.digits > MAX_DIGITS {
    raise InvalidDigits(self.digits)
  }
  if self.period < 1 || self.period > 86400 {
    raise InvalidPeriod(self.period)
  }
}

///|
/// Dynamic truncation (RFC 4226 section 5.3): the low nibble of the last digest
/// byte selects the offset, four bytes from there form a 31-bit value.
fn dynamic_truncate(digest : Bytes) -> UInt32 {
  let offset = digest[digest.length() - 1].to_int() & 0x0F
  (
    (digest[offset].to_int().reinterpret_as_uint() << 24) |
    (digest[offset + 1].to_int().reinterpret_as_uint() << 16) |
    (digest[offset + 2].to_int().reinterpret_as_uint() << 8) |
    digest[offset + 3].to_int().reinterpret_as_uint()
  ) &
  0x7FFFFFFFU
}

///|
/// Left-pad `value` with zeros to `digits` characters.
fn zero_pad(value : Int64, digits : Int32) -> String {
  let text = value.to_string()
  let missing = digits - text.length()
  if missing > 0 {
    "0".repeat(missing) + text
  } else {
    text
  }
}

///|
/// `10^digits` as `Int64`, so the modulus cannot overflow.
fn digit_modulus(digits : Int32) -> Int64 {
  let mut modulus : Int64 = 1L
  for _ in 0..<digits {
    modulus = modulus * 10L
  }
  modulus
}

///|
/// HOTP (RFC 4226) for an explicit counter.
///
/// ```text
/// hotp(b"12345678901234567890", 0L, OtpConfig::default()) == "755224"
/// ```
pub fn hotp(
  secret : Bytes,
  counter : Int64,
  config : OtpConfig,
) -> String raise OtpError {
  config.validate()
  if counter < 0L {
    raise NegativeTime(counter)
  }
  let mut message : Bytes = b""
  for i in 0..<8 {
    let shift = (7 - i) * 8
    let byte = ((counter.reinterpret_as_uint64() >> shift) & 0xFFUL).to_byte()
    message = message + Bytes::from_array([byte])
  }
  let digest = @hmac.hmac(hmac_hash(config.algorithm), secret, message)
  let truncated = dynamic_truncate(digest)
  let code = truncated.reinterpret_as_int().to_int64() %
    digit_modulus(config.digits)
  zero_pad(code, config.digits)
}
