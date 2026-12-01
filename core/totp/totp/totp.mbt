///|
/// Number of time steps between the Unix epoch and `now_ms` (RFC 6238
/// section 4.2): `floor(now_ms / 1000 / period)`.
///
/// ```text
/// totp_step(59_000L, 30) == 1L
/// ```
pub fn totp_step(now_ms : Int64, period : Int32) -> Int64 raise @hotp.OtpError {
  if now_ms < 0L {
    raise @hotp.NegativeTime(now_ms)
  }
  if period < 1 || period > 86400 {
    raise @hotp.InvalidPeriod(period)
  }
  now_ms / 1000L / period.to_int64()
}

///|
/// Seconds left in the current step, in `(0, period]`.
///
/// An exact multiple of `period` reports `period`, not `0`, so a freshly
/// rotated code never shows as expired.
///
/// ```text
/// totp_remaining(30_000L, 30) == 30
/// totp_remaining(59_000L, 30) == 1
/// ```
pub fn totp_remaining(
  now_ms : Int64,
  period : Int32,
) -> Int32 raise @hotp.OtpError {
  let step = totp_step(now_ms, period)
  let elapsed = now_ms / 1000L - step * period.to_int64()
  period - elapsed.to_int()
}

///|
/// TOTP (RFC 6238) at the time step containing `now_ms`.
///
/// `now_ms` is the only source of time; the library never reads the clock, so
/// results are reproducible and the RFC vectors can be asserted directly.
///
/// ```text
/// totp(b"12345678901234567890", 59_000L, @hotp.OtpConfig::default()) == "287082"
/// ```
pub fn totp(
  secret : Bytes,
  now_ms : Int64,
  config : @hotp.OtpConfig,
) -> String raise @hotp.OtpError {
  config.validate()
  @hotp.hotp(secret, totp_step(now_ms, config.period), config)
}

///|
/// Convenience wrapper for the common case: a Base32 secret string straight
/// from an `otpauth://` URI or a config file.
///
/// The secret is decoded inside the call, so it never has to be handed around
/// as plain text. `InvalidBase32` is raised when decoding fails.
pub fn totp_from_base32(
  secret_b32 : String,
  now_ms : Int64,
  config : @hotp.OtpConfig,
) -> String raise @hotp.OtpError {
  let secret = match @base32.decode(secret_b32) {
    Ok(bytes) => bytes
    Err(e) => raise @hotp.InvalidBase32(e)
  }
  totp(secret, now_ms, config)
}

///|
/// Check `code` against the steps `now_ms` plus `[-window, +window]`.
///
/// Returns the matched offset rather than a bare `Bool`: `0` means "in sync",
/// negative means the code is from an earlier step, positive from a later one.
/// Whether to accept drift, warn on it, or reject anything but `0` is a policy
/// decision left to the caller.
///
/// A code that matches no step in the window raises `@hotp.CodeMismatch`; that
/// is a different outcome from a rejected `window` or config, which raise the
/// validation errors.
///
/// ```text
/// let config = @hotp.OtpConfig::default()
/// let secret : Bytes = b"12345678901234567890"
/// verify(totp(secret, 59_000L, config), secret, 59_000L, config) == 0
/// ```
pub fn verify(
  code : String,
  secret : Bytes,
  now_ms : Int64,
  config : @hotp.OtpConfig,
  window~ : Int32 = 1,
) -> Int32 raise @hotp.OtpError {
  config.validate()
  if window < 0 {
    raise @hotp.InvalidPeriod(window)
  }
  let step = totp_step(now_ms, config.period)
  for offset in -window..<=window {
    let counter = step + offset.to_int64()
    if counter < 0L {
      continue
    }
    if @hotp.hotp(secret, counter, config) == code {
      return offset
    }
  }
  raise @hotp.CodeMismatch
}
