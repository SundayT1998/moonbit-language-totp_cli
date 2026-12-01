///|
/// RFC 4226 appendix D: the full 10-value HOTP table for the ASCII secret
/// `12345678901234567890`.
test "RFC 4226 appendix D" {
  let secret : Bytes = b"12345678901234567890"
  let expected : Array[String] = [
    "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
    "399871", "520489",
  ]
  for counter in 0..<10 {
    assert_eq(
      @hotp.hotp(secret, counter.to_int64(), @hotp.OtpConfig::default()),
      expected[counter],
    )
  }
}

///|
test "digits other than six are honoured" {
  let secret : Bytes = b"12345678901234567890"
  for digits in [7, 8, 9] {
    let config : @hotp.OtpConfig = {
      digits,
      period: 30,
      algorithm: @hotp.Sha1,
    }
    let code = @hotp.hotp(secret, 0L, config)
    assert_eq(code.length(), digits)
    assert_true(code.has_suffix("755224"))
  }
}

///|
test "invalid digits, period and counter are rejected" {
  let secret : Bytes = b"12345678901234567890"
  let run = fn(
    config : @hotp.OtpConfig,
    counter : Int64,
  ) -> Result[String, @hotp.OtpError] {
    Ok(@hotp.hotp(secret, counter, config)) catch {
      e => Err(e)
    }
  }
  assert_true(
    run({ digits: 5, period: 30, algorithm: @hotp.Sha1, }, 0L)
    is Err(@hotp.InvalidDigits(5)),
  )
  assert_true(
    run({ digits: 10, period: 30, algorithm: @hotp.Sha1, }, 0L)
    is Err(@hotp.InvalidDigits(10)),
  )
  assert_true(
    run({ digits: 6, period: 0, algorithm: @hotp.Sha1, }, 0L)
    is Err(@hotp.InvalidPeriod(0)),
  )
  assert_true(
    run({ digits: 6, period: 86401, algorithm: @hotp.Sha1, }, 0L)
    is Err(@hotp.InvalidPeriod(86401)),
  )
  assert_true(
    run(@hotp.OtpConfig::default(), -1L) is Err(@hotp.NegativeTime(-1L)),
  )
}

///|
/// RFC 4226 appendix D only publishes the SHA-1 table, so the multi-algorithm
/// expectation here is "same truncation, different digest": a 9 digit code from
/// RFC 6238's SHA-256 seed at counter 0, computed with HMAC-SHA256 and reduced
/// modulo 10^9. Cross-checked against the appendix B vector family.
test "hotp honours the configured algorithm" {
  let seed256 = b"12345678901234567890123456789012"
  let config : @hotp.OtpConfig = {
    digits: 8,
    period: 30,
    algorithm: @hotp.Sha256,
  }
  // RFC 6238 appendix B, T = 59s is counter 1 for a 30 second period.
  assert_eq(@hotp.hotp(seed256, 1L, config), "46119246")
  let config512 : @hotp.OtpConfig = {
    digits: 8,
    period: 30,
    algorithm: @hotp.Sha512,
  }
  let seed512 = b"1234567890123456789012345678901234567890123456789012345678901234"
  assert_eq(@hotp.hotp(seed512, 1L, config512), "90693936")
  // Changing the algorithm must change the code for the same counter.
  let sha1_config : @hotp.OtpConfig = {
    digits: 8,
    period: 30,
    algorithm: @hotp.Sha1,
  }
  assert_true(@hotp.hotp(seed256, 1L, sha1_config) != "46119246")
}
