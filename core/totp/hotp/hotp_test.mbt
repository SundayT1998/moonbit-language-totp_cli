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
test "each algorithm yields a different HOTP for the same counter" {
  let secret : Bytes = b"12345678901234567890"
  let codes : Array[String] = []
  for algorithm in [@hotp.Sha1, @hotp.Sha256, @hotp.Sha512] {
    let config : @hotp.OtpConfig = { digits: 6, period: 30, algorithm, }
    codes.push(@hotp.hotp(secret, 0L, config))
  }
  // RFC 4226 only pins the SHA-1 column; the other two are cross-checked
  // against an independent HMAC implementation, not taken from a spec.
  assert_eq(codes, ["755224", "875740", "125165"])
}
