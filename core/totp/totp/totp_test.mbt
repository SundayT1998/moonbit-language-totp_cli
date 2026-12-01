///|
/// RFC 6238 appendix B. The SHA-1 seed is the ASCII secret
/// `12345678901234567890`, truncated to 20 bytes per algorithm where needed.
test "RFC 6238 appendix B SHA-1" {
  let secret : Bytes = b"12345678901234567890"
  let cases : Array[(Int64, String)] = [
    (59_000L, "94287082"),
    (1_111_111_109_000L, "07081804"),
    (1_111_111_111_000L, "14050471"),
    (1_234_567_890_000L, "89005924"),
    (2_000_000_000_000L, "69279037"),
    (20_000_000_000_000L, "65353130"),
  ]
  let config : @hotp.OtpConfig = {
    digits: 8,
    period: 30,
    algorithm: @hotp.Sha1,
  }
  for pair in cases {
    let (now_ms, expected) = pair
    assert_eq(@totp.totp(secret, now_ms, config), expected)
  }
}

///|
test "default config produces six digits" {
  let secret : Bytes = b"12345678901234567890"
  assert_eq(@totp.totp(secret, 59_000L, @hotp.OtpConfig::default()), "287082")
  assert_eq(
    @totp.totp(secret, 1_111_111_109_000L, @hotp.OtpConfig::default()),
    "081804",
  )
}

///|
test "totp_from_base32 decodes the secret first" {
  let config = @hotp.OtpConfig::default()
  assert_eq(
    @totp.totp_from_base32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59_000L, config),
    "287082",
  )
  assert_eq(
    @totp.totp_from_base32("gezdgnbvgy3tqojqgezdgnbvgy3tqojq", 59_000L, config),
    "287082",
  )
  assert_true(
    (Ok(@totp.totp_from_base32("GEZDGNBV1", 59_000L, config)) catch {
      e => Err(e)
    })
    is Err(@hotp.InvalidBase32(_)),
  )
}

///|
test "totp_step counts whole periods" {
  assert_true(@totp.totp_step(0L, 30) == 0L)
  assert_true(@totp.totp_step(29_999L, 30) == 0L)
  assert_true(@totp.totp_step(30_000L, 30) == 1L)
  assert_true(@totp.totp_step(59_000L, 30) == 1L)
  assert_true(@totp.totp_step(59_999L, 30) == 1L)
  assert_true(@totp.totp_step(60_000L, 30) == 2L)
  assert_true(@totp.totp_step(1_111_111_109_999L, 30) == 37037036L)
  assert_true(@totp.totp_step(59_000L, 1) == 59L)
}

///|
test "totp_remaining reports a full period on rotation" {
  assert_eq(@totp.totp_remaining(0L, 30), 30)
  assert_eq(@totp.totp_remaining(1L, 30), 30)
  assert_eq(@totp.totp_remaining(29_000L, 30), 1)
  assert_eq(@totp.totp_remaining(30_000L, 30), 30)
  assert_eq(@totp.totp_remaining(30_001L, 30), 30)
  assert_eq(@totp.totp_remaining(59_999L, 30), 1)
  assert_eq(@totp.totp_remaining(1_234_567_890_500L, 30), 30)
  assert_eq(@totp.totp_remaining(1_234_567_895_500L, 30), 25)
}

///|
test "negative time and bad periods are rejected" {
  let secret : Bytes = b"12345678901234567890"
  assert_true(
    (Ok(@totp.totp(secret, -1L, @hotp.OtpConfig::default())) catch {
      e => Err(e)
    })
    is Err(@hotp.NegativeTime(-1L)),
  )
  assert_true(
    (Ok(@totp.totp_step(59_000L, 0)) catch { e => Err(e) })
    is Err(@hotp.InvalidPeriod(0)),
  )
}

///|
test "verify reports the matched step offset" {
  let secret : Bytes = b"12345678901234567890"
  let config = @hotp.OtpConfig::default()
  let now_ms = 59_000L
  let current = @totp.totp(secret, now_ms, config)
  assert_true(@totp.verify(current, secret, now_ms, config) == 0)
  // A code from the previous step is still inside the default ±1 window.
  let previous = @totp.totp(secret, now_ms - 30_000L, config)
  assert_true(@totp.verify(previous, secret, now_ms, config) == -1)
  let next = @totp.totp(secret, now_ms + 30_000L, config)
  assert_true(@totp.verify(next, secret, now_ms, config) == 1)
  // Outside the window, verification fails.
  let far = @totp.totp(secret, now_ms + 90_000L, config)
  assert_true(
    (Ok(@totp.verify(far, secret, now_ms, config)) catch { e => Err(e) })
    is Err(_),
  )
}

///|
test "verify rejects a negative window" {
  let secret : Bytes = b"12345678901234567890"
  let config : @hotp.OtpConfig = {
    digits: 6,
    period: 30,
    algorithm: @hotp.Sha1,
  }
  assert_true(
    (Ok(@totp.verify("000000", secret, 59_000L, config, window=-1)) catch {
      e => Err(e)
    })
    is Err(@hotp.InvalidPeriod(-1)),
  )
}
