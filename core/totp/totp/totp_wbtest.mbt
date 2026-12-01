///|
test "step and remaining agree on every second of a period" {
  for second in 0..<120 {
    let now_ms = second.to_int64() * 1000L
    let step = totp_step(now_ms, 30) catch { _ => -1L }
    let elapsed = second / 30 * 30
    assert_true(step == (elapsed / 30).to_int64())
    let remaining = totp_remaining(now_ms, 30) catch { _ => -1 }
    assert_eq(remaining, 30 - second % 30)
  }
}

///|
test "sub-second timestamps stay inside the same step" {
  assert_true(totp_step(29_999L, 30) == totp_step(29_000L, 30))
  assert_eq(totp_remaining(29_999L, 30), 1)
  assert_eq(totp_remaining(1L, 30), 30)
}

///|
test "non-default periods rotate accordingly" {
  assert_eq(totp_remaining(60_000L, 60), 60)
  assert_eq(totp_remaining(59_000L, 60), 1)
  assert_true(totp_step(120_000L, 60) == 2L)
  // A one-second period rotates every second.
  assert_true(totp_step(1_000L, 1) == 1L)
  assert_eq(totp_remaining(1_000L, 1), 1)
}

///|
test "verify skips steps before the epoch instead of wrapping" {
  let secret : Bytes = b"12345678901234567890"
  let config : @hotp.OtpConfig = {
    digits: 6,
    period: 30,
    algorithm: @hotp.Sha1,
  }
  let code = totp(secret, 0L, config)
  // At step 0 a window of 1 must not compare against step -1.
  assert_true(verify(code, secret, 0L, config) == 0)
}
