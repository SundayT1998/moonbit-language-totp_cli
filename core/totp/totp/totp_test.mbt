///|
/// RFC 6238 appendix B seed: the ASCII string `12345678901234567890` repeated
/// and cut to the length each algorithm prescribes (20 / 32 / 64 bytes). Using
/// the wrong length is the usual reason these vectors fail.
fn rfc6238_seed(length : Int32) -> Bytes {
  let seed : Bytes = b"12345678901234567890"
  let mut out : Bytes = b""
  while out.length() < length {
    out = out + seed
  }
  out[:length].to_owned()
}

///|
/// The six appendix B time steps, shared by the three algorithms.
let rfc6238_times : Array[Int64] = [
  59_000L, 1_111_111_109_000L, 1_111_111_111_000L, 1_234_567_890_000L, 2_000_000_000_000L,
  20_000_000_000_000L,
]

///|
/// RFC 6238 appendix B, SHA-1 (20-byte seed).
test "RFC 6238 appendix B SHA-1" {
  let secret = rfc6238_seed(20)
  let expected : Array[String] = [
    "94287082", "07081804", "14050471", "89005924", "69279037", "65353130",
  ]
  let config : @hotp.OtpConfig = {
    digits: 8,
    period: 30,
    algorithm: @hotp.Sha1,
  }
  for i in 0..<6 {
    assert_eq(@totp.totp(secret, rfc6238_times[i], config), expected[i])
  }
}

///|
/// RFC 6238 appendix B, SHA-256 (32-byte seed).
test "RFC 6238 appendix B SHA-256" {
  let secret = rfc6238_seed(32)
  let expected : Array[String] = [
    "46119246", "68084774", "67062674", "91819424", "90698825", "77737706",
  ]
  let config : @hotp.OtpConfig = {
    digits: 8,
    period: 30,
    algorithm: @hotp.Sha256,
  }
  for i in 0..<6 {
    assert_eq(@totp.totp(secret, rfc6238_times[i], config), expected[i])
  }
}

///|
/// RFC 6238 appendix B, SHA-512 (64-byte seed).
test "RFC 6238 appendix B SHA-512" {
  let secret = rfc6238_seed(64)
  let expected : Array[String] = [
    "90693936", "25091201", "99943326", "93441116", "38618901", "47863826",
  ]
  let config : @hotp.OtpConfig = {
    digits: 8,
    period: 30,
    algorithm: @hotp.Sha512,
  }
  for i in 0..<6 {
    assert_eq(@totp.totp(secret, rfc6238_times[i], config), expected[i])
  }
}

///|
/// The same 20-byte seed through the three algorithms must give three different
/// codes, otherwise `config.algorithm` never reaches the digest.
test "algorithms are dispatched, not ignored" {
  let secret = rfc6238_seed(20)
  let seen : Array[String] = []
  for algorithm in [@hotp.Sha1, @hotp.Sha256, @hotp.Sha512] {
    let config : @hotp.OtpConfig = { digits: 8, period: 30, algorithm, }
    seen.push(@totp.totp(secret, 59_000L, config))
  }
  assert_eq(seen, ["94287082", "32247374", "69342147"])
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
  // Outside the window, verification fails with a mismatch rather than a
  // validation error: the inputs were fine, the code just did not match.
  let far = @totp.totp(secret, now_ms + 90_000L, config)
  assert_true(
    (Ok(@totp.verify(far, secret, now_ms, config)) catch { e => Err(e) })
    is Err(@hotp.CodeMismatch),
  )
  assert_true(
    (Ok(@totp.verify("000000", secret, now_ms, config)) catch { e => Err(e) })
    is Err(@hotp.CodeMismatch),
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

///|
/// `totp_from_base32` must follow the configured algorithm, not stay on SHA-1.
test "totp_from_base32 honours the algorithm" {
  let sha256_seed_b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA"
  let config : @hotp.OtpConfig = {
    digits: 8,
    period: 30,
    algorithm: @hotp.Sha256,
  }
  assert_eq(
    @totp.totp_from_base32(sha256_seed_b32, 59_000L, config),
    "46119246",
  )
}

///|
/// `verify` has to use the same algorithm as the code it checks.
test "verify works with SHA-256 and SHA-512" {
  let now_ms = 1_111_111_111_000L
  let sha256_config : @hotp.OtpConfig = {
    digits: 8,
    period: 30,
    algorithm: @hotp.Sha256,
  }
  let sha256_seed = b"12345678901234567890123456789012"
  assert_true(@totp.verify("67062674", sha256_seed, now_ms, sha256_config) == 0)
  let sha512_config : @hotp.OtpConfig = {
    digits: 8,
    period: 30,
    algorithm: @hotp.Sha512,
  }
  let sha512_seed = b"1234567890123456789012345678901234567890123456789012345678901234"
  assert_true(@totp.verify("99943326", sha512_seed, now_ms, sha512_config) == 0)
}
