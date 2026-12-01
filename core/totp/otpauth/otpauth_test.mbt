// Blackbox tests for the `otpauth://` layer. Every case comes from a decision
// recorded in `docs/totp-design.md` or from an acceptance line of issue #6.
//
// The API raises, so the tests catch: `ok_of` / `err_of` keep the assertions
// readable and let each case check which error variant came out.

///|
fn ok_of(text : String) -> @otpauth.OtpAuthUri raise @otpauth.OtpAuthError {
  @otpauth.parse(text)
}

///|
/// One `otpauth://` URI is enough context; the label check is separate because a
/// URI without a label is invalid before any parameter is read.
test "a plain totp URI parses into the RFC 6238 defaults" {
  let uri = ok_of("otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXP")
  assert_eq(uri.issuer, "GitHub")
  assert_eq(uri.account_name, "me")
  assert_eq(uri.secret, "JBSWY3DPEHPK3PXP")
  assert_eq(uri.config.digits, 6)
  assert_eq(uri.config.period, 30)
  assert_true(uri.config.algorithm is Sha1)
}

///|
test "secret without base32 padding is accepted" {
  // `MY` is `f` with the `=` padding stripped, the shape real generators emit.
  let padded = ok_of("otpauth://totp/a?secret=MY======")
  let bare = ok_of("otpauth://totp/a?secret=MY")
  assert_eq(padded.secret, "MY======")
  assert_eq(bare.secret, "MY")
  match @base32.decode(padded.secret) {
    Ok(bytes) => assert_eq(bytes, b"f")
    Err(_) => fail("padded secret should decode")
  }
  match @base32.decode(bare.secret) {
    Ok(bytes) => assert_eq(bytes, b"f")
    Err(_) => fail("unpadded secret should decode")
  }
}

///|
test "an explicit issuer wins over the label issuer" {
  let uri = ok_of("otpauth://totp/Old:me?secret=JBSWY3DPEHPK3PXP&issuer=New")
  assert_eq(uri.issuer, "New")
  assert_eq(uri.account_name, "me")
}

///|
test "the label issuer is used when the query omits one" {
  let uri = ok_of(
    "otpauth://totp/Acme%20Inc:me%40example.com?secret=JBSWY3DPEHPK3PXP",
  )
  assert_eq(uri.issuer, "Acme Inc")
  assert_eq(uri.account_name, "me@example.com")
}

///|
test "an escaped colon is part of the account name, not an issuer" {
  let uri = ok_of("otpauth://totp/a%3Ab?secret=JBSWY3DPEHPK3PXP&issuer=Real")
  assert_eq(uri.issuer, "Real")
  assert_eq(uri.account_name, "a:b")
}

///|
test "algorithm spelling and case both fold" {
  for spelling in ["SHA1", "sha1", "Sha-1", "SHA_1", " sha1 "] {
    let uri = ok_of(
      "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=\{spelling}",
    )
    assert_true(uri.config.algorithm is Sha1)
  }
  for spelling in ["SHA256", "sha256", "SHA-256"] {
    let uri = ok_of(
      "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=\{spelling}",
    )
    assert_true(uri.config.algorithm is Sha256)
  }
  let sha512 = ok_of(
    "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=sha512",
  )
  assert_true(sha512.config.algorithm is Sha512)
}

///|
test "digits and period round trip through the bounds" {
  for digits in [6, 7, 8, 9] {
    let uri = ok_of("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=\{digits}")
    assert_eq(uri.config.digits, digits)
  }
  assert_eq(
    ok_of("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=60").config.period,
    60,
  )
  assert_eq(
    ok_of("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=86400").config.period,
    86400,
  )
}

///|
test "a missing secret is its own error" {
  for
    text in [
      "otpauth://totp/a", "otpauth://totp/a?issuer=x", "otpauth://totp/a?secret=",
      "otpauth://totp/a?secret=%20",
    ] {
    let caught = try {
      ignore(ok_of(text))
      false
    } catch {
      MissingSecret => true
      _ => false
    }
    assert_true(caught)
  }
}

///|
test "a non-base32 secret reports its length and never its text" {
  let caught = try {
    ignore(ok_of("otpauth://totp/a?secret=JBSWY3DP0HPK3PXP"))
    false
  } catch {
    InvalidSecret(length) => length == 16
    _ => false
  }
  assert_true(caught)
}

///|
test "a non-totp type is rejected instead of guessed" {
  let hotp = try {
    ignore(ok_of("otpauth://hotp/a?secret=JBSWY3DPEHPK3PXP&counter=1"))
    ""
  } catch {
    UnsupportedType(kind) => kind
    _ => "wrong error"
  }
  assert_eq(hotp, "hotp")
  let steam = try {
    ignore(ok_of("otpauth://steam/a?secret=JBSWY3DPEHPK3PXP"))
    ""
  } catch {
    UnsupportedType(kind) => kind
    _ => "wrong error"
  }
  assert_eq(steam, "steam")
  for text in ["https://totp/a", "totp/a?secret=JBSWY3DPEHPK3PXP", ""] {
    let caught = try {
      ignore(ok_of(text))
      false
    } catch {
      NotOtpAuth => true
      _ => false
    }
    assert_true(caught)
  }
}

///|
test "malformed labels are their own error" {
  for
    text in [
      "otpauth://totp/?secret=JBSWY3DPEHPK3PXP", "otpauth://totp/GitHub:?secret=JBSWY3DPEHPK3PXP",
      "otpauth://totp?secret=JBSWY3DPEHPK3PXP",
    ] {
    let caught = try {
      ignore(ok_of(text))
      false
    } catch {
      InvalidLabel => true
      _ => false
    }
    assert_true(caught)
  }
}

///|
test "out of range parameters keep their value in the error" {
  let digits = try {
    ignore(ok_of("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=5"))
    -100
  } catch {
    InvalidDigits(value) => value
    _ => -100
  }
  assert_eq(digits, 5)
  let digits_high = try {
    ignore(ok_of("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=10"))
    -100
  } catch {
    InvalidDigits(value) => value
    _ => -100
  }
  assert_eq(digits_high, 10)
  let digits_junk = try {
    ignore(ok_of("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=six"))
    -100
  } catch {
    InvalidDigits(value) => value
    _ => -100
  }
  assert_eq(digits_junk, -1)
  for
    (text, expected) in [
      ("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=0", 0),
      ("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=86401", 86401),
      ("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=zero", -1),
    ] {
    let period = try {
      ignore(ok_of(text))
      -100
    } catch {
      InvalidPeriod(value) => value
      _ => -100
    }
    assert_eq(period, expected)
  }
  let algorithm = try {
    ignore(ok_of("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=md5"))
    ""
  } catch {
    UnknownAlgorithm(name) => name
    _ => "wrong error"
  }
  assert_eq(algorithm, "md5")
}

///|
test "a repeated parameter and a broken escape are refused" {
  let duplicate = try {
    ignore(
      ok_of("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&secret=JBSWY3DPEHPK3PXP"),
    )
    false
  } catch {
    DuplicateParameter(key) => key == "secret"
    _ => false
  }
  assert_true(duplicate)
  for
    text in [
      "otpauth://totp/a%2?secret=JBSWY3DPEHPK3PXP", "otpauth://totp/a%zz?secret=JBSWY3DPEHPK3PXP",
      "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&issuer=%E4",
    ] {
    let caught = try {
      ignore(ok_of(text))
      false
    } catch {
      InvalidEncoding => true
      _ => false
    }
    assert_true(caught)
  }
}

///|
test "a URI generated from a parsed one parses back identically" {
  let original = ok_of(
    "otpauth://totp/Acme%20Inc:me%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme%20Inc&algorithm=SHA256&digits=8&period=60",
  )
  let rebuilt = ok_of(@otpauth.to_string(original))
  assert_eq(rebuilt.issuer, original.issuer)
  assert_eq(rebuilt.account_name, original.account_name)
  assert_eq(rebuilt.secret, original.secret)
  assert_eq(rebuilt.config, original.config)
}

///|
test "generated URIs spell every parameter out" {
  let uri : @otpauth.OtpAuthUri = {
    issuer: "GitHub",
    account_name: "me",
    secret: "JBSWY3DPEHPK3PXP",
    config: { digits: 6, period: 30, algorithm: Sha1, },
  }
  assert_eq(
    @otpauth.to_string(uri),
    "otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30",
  )
}

///|
test "an empty issuer leaves the label without a colon" {
  let uri : @otpauth.OtpAuthUri = {
    issuer: "",
    account_name: "me",
    secret: "JBSWY3DPEHPK3PXP",
    config: { digits: 6, period: 30, algorithm: Sha1, },
  }
  let text = @otpauth.to_string(uri)
  assert_eq(
    text, "otpauth://totp/me?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30",
  )
  let parsed = ok_of(text)
  assert_eq(parsed.issuer, "")
  assert_eq(parsed.account_name, "me")
}

///|
test "a URI built from a hand-made secret still renders" {
  // The struct is public, so a caller can hand `to_string` a secret that never
  // went through `parse`. Rendering passes it through instead of dropping it.
  let uri : @otpauth.OtpAuthUri = {
    issuer: "",
    account_name: "a",
    secret: "not base32!",
    config: { digits: 6, period: 30, algorithm: Sha1, },
  }
  assert_true(@otpauth.to_string(uri).contains("secret=not%20base32%21"))
}
