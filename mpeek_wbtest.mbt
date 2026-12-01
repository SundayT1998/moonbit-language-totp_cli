// Whitebox tests for the mpeek library package: the parsers, the rendering
// helpers and the config errors that a blackbox test cannot reach.

///|
test "quoted values survive a round trip through the writer" {
  for
    text in ["github", "with \"quotes\"", "tab\there", "back\\slash", "中文"] {
    let line = quote_toml(text)
    assert_eq(parse_quoted(line), Some(text))
  }
  assert_eq(parse_quoted("unquoted"), None)
  assert_eq(parse_quoted("\"unterminated"), None)
  assert_eq(parse_quoted("\"bad escape \\q\""), None)
}

///|
test "comments are stripped outside quotes but kept inside them" {
  assert_eq(strip_comment("name = \"a\" # note"), "name = \"a\" ")
  assert_eq(strip_comment("name = \"a # b\""), "name = \"a # b\"")
  assert_eq(strip_comment("[[accounts]]"), "[[accounts]]")
}

///|
test "assignments split on the first unquoted equals sign" {
  let (key, value) = split_assignment("name = \"a=b\"").unwrap()
  assert_eq(key, "name")
  assert_eq(value, "\"a=b\"")
  assert_true(split_assignment("no equals here") is None)
}

///|
test "a block missing its name or secret is a parse error" {
  let no_name = try {
    ignore(
      parse_accounts(
        "[[accounts]]\nsecret = \"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\"\n",
      ),
    )
    false
  } catch {
    Parse(_, _) => true
    _ => false
  }
  assert_true(no_name)
  let no_secret = try {
    ignore(parse_accounts("[[accounts]]\nname = \"a\"\n"))
    false
  } catch {
    Parse(_, _) => true
    _ => false
  }
  assert_true(no_secret)
}

///|
test "unknown keys and duplicate keys are parse errors" {
  let unknown = try {
    ignore(parse_accounts("[[accounts]]\nname = \"a\"\ncolor = \"red\"\n"))
    false
  } catch {
    Parse(message, _) => message.contains("color")
    _ => false
  }
  assert_true(unknown)
  let repeated = try {
    ignore(
      parse_accounts(
        "[[accounts]]\nname = \"a\"\nname = \"b\"\nsecret = \"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\"\n",
      ),
    )
    false
  } catch {
    Parse(message, line) => message.contains("name") && line == 3
    _ => false
  }
  assert_true(repeated)
}

///|
test "a secret that base32 cannot decode is rejected with the account name" {
  let invalid = try {
    ignore(parse_accounts("[[accounts]]\nname = \"a\"\nsecret = \"????\"\n"))
    false
  } catch {
    InvalidSecret(name) => name == "a"
    _ => false
  }
  assert_true(invalid)
}

///|
test "two blocks with the same name are refused" {
  let body = "[[accounts]]\nname = \"a\"\nsecret = \"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\"\n"
  let duplicated = try {
    ignore(parse_accounts(body + body))
    false
  } catch {
    DuplicateName(name) => name == "a"
    _ => false
  }
  assert_true(duplicated)
}

///|
test "out-of-range digits and period are parse errors, not silent defaults" {
  for field in ["digits = 12", "period = 0", "period = 90000"] {
    let text = "[[accounts]]\nname = \"a\"\nsecret = \"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\"\n\{field}\n"
    let rejected = try {
      ignore(parse_accounts(text))
      false
    } catch {
      Parse(_, _) => true
      _ => false
    }
    assert_true(rejected)
  }
}

///|
test "serialize then parse is the identity" {
  let accounts = [
    Account::new("github", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", issuer="GitHub"),
    Account::new(
      "gitea",
      "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
      issuer="",
      digits=8,
      period=60,
      algorithm=@hotp.Sha512,
    ),
  ]
  let text = serialize_accounts(accounts)
  let parsed = parse_accounts(text)
  assert_eq(parsed.length(), 2)
  for i in 0..<2 {
    assert_eq(parsed[i].name, accounts[i].name)
    assert_eq(parsed[i].issuer, accounts[i].issuer)
    assert_eq(parsed[i].secret, accounts[i].secret)
    assert_eq(parsed[i].digits, accounts[i].digits)
    assert_eq(parsed[i].period, accounts[i].period)
    assert_eq(parsed[i].algorithm, accounts[i].algorithm)
  }
  // Field order is part of the config format.
  assert_true(
    text.contains(
      "name = \"github\"\nissuer = \"GitHub\"\nsecret = \"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\"\ndigits = 6\nperiod = 30\nalgorithm = \"SHA1\"",
    ),
  )
}

///|
test "the table stays aligned when a name is CJK" {
  let accounts = [
    Account::new("github", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
    Account::new("邮箱", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
  ]
  let table = render_table(accounts, 59_000L)
  // Width is measured in terminal cells, not code points, so the CJK row is
  // padded by two fewer characters than the ASCII one.
  assert_eq(display_width("邮箱"), 4)
  assert_eq(display_width("ab"), 2)
  let rows : Array[StringView] = []
  for line in table.split("\n") {
    rows.push(line)
  }
  // The two rows put the code at the same cell column: 16 bytes for the ASCII
  // name, 14 for the CJK one, which is the same 16 columns on screen.
  assert_eq(rows[1].find("287"), Some(16))
  assert_eq(rows[2].find("287"), Some(14))
}

///|
test "two-digit seconds are padded, longer periods are not truncated" {
  assert_eq(two_digits(1), "01")
  assert_eq(two_digits(30), "30")
  let account = Account::new(
    "slow",
    "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
    period=3600,
  )
  let table = render_table([account], 59_000L)
  assert_true(table.contains("3541s"))
}

///|
test "an issuer wider than the header widens the column" {
  let accounts = [
    Account::new("a", "JBSWY3DPEHPK3PXP", issuer="A very long issuer name"),
  ]
  let table = render_table(accounts, 59_000L)
  // The header pads the issuer column to the widest value, so the row lines up
  // only if the header was widened too.
  let listed = render_list(accounts)
  for line in [table, listed] {
    assert_true(line.contains("A very long issuer name"))
    assert_true(line.contains("issuer"))
  }
  let header = render_list(accounts).split("\n").collect()[0]
  assert_true(header.contains("issuer       "))
}

///|
test "JSON escapes a backslash and closes an empty object" {
  let account = Account::new("back\\slash", "JBSWY3DPEHPK3PXP")
  let json = render_json([account], 59_000L, array=false)
  assert_true(json.contains("\"name\":\"back\\\\slash\""))
  // Asked for an object but given no accounts: still valid JSON.
  assert_eq(render_json([], 59_000L, array=false), "{}")
  // Two accounts need a separating comma.
  let both = render_json([account, account], 59_000L)
  assert_true(both.contains("},{"))
  assert_true(both.has_prefix("[{"))
  assert_true(both.has_suffix("}]"))
}

///|
test "a plus sign with nothing after it is not a number" {
  assert_true(
    (Ok(parse_int("+")) catch { _ => Err(InvalidNumber("+")) })
    is Err(InvalidNumber(_)),
  )
  assert_true(
    (Ok(parse_int("-")) catch { _ => Err(InvalidNumber("-")) })
    is Err(InvalidNumber(_)),
  )
}

///|
test "an unquoted or unknown-valued field is a parse error" {
  for
    text in [
      "[[accounts]]\nname = a\nsecret = \"JBSWY3DPEHPK3PXP\"\n", "[[accounts]]\nname = \"a\"\nsecret = \"JBSWY3DPEHPK3PXP\"\ndigits = \"six\"\n",
      "[[accounts]]\nname = \"a\"\nsecret = \"JBSWY3DPEHPK3PXP\"\nalgorithm = \"md5\"\n",
    ] {
    assert_true(
      (Ok(parse_accounts(text)) catch { _ => Err(NotFound) }) is Err(_),
    )
  }
}

///|
test "a line before the first block is a parse error" {
  let caught = try {
    ignore(parse_accounts("name = \"a\"\n"))
    None
  } catch {
    Parse(message, line) => Some((message, line))
    _ => None
  }
  assert_eq(caught, Some(("assignment before [[accounts]]", 1)))
}

///|
test "assignments ignore an equals sign inside quotes" {
  let (key, value) = split_assignment("name = \"a=b\"").unwrap()
  assert_eq(key, "name")
  assert_eq(value, "\"a=b\"")
  assert_true(split_assignment("name = ") is Some(("name", "")))
}

///|
test "quoted values round-trip through the newline escape" {
  let line = quote_toml("two\nlines")
  assert_eq(parse_quoted(line), Some("two\nlines"))
  // A dangling backslash is not a valid value.
  assert_true(parse_quoted("\"dangling\\\"") is None)
}

///|
async test "updating an account keeps its position and rejects a stranger" {
  let files : Map[String, String] = Map([])
  let read : async (String) -> String raise ConfigError = fn(
    path,
  ) -> String raise ConfigError {
    match files.get(path) {
      Some(text) => text
      None => raise NotFound
    }
  }
  let write : async (String, String, Int64) -> Unit raise ConfigError = fn(
    path,
    text,
    permission,
  ) -> Unit raise ConfigError {
    // A real store applies the mode; the map only checks that the caller asked
    // for 0600, which keeps the `raise` clause honest.
    if permission != 0o600L {
      raise Io("unexpected permission")
    }
    files[path] = text
  }
  let rename : async (String, String) -> Unit raise ConfigError = fn(
    from,
    to,
  ) -> Unit raise ConfigError {
    match files.get(from) {
      Some(text) => files[to] = text
      None => raise NotFound
    }
    files.remove(from)
  }
  let store : FileStore = { read, write, rename, }
  let path = "accounts.toml"
  add_account(store, path, Account::new("first", "JBSWY3DPEHPK3PXP")) catch {
    _ => fail("the first account should be written")
  }
  add_account(store, path, Account::new("second", "JBSWY3DPEHPK3PXP")) catch {
    _ => fail("the second account should be written")
  }
  update_account(
    store,
    path,
    Account::new("first", "JBSWY3DPEHPK3PXP", issuer="Renamed"),
  ) catch {
    _ => fail("the account exists, so the update should go through")
  }
  let accounts = load_accounts(store, path) catch { _ => fail("should load") }
  assert_eq(accounts.length(), 2)
  assert_eq(accounts[0].name, "first")
  assert_eq(accounts[0].issuer, "Renamed")
  assert_true(
    (Ok(update_account(store, path, Account::new("ghost", "JBSWY3DPEHPK3PXP"))) catch {
      _ => Err(NotFound)
    })
    is Err(NotFound),
  )
  // The file is still readable after the rejected update.
  assert_eq(load_accounts(store, path).length(), 2)
}

///|
test "an account cannot be built from a URI whose secret does not decode" {
  let uri : @otpauth.OtpAuthUri = {
    issuer: "",
    account_name: "a",
    secret: "????",
    config: @hotp.OtpConfig::default(),
  }
  assert_true(
    (Ok(account_of_uri(uri)) catch { e => Err(e) })
    is Err(@hotp.InvalidBase32(_)),
  )
}
