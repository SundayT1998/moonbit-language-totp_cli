// Blackbox tests for the public library API: parsing, rendering and the account
// store driven through an in-memory `FileStore`.
//
// The store's closures are declared as full `async fn` values, which keeps the
// `raise` clauses honest when the module is checked with `--deny-warn`.

///|
/// Returns the rejected text, or `None` when the value parsed cleanly.
fn rejection(text : String) -> String? {
  try @mpeek.parse_algorithm(text) catch {
    @mpeek.UnknownAlgorithm(v) => Some(v)
    @mpeek.MissingValue(name) => Some(name)
    @mpeek.InvalidNumber(v) => Some(v)
  } noraise {
    _ => None
  }
}

///|
test "algorithm names are parsed case-insensitively" {
  assert_eq(@mpeek.parse_algorithm("sha1"), @hotp.Sha1)
  assert_eq(@mpeek.parse_algorithm("SHA1"), @hotp.Sha1)
  assert_eq(@mpeek.parse_algorithm("Sha256"), @hotp.Sha256)
  assert_eq(@mpeek.parse_algorithm("SHA512"), @hotp.Sha512)
  assert_eq(@mpeek.parse_algorithm(" sha256 "), @hotp.Sha256)
}

///|
test "unknown algorithms are a usage error, not a silent default" {
  assert_eq(rejection("sha384"), Some("sha384"))
  assert_eq(rejection(""), Some(""))
  assert_eq(rejection("SHA-1"), Some("SHA-1"))
  assert_eq(rejection("sha256"), None)
}

///|
test "algorithm_name round-trips through parse_algorithm" {
  for algorithm in [@hotp.Sha1, @hotp.Sha256, @hotp.Sha512] {
    assert_eq(
      @mpeek.parse_algorithm(@mpeek.algorithm_name(algorithm)),
      algorithm,
    )
  }
  assert_eq(@mpeek.algorithm_name(@hotp.Sha256), "sha256")
  assert_eq(@mpeek.algorithm_label(@hotp.Sha512), "SHA512")
}

///|
test "parse_int accepts signs and rejects anything else" {
  assert_eq(@mpeek.parse_int("8"), 8)
  assert_eq(@mpeek.parse_int(" 30 "), 30)
  assert_eq(@mpeek.parse_int("+6"), 6)
  assert_eq(@mpeek.parse_int("-1"), -1)
  assert_eq(@mpeek.parse_int("0"), 0)
  for bad in ["", " ", "abc", "1a", "8.5", "--3", "12 3"] {
    let rejected = try {
      ignore(@mpeek.parse_int(bad))
      false
    } catch {
      @mpeek.InvalidNumber(_) => true
      _ => false
    }
    assert_true(rejected)
  }
}

///|
/// The `read` half of the in-memory store.
fn read_memory(
  files : Map[String, String],
) -> async (String) -> String raise @mpeek.ConfigError {
  fn(path) -> String raise @mpeek.ConfigError {
    match files.get(path) {
      Some(text) => text
      None => raise @mpeek.NotFound
    }
  }
}

///|
/// The `write` half: an account file only ever lands in the map.
fn write_memory(
  files : Map[String, String],
) -> async (String, String, Int64) -> Unit raise @mpeek.ConfigError {
  fn(path, text, permission) -> Unit raise @mpeek.ConfigError {
    // A real store would apply the mode; the map only needs to prove the caller
    // asked for `0600`, which it does by passing the value along.
    if permission != 0o600L {
      raise @mpeek.Io("unexpected permission")
    }
    files[path] = text
  }
}

///|
/// The `rename` half. Observing the temp file disappear is how the tests know
/// the write went through the temp-file-and-rename path.
fn rename_memory(
  files : Map[String, String],
) -> async (String, String) -> Unit raise @mpeek.ConfigError {
  fn(from, to) -> Unit raise @mpeek.ConfigError {
    let text = match files.get(from) {
      Some(text) => text
      None => raise @mpeek.NotFound
    }
    files[to] = text
    files.remove(from)
  }
}

///|
/// A `FileStore` backed by a map, so the store tests never touch the disk.
fn memory_store() -> (@mpeek.FileStore, Map[String, String]) {
  let files : Map[String, String] = Map([])
  let store : @mpeek.FileStore = {
    read: read_memory(files),
    write: write_memory(files),
    rename: rename_memory(files),
  }
  (store, files)
}

///|
/// The RFC 6238 SHA-1 seed, written as Base32.
const SHA1_SEED_B32 : String = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

///|
async test "a missing config reads as no accounts" {
  let (store, _) = memory_store()
  let loaded = try {
    ignore(@mpeek.load_accounts(store, "accounts.toml"))
    fail("expected NotFound")
  } catch {
    @mpeek.NotFound => true
    _ => false
  }
  assert_true(loaded)
}

///|
async test "add, list and remove round-trip through the store" {
  let (store, files) = memory_store()
  let path = "accounts.toml"
  @mpeek.add_account(
    store,
    path,
    @mpeek.Account::new("github", SHA1_SEED_B32, issuer="GitHub"),
  )
  @mpeek.add_account(
    store,
    path,
    @mpeek.Account::new(
      "gitea",
      SHA1_SEED_B32,
      issuer="Gitea",
      digits=8,
      period=60,
      algorithm=@hotp.Sha256,
    ),
  )
  // The live file is written through a temp file and a rename.
  assert_true(files.contains(path))
  assert_false(files.contains(path + ".tmp"))
  let accounts = @mpeek.load_accounts(store, path)
  assert_eq(accounts.length(), 2)
  assert_eq(accounts[1].name, "gitea")
  assert_eq(accounts[1].digits, 8)
  assert_eq(accounts[1].period, 60)
  assert_eq(accounts[1].algorithm, @hotp.Sha256)
  @mpeek.remove_account(store, path, "github")
  let left = @mpeek.load_accounts(store, path)
  assert_eq(left.length(), 1)
  assert_eq(left[0].name, "gitea")
}

///|
async test "a duplicate name is refused instead of overwritten" {
  let (store, _) = memory_store()
  let path = "accounts.toml"
  @mpeek.add_account(store, path, @mpeek.Account::new("a", SHA1_SEED_B32))
  let refused = try {
    @mpeek.add_account(store, path, @mpeek.Account::new("a", SHA1_SEED_B32))
    false
  } catch {
    @mpeek.DuplicateName(name) => name == "a"
    _ => false
  }
  assert_true(refused)
  assert_eq(@mpeek.load_accounts(store, path).length(), 1)
}

///|
async test "removing an unknown account is NotFound" {
  let (store, _) = memory_store()
  let missing = try {
    @mpeek.remove_account(store, "accounts.toml", "ghost")
    false
  } catch {
    @mpeek.NotFound => true
    _ => false
  }
  assert_true(missing)
}

///|
test "the table view carries the name, the seconds left and the code" {
  let account = @mpeek.Account::new("github", SHA1_SEED_B32, issuer="GitHub")
  // 59s is the last second of the first step, so the RFC vector applies.
  let table = @mpeek.render_table([account], 59_000L)
  assert_true(table.contains("名称"))
  assert_true(table.contains("剩余"))
  assert_true(table.contains("口令"))
  assert_true(table.contains("github"))
  assert_true(table.contains("01s"))
  // RFC 6238 appendix B, truncated to six digits.
  assert_true(table.contains("287 082"))
}

///|
test "a code is grouped 3+3 for display, but stays whole in JSON" {
  assert_eq(@mpeek.group_code("483912"), "483 912")
  assert_eq(@mpeek.group_code("1234567"), "1234567")
  let account = @mpeek.Account::new("github", SHA1_SEED_B32)
  let single = @mpeek.render_json([account], 59_000L, array=false)
  assert_true(single.contains("\"code\":\"287082\""))
  assert_true(single.contains("\"remaining\":1"))
  assert_true(single.contains("\"algorithm\":\"sha1\""))
  assert_false(single.contains("287 082"))
  let many = @mpeek.render_json([account], 59_000L)
  assert_true(many.has_prefix("["))
  assert_true(many.has_suffix("]"))
}

///|
test "JSON escapes quotes and tabs" {
  let account = @mpeek.Account::new("quote\"and\ttab", SHA1_SEED_B32)
  let json = @mpeek.render_json([account], 59_000L, array=false)
  assert_true(json.contains("\"name\":\"quote\\\"and\\ttab\""))
}

///|
test "an empty list renders the hint instead of a blank table" {
  let hint = "nothing here\n"
  assert_eq(@mpeek.render_table([], 0L, hint~), hint)
  assert_eq(@mpeek.render_list([], hint~), hint)
  assert_eq(@mpeek.render_json([], 0L), "[]")
}

///|
test "the list view hides codes" {
  let account = @mpeek.Account::new("github", SHA1_SEED_B32, issuer="GitHub")
  let listed = @mpeek.render_list([account])
  assert_true(listed.contains("github"))
  assert_true(listed.contains("GitHub"))
  assert_false(listed.contains("287"))
  assert_false(listed.contains("口令"))
}

///|
test "is_valid_secret rejects what base32 cannot decode" {
  assert_true(@mpeek.is_valid_secret(SHA1_SEED_B32))
  assert_true(@mpeek.is_valid_secret("jbswy3dpehpk3pxp"))
  assert_false(@mpeek.is_valid_secret("????"))
  // Empty decodes to zero bytes, which is the empty key HMAC rejects; the CLI
  // only guards the spelling, `add_account` catches the rest.
  assert_true(@mpeek.is_valid_secret(""))
}

///|
test "find_account matches the name exactly" {
  let accounts = [
    @mpeek.Account::new("github", SHA1_SEED_B32),
    @mpeek.Account::new("GitHub", SHA1_SEED_B32),
  ]
  assert_true(@mpeek.find_account(accounts, "github") is Some(_))
  assert_true(@mpeek.find_account(accounts, "GitHub") is Some(_))
  assert_true(@mpeek.find_account(accounts, "gitlab") is None)
}

///|
test "an account serializes to an otpauth URI" {
  let account = @mpeek.Account::new(
    "github",
    "JBSWY3DPEHPK3PXP",
    issuer="GitHub",
  )
  assert_eq(
    @mpeek.account_uri(account),
    "otpauth://totp/GitHub:github?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30",
  )
}

///|
test "an otpauth URI maps back into an account" {
  let uri = @otpauth.parse(
    "otpauth://totp/GitHub:github?secret=JBSWY3DPEHPK3PXP&algorithm=sha256&digits=8&period=60",
  ) catch {
    _ => fail("the URI should parse")
  }
  let account = @mpeek.account_of_uri(uri)
  assert_eq(account.name, "github")
  assert_eq(account.issuer, "GitHub")
  assert_eq(account.secret, "JBSWY3DPEHPK3PXP")
  assert_eq(account.digits, 8)
  assert_eq(account.period, 60)
  assert_eq(account.algorithm, @hotp.Sha256)
}

///|
test "account and URI round-trip through each other" {
  let original = @mpeek.Account::new(
    "me@example.com",
    "JBSWY3DPEHPK3PXP",
    issuer="Acme Inc",
    digits=7,
    period=45,
    algorithm=@hotp.Sha512,
  )
  let reparsed = @otpauth.parse(@mpeek.account_uri(original)) catch {
    _ => fail("a generated URI must parse")
  }
  let rebuilt = @mpeek.account_of_uri(reparsed)
  assert_eq(rebuilt.name, original.name)
  assert_eq(rebuilt.issuer, original.issuer)
  assert_eq(rebuilt.secret, original.secret)
  assert_eq(rebuilt.digits, original.digits)
  assert_eq(rebuilt.period, original.period)
  assert_eq(rebuilt.algorithm, original.algorithm)
}

///|
test "a lowercase secret is normalized to uppercase by the URI path" {
  let uri = @otpauth.parse("otpauth://totp/a?secret=jbswy3dpehpk3pxp") catch {
    _ => fail("the URI should parse")
  }
  let account = @mpeek.account_of_uri(uri)
  assert_eq(account.secret, "JBSWY3DPEHPK3PXP")
  assert_true(@mpeek.account_uri(account).contains("secret=JBSWY3DPEHPK3PXP"))
}
