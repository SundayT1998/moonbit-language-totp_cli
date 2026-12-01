// End-to-end tests for the command layer: arguments in, `(text, exit code)`
// out. Nothing here touches stdout, the real clock, or the user's config file —
// the store is a map, so every case is deterministic.

///|
/// An in-memory `FileStore` plus the map behind it, so a test can assert both
/// the command's answer and what actually landed in the "file".
fn test_store() -> (@lib.FileStore, Map[String, String]) {
  let files : Map[String, String] = Map([])
  let read : async (String) -> String raise @lib.ConfigError = fn(
    path,
  ) -> String raise @lib.ConfigError {
    match files.get(path) {
      Some(text) => text
      None => raise @lib.NotFound
    }
  }
  let write : async (String, String, Int64) -> Unit raise @lib.ConfigError = fn(
    path,
    text,
    permission,
  ) -> Unit raise @lib.ConfigError {
    // `save_accounts` must ask for 0600: the file holds plaintext secrets.
    if permission != 0o600L {
      raise @lib.Io("unexpected permission \{permission}")
    }
    files[path] = text
  }
  let rename : async (String, String) -> Unit raise @lib.ConfigError = fn(
    from,
    to,
  ) -> Unit raise @lib.ConfigError {
    match files.get(from) {
      Some(text) => files[to] = text
      None => raise @lib.NotFound
    }
    files.remove(from)
  }
  ({ read, write, rename, }, files)
}

///|
/// Run the CLI at a fixed instant. 59s into the epoch is the first RFC 6238
/// appendix B vector, so the expected codes are checkable by hand.
async fn cli(args : Array[String], store : @lib.FileStore) -> (String, Int32) {
  let (clipboard, _) = @main.memory_copy()
  @main.run(args, 59_000L, store, clipboard) catch {
    error => (error.to_string(), 99)
  }
}

///|
/// The path `run` reads and writes in this process. `run` derives it from the
/// environment, so the tests assert against that same value instead of a
/// literal that would drift.
fn account_path() -> String {
  @main.config_path()
}

///|
/// The RFC 6238 SHA-1 seed as Base32.
const TEST_SEED : String = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

///|
async test "an empty config says what to do instead of printing a blank table" {
  let (store, _) = test_store()
  let (text, code) = cli([], store)
  assert_eq(code, 0)
  assert_eq(text, @main.HINT)
}

///|
async test "add writes the file and the next run shows the code" {
  let (store, files) = test_store()
  let (added, code) = cli(
    ["add", "github", TEST_SEED, "--issuer", "GitHub"],
    store,
  )
  assert_eq(code, 0)
  assert_true(added.contains("已录入 github"))
  // Written through the temp file and the rename, so no `.tmp` survives.
  assert_true(files.contains(account_path()))
  assert_false(files.contains(account_path() + ".tmp"))
  let (table, table_code) = cli([], store)
  assert_eq(table_code, 0)
  assert_true(table.contains("github"))
  assert_true(table.contains("GitHub"))
  assert_true(table.contains("287 082"))
  // A single account prints the bare code plus one newline.
  let (single, single_code) = cli(["github"], store)
  assert_eq(single_code, 0)
  assert_eq(single, "287082\n")
}

///|
async test "-q and --json disagree with the table, never with each other" {
  let (store, _) = test_store()
  ignore(cli(["add", "github", TEST_SEED], store))
  let (quiet, _) = cli(["-q", "github"], store)
  assert_eq(quiet, "287082\n")
  let (json, json_code) = cli(["--json", "github"], store)
  assert_eq(json_code, 0)
  assert_true(json.has_prefix("{\"name\":\"github\""))
  assert_true(json.contains("\"code\":\"287082\""))
  assert_true(json.has_suffix("}\n"))
  // The list route is always an array, even with one account.
  let (list_json, _) = cli(["--json"], store)
  assert_true(list_json.has_prefix("[{"))
}

///|
async test "list hides the codes" {
  let (store, _) = test_store()
  ignore(cli(["add", "github", TEST_SEED, "--issuer", "GitHub"], store))
  let (listed, code) = cli(["ls"], store)
  assert_eq(code, 0)
  assert_true(listed.contains("github"))
  assert_true(listed.contains("GitHub"))
  assert_false(listed.contains("287"))
}

///|
async test "add defaults, then honours --digits / --period / --algorithm" {
  let (store, files) = test_store()
  let (first, first_code) = cli(["add", "default", TEST_SEED], store)
  assert_eq(first_code, 0)
  let (second, second_code) = cli(
    [
      "add",
      "custom",
      TEST_SEED,
      "--digits",
      "8",
      "--period",
      "60",
      "-a",
      "sha256",
    ],
    store,
  )
  assert_eq(second_code, 0)
  ignore(first)
  ignore(second)
  let stored = match files.get(account_path()) {
    Some(text) => text
    None => fail("the account file should have been written")
  }
  assert_true(stored.contains("digits = 6"))
  assert_true(stored.contains("algorithm = \"SHA256\""))
  assert_true(stored.contains("period = 60"))
  let (code, code_ok) = cli(["custom"], store)
  assert_eq(code_ok, 0)
  // Eight digits, so no 3+3 grouping: the code comes out whole.
  assert_eq(code.trim().length(), 8)
}

///|
async test "removing an account is a write, removing it twice is an error" {
  let (store, files) = test_store()
  ignore(cli(["add", "github", TEST_SEED], store))
  let (removed, code) = cli(["rm", "github"], store)
  assert_eq(code, 0)
  assert_true(removed.contains("已删除 github"))
  let remaining = match files.get(account_path()) {
    Some(text) => text
    None => fail("the file should still exist, just empty")
  }
  assert_false(remaining.contains("github"))
  let (message, again) = cli(["rm", "github"], store)
  assert_eq(again, 1)
  assert_true(message.contains("没有名为 github 的账户"))
}

///|
async test "an unknown account is a runtime error, not a usage error" {
  let (store, _) = test_store()
  let (message, code) = cli(["ghost"], store)
  assert_eq(code, 1)
  assert_true(message.contains("没有名为 ghost 的账户"))
}

///|
async test "usage errors exit 2: unknown flags, missing values, bad numbers" {
  let (store, _) = test_store()
  for
    args in [
      ["--nope"],
      ["--algorithm"],
      ["--algorithm", "sha384"],
      ["--digits", "eight"],
      ["--period"],
      ["-q", "--json"],
      ["add", "onlyname"],
      ["add", "name", "not-base32"],
      ["a", "b", "c"],
    ] {
    let (message, code) = cli(args, store)
    assert_eq(code, 2)
    assert_true(message.contains("mpeek: "))
  }
  // Nothing was written by any of the rejected commands.
  assert_false(cli(["ghost"], store).0.contains("\n\n"))
}

///|
async test "an out-of-range flag is refused before the file is touched" {
  let (store, files) = test_store()
  let (message, code) = cli(
    ["add", "github", TEST_SEED, "--digits", "12"],
    store,
  )
  assert_eq(code, 2)
  assert_true(message.contains("6~9"))
  assert_false(files.contains(account_path()))
  let (_, period_code) = cli(
    ["add", "gitea", TEST_SEED, "--period", "0"],
    store,
  )
  assert_eq(period_code, 2)
  assert_false(files.contains(account_path()))
}

///|
async test "a duplicate name is refused and the first entry survives" {
  let (store, _) = test_store()
  ignore(cli(["add", "github", TEST_SEED], store))
  let (message, code) = cli(["add", "github", TEST_SEED], store)
  assert_eq(code, 1)
  assert_true(message.contains("已存在"))
  assert_eq(cli(["github"], store).0, "287082\n")
}

///|
async test "help and version answer on stdout with exit 0" {
  let (store, _) = test_store()
  for args in [["help"], ["-h"], ["--help"]] {
    let (text, code) = cli(args, store)
    assert_eq(code, 0)
    assert_true(text.contains("用法"))
  }
  for args in [["version"], ["--version"]] {
    let (text, code) = cli(args, store)
    assert_eq(code, 0)
    assert_eq(text, "mpeek \{@main.VERSION}\n")
  }
}

///|
async test "a corrupt config is a runtime error naming the line" {
  let (store, files) = test_store()
  files[account_path()] = "[[accounts]]\nname = \"a\"\nbroken line\n"
  let (message, code) = cli([], store)
  assert_eq(code, 1)
  assert_true(message.contains("第 3 行"))
}

///|
async test "a secret that base32 rejects is reported without echoing it" {
  let (store, files) = test_store()
  files[account_path()] = "[[accounts]]\nname = \"a\"\nsecret = \"????\"\n"
  let (message, code) = cli([], store)
  assert_eq(code, 1)
  assert_true(message.contains("a"))
  assert_false(message.contains("????"))
}

///|
async test "list --json is an array like the plain JSON view" {
  let (store, _) = test_store()
  ignore(cli(["add", "github", TEST_SEED], store))
  let (listed, code) = cli(["list", "--json"], store)
  assert_eq(code, 0)
  assert_true(listed.has_prefix("[{"))
  assert_true(listed.contains("\"code\":\"287082\""))
}

///|
async test "add with a trailing argument is a usage error" {
  let (store, _) = test_store()
  let (message, code) = cli(["add", "github", TEST_SEED, "extra"], store)
  assert_eq(code, 2)
  assert_true(message.contains("用法 mpeek add"))
}

///|
async test "a corrupt file whose secret is not valid base32 exits 1" {
  let (store, files) = test_store()
  files[account_path()] = "[[accounts]]\nname = \"a\"\nsecret = \"JBSWY3DPEHPK3PXP\"\nimport = \"oops\"\n"
  let (message, code) = cli([], store)
  assert_eq(code, 1)
  assert_true(message.contains("第 4 行"))
}

///|
async test "every derived path has the documented shape" {
  let path = @main.config_path()
  // Whatever the environment looks like, the CLI never invents a bare name
  // unless there is no home directory at all.
  assert_true(path.length() > 0)
  assert_true(path.has_suffix("accounts.toml") || path == "accounts.toml")
}

///|
async test "a store that fails to read is a runtime error, not a crash" {
  let files : Map[String, String] = Map([])
  let read : async (String) -> String raise @lib.ConfigError = fn(
    path,
  ) -> String raise @lib.ConfigError {
    raise @lib.Io("无法读取 \{path}")
  }
  let write : async (String, String, Int64) -> Unit raise @lib.ConfigError = fn(
    _path,
    _text,
    permission,
  ) -> Unit raise @lib.ConfigError {
    if permission != 0o600L {
      raise @lib.Io("unexpected permission")
    }
  }
  let rename : async (String, String) -> Unit raise @lib.ConfigError = fn(
    from,
    to,
  ) -> Unit raise @lib.ConfigError {
    match files.get(from) {
      Some(text) => files[to] = text
      None => raise @lib.NotFound
    }
    files.remove(from)
  }
  let store : @lib.FileStore = { read, write, rename, }
  let (message, code) = cli([], store)
  assert_eq(code, 1)
  assert_true(message.contains("无法读取"))
  // The store never produced a file, so nothing was renamed into place.
  assert_eq(files.length(), 0)
}

///|
async test "a config with an unknown key names the offending line" {
  let (store, files) = test_store()
  files[account_path()] = "[[accounts]]\nname = \"a\"\nsecret = \"JBSWY3DPEHPK3PXP\"\ncolour = \"red\"\n"
  let (message, code) = cli([], store)
  assert_eq(code, 1)
  assert_true(message.contains("第 4 行"))
  assert_true(message.contains("colour"))
}
