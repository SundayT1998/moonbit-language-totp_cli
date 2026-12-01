// The entry point itself: a thin wrapper around `run`, so the test only proves
// it wires the parsed arguments, the clock and the store together without
// touching the real user config.

///|
async test "main-level dispatch returns text and an exit code for every path" {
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
    if permission != 0o600L {
      raise @lib.Io("unexpected permission")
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
  let store : @lib.FileStore = { read, write, rename, }
  let (clipboard, _) = memory_copy()
  // Success writes to stdout; the same shape comes back for the version path.
  let (version, code) = run(["version"], 0L, store, clipboard) catch {
    _ => ("", 99)
  }
  assert_eq(code, 0)
  assert_eq(version, "mpeek \{VERSION}\n")
  // A runtime error exits 1, so `main` would send it to stderr.
  let (missing, missing_code) = run(["ghost"], 0L, store, clipboard) catch {
    _ => ("", 99)
  }
  assert_eq(missing_code, 1)
  assert_true(missing.contains("没有名为 ghost"))
}
