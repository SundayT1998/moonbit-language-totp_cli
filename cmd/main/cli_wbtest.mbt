// Whitebox tests for the CLI layer: `run` returns the text and the exit code,
// so the whole command surface is asserted without a process, a config file or
// a display. The clipboard is the injected memory backend.

///|
/// An in-memory `FileStore` so a test never touches the real config.
fn test_store() -> (@lib.FileStore, Map[String, String]) {
  let files : Map[String, String] = Map([])
  (
    {
      read: fn(path) raise @lib.ConfigError {
        match files.get(path) {
          Some(text) => text
          None => raise @lib.NotFound
        }
      },
      write: fn(path, text, _permission) { files[path] = text },
      rename: fn(from, to) raise @lib.ConfigError {
        match files.get(from) {
          Some(text) => {
            files[to] = text
            files.remove(from) |> ignore
          }
          None => raise @lib.Io("missing \{from}")
        }
      },
    },
    files,
  )
}

///|
/// A fixed clock, so the expected code is stable.
const TEST_NOW : Int64 = 1780000000000L

///|
async fn run_with(
  args : Array[String],
  clipboard : CopyBackend,
) -> (String, Int32) {
  let (store, _) = test_store()
  run(args, TEST_NOW, store, clipboard)
}

///|
/// Put the fixture account where `run` will look for it. `config_path` reads the
/// real environment (`MPEEK_CONFIG` first), so the key has to come from the same
/// call rather than a literal.
async fn seed(store : @lib.FileStore) -> Unit {
  @lib.add_account(store, config_path(), seed_account())
}

///|
/// The secret shared by the fixtures (`JBSWY3DPEHPK3PXP`), and the code it
/// produces at `TEST_NOW`.
fn seed_account() -> @lib.Account {
  @lib.Account::new("github", "JBSWY3DPEHPK3PXP", issuer="GitHub")
}

///|
async test "--copy writes the bare digits and prints no code" {
  let (clipboard, written) = memory_copy()
  let (store, _) = test_store()
  seed(store)
  let expected = @lib.account_code(seed_account(), TEST_NOW)
  let (text, code) = run(["github", "--copy"], TEST_NOW, store, clipboard)
  assert_eq(code, 0)
  // 剪贴板里是纯数字：分组空格只属于终端展示
  assert_eq(written, [expected])
  assert_true(!text.contains(expected))
  assert_true(text.contains("github"))
}

///|
async test "-c is the short form of --copy" {
  let (clipboard, written) = memory_copy()
  let (store, _) = test_store()
  seed(store)
  let (_, code) = run(["github", "-c"], TEST_NOW, store, clipboard)
  assert_eq(code, 0)
  assert_eq(written.length(), 1)
}

///|
async test "without --copy nothing reaches the clipboard" {
  let (clipboard, written) = memory_copy()
  let (store, _) = test_store()
  seed(store)
  let expected = @lib.account_code(seed_account(), TEST_NOW) + "\n"
  let (text, code) = run(["github"], TEST_NOW, store, clipboard)
  assert_eq(code, 0)
  assert_eq(text, expected)
  assert_true(written.is_empty())
}

///|
async test "a copy failure is a runtime error, not a usage error" {
  let backend : CopyBackend = {
    write: _ => Err("连不上图形服务器，剪贴板不可用"),
    probe: () => Ok(()),
  }
  let (store, _) = test_store()
  seed(store)
  let (text, code) = run(["github", "--copy"], TEST_NOW, store, backend)
  assert_eq(code, 1)
  assert_true(text.contains("剪贴板不可用"))
}

///|
async test "an unavailable backend refuses before the code is computed" {
  // probe 失败时不该走 write：既不算口令，也不打印任何数字
  let leaked : Array[String] = []
  let backend : CopyBackend = {
    // 探测已经失败，write 被调用说明检查被跳过了：写进列表好让断言抓到
    write: fn(text) {
      leaked.push(text)
      Ok(())
    },
    probe: () => Err("mpeek: 没有图形会话"),
  }
  let (store, _) = test_store()
  seed(store)
  let (text, code) = run(["github", "--copy"], TEST_NOW, store, backend)
  assert_eq(code, 1)
  assert_true(text.contains("没有图形会话"))
  assert_true(leaked.is_empty())
}

///|
async test "--copy on a table view is a usage error" {
  // 没有「该复制哪一行」的语义，与其替用户挑一条，不如说清楚要指定账户
  let (clipboard, written) = memory_copy()
  for args in [["--copy"], ["list", "--copy"], ["ls", "-c"]] {
    let (text, code) = run_with(args, clipboard)
    assert_eq(code, 2)
    assert_true(text.contains("需要指定账户"))
  }
  assert_true(written.is_empty())
}

///|
async test "--copy and --json are mutually exclusive" {
  let (clipboard, written) = memory_copy()
  let (text, code) = run_with(["github", "--copy", "--json"], clipboard)
  assert_eq(code, 2)
  assert_true(text.contains("--json"))
  assert_true(written.is_empty())
}

///|
async test "--copy keeps working with -q" {
  // `-q` 管表格视图，单账户本来就是纯数字，两个开关叠加不该报错
  let (clipboard, written) = memory_copy()
  let (store, _) = test_store()
  seed(store)
  let (_, code) = run(["github", "-q", "-c"], TEST_NOW, store, clipboard)
  assert_eq(code, 0)
  assert_eq(written, [@lib.account_code(seed_account(), TEST_NOW)])
}

///|
async test "an unknown account fails before any clipboard work" {
  let (clipboard, written) = memory_copy()
  let (store, _) = test_store()
  seed(store)
  let (text, code) = run(["nope", "--copy"], TEST_NOW, store, clipboard)
  assert_eq(code, 1)
  assert_true(text.contains("nope"))
  assert_true(written.is_empty())
}

///|
test "the help text documents --copy" {
  assert_true(USAGE.contains("--copy"))
  assert_true(USAGE.contains("-c,"))
}
