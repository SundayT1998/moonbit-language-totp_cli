// Everything below the entry point: the command table, the flag parser, and the
// libraries-free formatting of a result. Kept out of `main.mbt` so the whole CLI
// can be tested without a process.

///|
/// Reported by `mpeek version`; keep in sync with `moon.mod`.
pub const VERSION : String = "0.2.0"

///|
/// The one place the help text lives, so every help path agrees.
pub const USAGE : String = "mpeek — 终端里的一次性口令，瞥一眼就走\n\n用法：\n  mpeek                         列出全部账户与当前口令\n  mpeek <name>                  只打印该账户的口令\n  mpeek list | ls               只列账户名与 issuer，不显示口令\n  mpeek add <name> <secret>     录入 base32 密钥\n  mpeek rm <name>               删除账户（别名 remove）\n  mpeek help | version          帮助 / 版本号\n\n选项：\n  -q, --quiet                   只输出数字\n  -j, --json                    输出 JSON，含 code 与 remaining\n  -a, --algorithm <name>        sha1 / sha256 / sha512，默认 sha1\n      --digits <6..9>           口令位数，默认 6\n      --period <1..86400>       时间步长，单位秒，默认 30\n      --issuer <text>           账户的 issuer\n  -h, --help                    显示本帮助\n      --version                 显示版本号\n\n配置文件：$XDG_CONFIG_HOME/mpeek/accounts.toml，\n         缺省 ~/.config/mpeek/accounts.toml（Windows: %APPDATA%\\mpeek\\accounts.toml）\n"

///|
/// Printed instead of an empty table, so a fresh install says what to do.
pub const HINT : String = "还没有账户。先录入一个：mpeek add <name> <secret>\n"

///|
/// What the command line asked for.
pub enum Command {
  Show(Flags, String?)
  List(Flags)
  Add(Flags, String, String)
  Remove(String)
  Help
  Version
}

///|
/// Output shape and account defaults collected from the flags.
pub struct Flags {
  quiet : Bool
  json : Bool
  issuer : String
  digits : Int32
  period : Int32
  algorithm : @hotp.Algorithm
}

///|
/// Everything the CLI itself can fail with. `Usage` is the exit-2 half; every
/// other error comes from the library and is mapped to an exit code in `run`.
pub suberror CliError {
  Usage(String)
  Runtime(String)
}

///|
/// Parse the arguments, run the command, and return the text to write plus the
/// exit code. Nothing here touches stdout, so the whole CLI is testable.
pub async fn run(
  args : Array[String],
  now_ms : Int64,
  store : @lib.FileStore,
) -> (String, Int32) {
  let command = parse_command(args) catch {
    Usage(message) => return (message + "\n", 2)
    _ => return ("mpeek: 参数解析失败\n", 2)
  }
  let text = execute(command, now_ms, store) catch {
    Usage(message) => return (message + "\n", 2)
    Runtime(message) => return (message + "\n", 1)
    @lib.ConfigError::Parse(message, line) =>
      return ("mpeek: 配置文件第 \{line} 行有问题：\{message}\n", 1)
    @lib.ConfigError::DuplicateName(name) =>
      return ("mpeek: 账户 \{name} 已存在\n", 1)
    @lib.ConfigError::InvalidSecret(name) =>
      return ("mpeek: 账户 \{name} 的密钥不是合法 base32\n", 1)
    @lib.ConfigError::NotFound => return ("mpeek: 找不到该账户\n", 1)
    @lib.ConfigError::Io(message) => return ("mpeek: \{message}\n", 1)
    @hotp.OtpError::InvalidBase32(_) =>
      return ("mpeek: 密钥不是合法 base32\n", 2)
    @hotp.OtpError::InvalidDigits(digits) =>
      return ("mpeek: 位数 \{digits} 不合法，支持 6~9\n", 2)
    @hotp.OtpError::InvalidPeriod(period) =>
      return ("mpeek: 周期 \{period} 秒不合法，支持 1~86400\n", 2)
    @hotp.OtpError::NegativeTime(time) =>
      return ("mpeek: 系统时间 \{time} 不合法\n", 2)
    _ => return ("mpeek: 未知错误\n", 1)
  }
  (text, 0)
}

///|
/// Carry out a parsed command.
async fn execute(
  command : Command,
  now_ms : Int64,
  store : @lib.FileStore,
) -> String {
  match command {
    Help => USAGE
    Version => "mpeek \{VERSION}\n"
    List(flags) => {
      let accounts = load(store)
      if flags.json {
        @lib.render_json(accounts, now_ms) + "\n"
      } else {
        @lib.render_list(accounts, hint=HINT)
      }
    }
    Show(flags, name) => {
      let accounts = load(store)
      match name {
        None =>
          if flags.json {
            @lib.render_json(accounts, now_ms) + "\n"
          } else {
            @lib.render_table(accounts, now_ms, hint=HINT)
          }
        Some(wanted) => {
          let account = match @lib.find_account(accounts, wanted) {
            Some(account) => account
            None => raise Runtime("mpeek: 没有名为 \{wanted} 的账户")
          }
          if flags.json {
            @lib.render_json([account], now_ms, array=false) + "\n"
          } else {
            // The spec asks for the bare code and one newline, `-q` or not:
            // the quiet flag only changes the multi-account views.
            @lib.account_code(account, now_ms) + "\n"
          }
        }
      }
    }
    Add(flags, name, secret) => {
      let account = @lib.Account::new(
        name,
        secret,
        issuer=flags.issuer,
        digits=flags.digits,
        period=flags.period,
        algorithm=flags.algorithm,
      )
      // Compute once before writing: a bad secret or an out-of-range period
      // must not leave a half-valid entry in the file.
      ignore(@lib.account_code(account, now_ms))
      @lib.add_account(store, config_path(), account)
      "已录入 \{name}（\{@lib.algorithm_label(flags.algorithm)}，\{flags.digits} 位，\{flags.period} 秒）\n"
    }
    Remove(name) => {
      @lib.remove_account(store, config_path(), name) catch {
        @lib.ConfigError::NotFound =>
          raise Runtime("mpeek: 没有名为 \{name} 的账户")
        error => raise error
      }
      "已删除 \{name}\n"
    }
  }
}

///|
/// Accounts on disk, with a missing config treated as "none yet".
async fn load(store : @lib.FileStore) -> Array[@lib.Account] {
  @lib.load_accounts(store, config_path()) catch {
    @lib.ConfigError::NotFound => []
    error => raise error
  }
}

///|
/// Turn the argument list into a command.
fn parse_command(args : Array[String]) -> Command raise CliError {
  let mut flags : Flags = {
    quiet: false,
    json: false,
    issuer: "",
    digits: 6,
    period: 30,
    algorithm: @hotp.Sha1,
  }
  let positional : Array[String] = []
  let mut index = 0
  while index < args.length() {
    let arg = args[index]
    index = index + 1
    match arg {
      "-q" | "--quiet" => flags = { ..flags, quiet: true, }
      "-j" | "--json" => flags = { ..flags, json: true, }
      "-h" | "--help" => return Help
      "--version" => return Version
      "-a" | "--algorithm" => {
        let value = value_of(args, index, arg)
        index = index + 1
        let algorithm = @lib.parse_algorithm(value) catch {
          @lib.UnknownAlgorithm(text) =>
            raise Usage(
              "mpeek: 未知算法 '\{text}'，可选 sha1 / sha256 / sha512",
            )
          _ =>
            raise Usage(
              "mpeek: \{arg} 需要一个值，可选 sha1 / sha256 / sha512",
            )
        }
        flags = { ..flags, algorithm, }
      }
      "--digits" => {
        let value = value_of(args, index, arg)
        index = index + 1
        flags = { ..flags, digits: number(value, arg), }
      }
      "--period" => {
        let value = value_of(args, index, arg)
        index = index + 1
        flags = { ..flags, period: number(value, arg), }
      }
      "--issuer" => {
        let value = value_of(args, index, arg)
        index = index + 1
        flags = { ..flags, issuer: value, }
      }
      _ =>
        if arg.length() > 1 && arg.has_prefix("-") {
          raise Usage("mpeek: 未知选项 '\{arg}'，试试 mpeek help")
        } else {
          positional.push(arg)
        }
    }
  }
  if flags.quiet && flags.json {
    raise Usage("mpeek: -q 与 --json 不能同时使用")
  }
  match positional {
    [] => Show(flags, None)
    ["help"] => Help
    ["version"] => Version
    ["list" | "ls"] => List(flags)
    ["add", name, secret, .. rest] => {
      if rest.length() > 0 {
        raise Usage("mpeek: 用法 mpeek add <name> <secret>")
      }
      if !@lib.is_valid_secret(secret) {
        raise Usage("mpeek: 密钥不是合法 base32")
      }
      Add(flags, name, secret)
    }
    ["add", ..] => raise Usage("mpeek: 用法 mpeek add <name> <secret>")
    ["rm" | "remove", name, ..] => Remove(name)
    [name] => Show(flags, Some(name))
    _ => raise Usage("mpeek: 参数太多，试试 mpeek help")
  }
}

///|
/// The value following a flag.
fn value_of(
  args : Array[String],
  index : Int32,
  flag : String,
) -> String raise CliError {
  if index >= args.length() {
    raise Usage("mpeek: \{flag} 需要一个值")
  }
  args[index]
}

///|
/// A numeric flag value, rejected unless it is a plain decimal integer.
fn number(value : String, flag : String) -> Int32 raise CliError {
  @lib.parse_int(value) catch {
    _ => raise Usage("mpeek: \{flag} 需要整数，收到 '\{value}'")
  }
}

///|
/// Where the account file lives: `$MPEEK_CONFIG` first (the end-to-end tests use
/// it to stay away from the real one), then `$XDG_CONFIG_HOME/mpeek`, then
/// `%APPDATA%\mpeek` on Windows, and finally `~/.config/mpeek`.
///
/// Public only so the tests can assert the path they expect; nothing outside
/// this file has a reason to call it.
pub fn config_path() -> String {
  match @env.get_env_var("MPEEK_CONFIG") {
    Some(path) if path.length() > 0 => return path
    _ => ()
  }
  match @env.get_env_var("XDG_CONFIG_HOME") {
    Some(base) if base.length() > 0 => return base + "/mpeek/accounts.toml"
    _ => ()
  }
  // `APPDATA` is set on Windows and on nothing else worth caring about.
  match @env.get_env_var("APPDATA") {
    Some(base) if base.length() > 0 => return base + "\\mpeek\\accounts.toml"
    _ => ()
  }
  match @env.get_env_var("HOME") {
    Some(home) if home.length() > 0 => home + "/.config/mpeek/accounts.toml"
    _ => "accounts.toml"
  }
}
