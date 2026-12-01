///|
/// Everything this milestone owes the CLI: `--algorithm` for a one-shot code.
/// Account storage and the list view come in a later milestone.
///
/// Usage errors exit with `2` and a message on stdout; the spec's `1` is for
/// runtime failures, which this reduced command does not have yet.
fn main {
  let args = @env.args()
  let mut index = 1
  let mut algorithm = @hotp.Sha1
  let mut secret : String? = None
  while index < args.length() {
    let arg = args[index]
    index = index + 1
    if arg == "--algorithm" || arg == "-a" {
      if index >= args.length() {
        println("mpeek: --algorithm needs a value")
        @env.exit(2)
      }
      let value = args[index]
      index = index + 1
      algorithm = @lib.parse_algorithm(value) catch {
        @lib.UnknownAlgorithm(v) => {
          println(
            "mpeek: unknown algorithm '\{v}', expected sha1 / sha256 / sha512",
          )
          @env.exit(2)
        }
        @lib.MissingValue(name) => {
          println("mpeek: \{name} needs a value")
          @env.exit(2)
        }
      }
    } else if arg.has_prefix("-") {
      println("mpeek: unknown option '\{arg}'")
      @env.exit(2)
    } else {
      secret = Some(arg)
    }
  }
  match secret {
    None => {
      println("mpeek: missing secret")
      @env.exit(2)
    }
    Some(b32) => {
      let config : @hotp.OtpConfig = { digits: 6, period: 30, algorithm, }
      // Wall-clock reads belong to the executable; the library only ever sees
      // an injected `now_ms`.
      let now_ms = @env.now().reinterpret_as_int64() & 0x7FFFFFFFFFFFFFFFL
      let code = @totp.totp_from_base32(b32, now_ms, config) catch {
        @hotp.InvalidBase32(_) => {
          println("mpeek: invalid base32 secret")
          @env.exit(2)
        }
        @hotp.InvalidDigits(d) => {
          println("mpeek: invalid digits \{d}")
          @env.exit(2)
        }
        @hotp.InvalidPeriod(p) => {
          println("mpeek: invalid period \{p}")
          @env.exit(2)
        }
        @hotp.NegativeTime(t) => {
          println("mpeek: invalid time \{t}")
          @env.exit(2)
        }
      }
      println(code)
    }
  }
}
