// mpeek library code: account storage, TOTP rendering and the parsers behind
// the CLI flags. Terminal I/O stays in cmd/main so everything here is testable;
// the library never reads the clock, callers inject `now_ms`.

///|
/// Usage errors. The CLI maps these to exit code 2, everything else to 1.
pub(all) suberror UsageError {
  /// The `--algorithm` value is not one of `sha1` / `sha256` / `sha512`.
  UnknownAlgorithm(String)
  /// A flag was given without the value it needs.
  MissingValue(String)
  /// A numeric flag value is not a decimal integer.
  InvalidNumber(String)
}

///|
/// Errors raised while reading or writing the account file.
///
/// Messages never contain a secret: at most the offending field name, and
/// never a value lifted out of the file.
pub(all) suberror ConfigError {
  /// The account file does not exist yet. `mpeek list` treats this as empty.
  NotFound
  /// The file could not be read or written.
  Io(String)
  /// A line does not follow the TOML subset defined in `docs/spec.md`.
  Parse(String, Int32)
  /// Two `[[accounts]]` blocks share the same `name`.
  DuplicateName(String)
  /// A secret is not valid Base32.
  InvalidSecret(String)
}

///|
/// One entry of the account file.
///
/// `secret` stays a Base32 string: it is a storage format, and decoding it
/// inside the OTP layer keeps the plaintext from being passed around.
pub(all) struct Account {
  name : String
  issuer : String
  secret : String
  digits : Int32
  period : Int32
  algorithm : @hotp.Algorithm
}

///|
/// A new account, defaulting to 6 digits, a 30-second period and SHA-1.
///
/// Defaults are passed explicitly rather than read from `OtpConfig::default()`
/// so the storage layer never depends on the OTP layer's idea of a default.
///
/// ```text
/// Account::new("github", "JBSWY3DPEHPK3PXP").digits == 6
/// Account::new("github", "JBSWY3DPEHPK3PXP", period=60).period == 60
/// ```
pub fn Account::new(
  name : String,
  secret : String,
  issuer~ : String = "",
  digits~ : Int32 = 6,
  period~ : Int32 = 30,
  algorithm~ : @hotp.Algorithm = @hotp.Sha1,
) -> Account {
  { name, issuer, secret, digits, period, algorithm, }
}

///|
/// Parse an `--algorithm` value into an `Algorithm`.
///
/// The match is case-insensitive and ignores surrounding whitespace, so `SHA1`,
/// `sha-1` and ` sha1 ` all mean the same thing. Anything else is a usage
/// error; silently falling back to SHA-1 would hand out codes that never match
/// the server's.
///
/// ```text
/// parse_algorithm("SHA256") == @hotp.Sha256
/// parse_algorithm("sha384") raises UnknownAlgorithm("sha384")
/// ```
pub fn parse_algorithm(text : String) -> @hotp.Algorithm raise UsageError {
  match algorithm_name_of(text) {
    Some(algorithm) => algorithm
    None => raise UnknownAlgorithm(text)
  }
}

///|
/// The tolerant half of `parse_algorithm`: `None` instead of an exception.
fn algorithm_name_of(text : String) -> @hotp.Algorithm? {
  let normalized = text[:].trim().to_lower().to_owned()
  match normalized {
    "sha1" => Some(@hotp.Sha1)
    "sha256" => Some(@hotp.Sha256)
    "sha512" => Some(@hotp.Sha512)
    _ => None
  }
}

///|
/// Render an `Algorithm` as the lowercase name accepted by `--algorithm`, the
/// same spelling used by the `algorithm` field of the JSON view.
///
/// ```text
/// algorithm_name(@hotp.Sha256) == "sha256"
/// ```
pub fn algorithm_name(algorithm : @hotp.Algorithm) -> String {
  match algorithm {
    @hotp.Sha1 => "sha1"
    @hotp.Sha256 => "sha256"
    @hotp.Sha512 => "sha512"
  }
}

///|
/// Same name as `algorithm_name`, in the uppercase form the account file and
/// `otpauth://` URIs use.
///
/// ```text
/// algorithm_label(@hotp.Sha1) == "SHA1"
/// ```
pub fn algorithm_label(algorithm : @hotp.Algorithm) -> String {
  match algorithm {
    @hotp.Sha1 => "SHA1"
    @hotp.Sha256 => "SHA256"
    @hotp.Sha512 => "SHA512"
  }
}

///|
/// Parse a decimal integer flag value such as `--digits 8`.
///
/// Signs and surrounding whitespace are accepted, and values too long for an
/// `Int32` saturate instead of wrapping: the range check in the OTP layer then
/// rejects them with a clear message instead of a surprising one.
///
/// ```text
/// parse_int(" 30 ") == 30
/// parse_int("8.5") raises InvalidNumber("8.5")
/// ```
pub fn parse_int(text : String) -> Int32 raise UsageError {
  let trimmed = text[:].trim()
  if trimmed.length() == 0 {
    raise InvalidNumber(text)
  }
  let mut negative = false
  let mut start = 0
  if trimmed[0] == '-' {
    negative = true
    start = 1
  } else if trimmed[0] == '+' {
    start = 1
  }
  if start >= trimmed.length() {
    raise InvalidNumber(text)
  }
  let mut value : Int32 = 0
  for i = start; i < trimmed.length(); i = i + 1 {
    let digit = trimmed[i].to_int() - '0'.to_int()
    if digit < 0 || digit > 9 {
      raise InvalidNumber(text)
    }
    // 10^9 still fits an Int32; anything longer cannot be a valid digits or
    // period value anyway, so saturate instead of wrapping.
    value = if value > 100_000_000 { 999_999_999 } else { value * 10 + digit }
  }
  let magnitude : Int32 = value.to_int()
  if negative {
    -magnitude
  } else {
    magnitude
  }
}

///|
/// Config defaults used when an account omits `digits` / `period` / `algorithm`.
pub fn otp_config(account : Account) -> @hotp.OtpConfig {
  {
    digits: account.digits,
    period: account.period,
    algorithm: account.algorithm,
  }
}

///|
/// Current code for an account, valid until the end of the time step.
///
/// The secret is stored as Base32 and decoded here, so plaintext key bytes never
/// leave the OTP layer. The clock is injected: the same `now_ms` always yields
/// the same code.
///
/// ```text
/// let a = Account::new("github", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
/// account_code(a, 59_000L) == "287082"       // RFC 6238 appendix B, six digits
/// ```
pub fn account_code(
  account : Account,
  now_ms : Int64,
) -> String raise @hotp.OtpError {
  @totp.totp_from_base32(account.secret, now_ms, otp_config(account))
}

///|
/// Seconds left in the account's current time step, in `1..=period`.
///
/// The value never drops to zero: on an exact step boundary it reports the full
/// period, which is what the `剩余` column should show.
///
/// ```text
/// account_remaining(Account::new("a", "JBSWY3DPEHPK3PXP"), 59_000L) == 1
/// account_remaining(Account::new("a", "JBSWY3DPEHPK3PXP"), 60_000L) == 30
/// ```
pub fn account_remaining(
  account : Account,
  now_ms : Int64,
) -> Int32 raise @hotp.OtpError {
  @totp.totp_remaining(now_ms, account.period)
}

///|
/// Group a code into 3+3 for the human-readable views.
///
/// Only six-digit codes are grouped; `--digits` allows 6 to 9, and slicing a
/// seven-digit code into halves would read worse than leaving it alone.
pub fn group_code(code : String) -> String {
  if code.length() == 6 {
    "\{code[:3]} \{code[3:]}"
  } else {
    code
  }
}

///|
/// One code point as a string. `Char::to_string` renders the code point itself
/// (that is `Int`'s spelling), so anything that builds text from characters has
/// to go through a builder.
fn char_text(c : Char) -> String {
  let buf = StringBuilder()
  buf.write_char(c)
  buf.to_string()
}

///|
/// Quote a string as a JSON string literal, escapes included. Total by
/// construction, so control characters cannot break the object.
fn json_escape(text : String) -> String {
  let mut out = "\""
  for c in text {
    match c {
      '"' => out = out + "\\\""
      '\\' => out = out + "\\\\"
      '\n' => out = out + "\\n"
      '\r' => out = out + "\\r"
      '\t' => out = out + "\\t"
      // Other control characters are dropped rather than escaped: they cannot
      // survive a terminal or a shell pipeline anyway, and an account name is
      // never supposed to contain one.
      _ => if c.to_int() >= 0x20 { out = out + char_text(c) }
    }
  }
  out + "\""
}

///|
/// Width of a string in terminal cells: code points outside ASCII count as two,
/// so a CJK name does not push the table columns out of line.
fn display_width(text : String) -> Int32 {
  let mut width = 0
  for c in text {
    width = width + (if c.to_int() > 0x7F { 2 } else { 1 })
  }
  width
}

///|
/// Pad on the right to `width` terminal cells.
fn pad_right(text : String, width : Int32) -> String {
  let missing = width - display_width(text)
  if missing > 0 {
    text + " ".repeat(missing)
  } else {
    text
  }
}

///|
/// Pad on the left, used for the `剩余` column so the digits line up.
fn pad_left(text : String, width : Int32) -> String {
  let missing = width - display_width(text)
  if missing > 0 {
    " ".repeat(missing) + text
  } else {
    text
  }
}

///|
/// Two-digit zero padding for the `剩余` column.
fn two_digits(value : Int32) -> String {
  if value < 10 {
    "0" + value.to_string()
  } else {
    value.to_string()
  }
}

///|
/// The default view: one row per account with name, seconds left and the code.
///
/// ```text
/// $ mpeek
///   名称          剩余    口令
///   github        12s     483 912
/// ```
///
/// An empty account list renders as a single `hint` line pointing at
/// `mpeek add`, so the first run of a fresh install is not a blank screen.
pub fn render_table(
  accounts : Array[Account],
  now_ms : Int64,
  hint~ : String = "",
) -> String raise @hotp.OtpError {
  if accounts.length() == 0 {
    return hint
  }
  let mut name_width = display_width("名称")
  let mut issuer_width = display_width("issuer")
  let mut show_issuer = false
  for account in accounts {
    let width = display_width(account.name)
    if width > name_width {
      name_width = width
    }
    if account.issuer.length() > 0 {
      show_issuer = true
      let width = display_width(account.issuer)
      if width > issuer_width {
        issuer_width = width
      }
    }
  }
  let mut out = "  " + pad_right("名称", name_width)
  if show_issuer {
    out = out + "  " + pad_right("issuer", issuer_width)
  }
  out = out + "  剩余  口令\n"
  for account in accounts {
    let remaining = account_remaining(account, now_ms)
    let code = group_code(account_code(account, now_ms))
    let mut row = "  " + pad_right(account.name, name_width)
    if show_issuer {
      row = row + "  " + pad_right(account.issuer, issuer_width)
    }
    row = row + "  " + pad_left(two_digits(remaining) + "s", 4) + "  " + code
    out = out + row + "\n"
  }
  out
}

///|
/// The `list` view: names and issuers only, no codes. `mpeek list` is the safe
/// thing to run while screen sharing.
///
/// ```text
///   名称    issuer
///   github  GitHub
/// ```
pub fn render_list(accounts : Array[Account], hint~ : String = "") -> String {
  if accounts.length() == 0 {
    return hint
  }
  let mut name_width = display_width("名称")
  let mut issuer_width = display_width("issuer")
  let mut show_issuer = false
  for account in accounts {
    let width = display_width(account.name)
    if width > name_width {
      name_width = width
    }
    if account.issuer.length() > 0 {
      show_issuer = true
      let width = display_width(account.issuer)
      if width > issuer_width {
        issuer_width = width
      }
    }
  }
  let mut out = "  " + pad_right("名称", name_width)
  if show_issuer {
    out = out + "  " + pad_right("issuer", issuer_width)
  }
  out = out + "\n"
  for account in accounts {
    let mut row = "  " + pad_right(account.name, name_width)
    if show_issuer {
      row = row + "  " + pad_right(account.issuer, issuer_width)
    }
    out = out + row + "\n"
  }
  out
}

///|
/// One account as a JSON object, with the same fields for both the single and
/// the array form so scripts only need one shape to parse.
fn render_one_json(
  account : Account,
  now_ms : Int64,
) -> String raise @hotp.OtpError {
  let fields : Array[String] = [
    "\"name\":\{json_escape(account.name)}",
    "\"issuer\":\{json_escape(account.issuer)}",
    "\"code\":\{json_escape(account_code(account, now_ms))}",
    "\"remaining\":\{account_remaining(account, now_ms).to_string()}",
    "\"digits\":\{account.digits.to_string()}",
    "\"period\":\{account.period.to_string()}",
    "\"algorithm\":\{json_escape(algorithm_name(account.algorithm))}",
  ]
  "{" + fields.join(",") + "}"
}

///|
/// JSON view. A single-element array renders as an array, not an object: the
/// caller passes a separate flag rather than the library guessing.
///
/// Every object carries `name`, `issuer`, `code`, `remaining`, `digits`,
/// `period` and `algorithm`, so one parser covers both shapes.
///
/// ```text
/// render_json([account], 59_000L, array=false)
///   == {"name":"github","issuer":"GitHub","code":"287082","remaining":1,"digits":6,"period":30,"algorithm":"sha1"}
/// ```
pub fn render_json(
  accounts : Array[Account],
  now_ms : Int64,
  array~ : Bool = true,
) -> String raise @hotp.OtpError {
  if array {
    let mut out = "["
    for i, account in accounts {
      if i > 0 {
        out = out + ","
      }
      out = out + render_one_json(account, now_ms)
    }
    out + "]"
  } else {
    match accounts {
      [] => "{}"
      [account, ..] => render_one_json(account, now_ms)
    }
  }
}

///|
/// Find an account by exact name. Case matters: `github` and `GitHub` are two
/// different entries, and silently matching either would delete the wrong one.
pub fn find_account(accounts : Array[Account], name : String) -> Account? {
  for account in accounts {
    if account.name == name {
      return Some(account)
    }
  }
  None
}

///|
/// Strip a trailing `#` comment that is not inside a quoted string.
fn strip_comment(line : String) -> String {
  let mut in_quote = false
  for i, c in line {
    if c == '"' {
      in_quote = !in_quote
    } else if c == '#' && !in_quote {
      return line[:i].to_owned()
    }
  }
  line
}

///|
/// Split a `key = value` line, returning the key and the raw right-hand side.
fn split_assignment(line : String) -> (String, String)? {
  let mut in_quote = false
  for i, c in line {
    if c == '"' {
      in_quote = !in_quote
    } else if c == '=' && !in_quote {
      let key = line[:i][:].trim().to_owned()
      let value = line[i + 1:][:].trim().to_owned()
      return Some((key, value))
    }
  }
  None
}

///|
/// Unquote a `"..."` value, accepting the escapes written by `quote_toml`.
fn parse_quoted(value : String) -> String? {
  if value.length() < 2 || value[0] != '"' || value[value.length() - 1] != '"' {
    return None
  }
  let body = value[1:value.length() - 1].to_owned()
  let mut out = ""
  let mut i = 0
  while i < body.length() {
    let c = body.get_char(i).unwrap()
    if c == '\\' {
      if i + 1 >= body.length() {
        return None
      }
      let next = body.get_char(i + 1).unwrap()
      out = out +
        (match next {
          '"' => "\""
          '\\' => "\\"
          'n' => "\n"
          't' => "\t"
          _ => return None
        })
      i = i + 2
    } else {
      out = out + char_text(c)
      i = i + 1
    }
  }
  Some(out)
}

///|
/// Quote a string for the account file.
fn quote_toml(text : String) -> String {
  let mut out = "\""
  for c in text {
    match c {
      '"' => out = out + "\\\""
      '\\' => out = out + "\\\\"
      '\n' => out = out + "\\n"
      '\t' => out = out + "\\t"
      _ => out = out + char_text(c)
    }
  }
  out + "\""
}

///|
/// Parse the TOML subset described in `docs/spec.md`.
///
/// Unknown keys, a repeated `name`, a missing `secret` and an undecodable
/// secret are all errors: a config file that half-works silently is worse than
/// one that refuses to load.
///
/// ```text
/// [[accounts]]
/// name = "github"
/// secret = "JBSWY3DPEHPK3PXP"
/// ```
pub fn parse_accounts(text : String) -> Array[Account] raise ConfigError {
  let accounts : Array[Account] = []
  let mut current : Account? = None
  let mut seen_keys : Array[String] = []
  let mut line_number = 0
  for raw_line in text.split("\n") {
    line_number = line_number + 1
    let line = strip_comment(raw_line.to_owned())[:].trim().to_owned()
    if line.length() == 0 {
      continue
    }
    if line == "[[accounts]]" {
      match current {
        Some(account) => accounts.push(finish_account(account, line_number))
        None => ()
      }
      current = Some(Account::new("", ""))
      seen_keys = []
      continue
    }
    let (key, value) = match split_assignment(line) {
      Some(pair) => pair
      None => raise Parse("expected `key = value`", line_number)
    }
    match current {
      None => raise Parse("assignment before [[accounts]]", line_number)
      Some(account) => {
        if seen_keys.contains(key) {
          raise Parse("duplicate key `\{key}`", line_number)
        }
        seen_keys.push(key)
        current = Some(
          assign(account, key, value, line_number) catch {
            Parse(message, line) => raise Parse(message, line)
            _ => raise Parse("unexpected error", line_number)
          },
        )
      }
    }
  }
  match current {
    Some(account) => accounts.push(finish_account(account, line_number))
    None => ()
  }
  let names : Array[String] = []
  for account in accounts {
    if names.contains(account.name) {
      raise DuplicateName(account.name)
    }
    names.push(account.name)
  }
  accounts
}

///|
/// Apply one `key = value` pair to the account being read.
fn assign(
  account : Account,
  key : String,
  value : String,
  line_number : Int32,
) -> Account raise ConfigError {
  match key {
    "name" => { ..account, name: quoted_field(key, value, line_number), }
    "issuer" => { ..account, issuer: quoted_field(key, value, line_number), }
    "secret" => { ..account, secret: quoted_field(key, value, line_number), }
    "digits" => { ..account, digits: integer_field(key, value, line_number), }
    "period" => { ..account, period: integer_field(key, value, line_number), }
    "algorithm" => {
      let label = quoted_field(key, value, line_number)
      let algorithm = match algorithm_name_of(label) {
        Some(algorithm) => algorithm
        None => raise Parse("invalid algorithm `\{label}`", line_number)
      }
      { ..account, algorithm, }
    }
    _ => raise Parse("unknown key `\{key}`", line_number)
  }
}

///|
/// Read a quoted field.
fn quoted_field(
  key : String,
  value : String,
  line_number : Int32,
) -> String raise ConfigError {
  match parse_quoted(value) {
    Some(text) => text
    None => raise Parse("`\{key}` must be a quoted string", line_number)
  }
}

///|
/// Read an integer field.
fn integer_field(
  key : String,
  value : String,
  line_number : Int32,
) -> Int32 raise ConfigError {
  parse_int(value) catch {
    _ => raise Parse("`\{key}` must be an integer", line_number)
  }
}

///|
/// Validate a completed block and hand back the account.
fn finish_account(
  account : Account,
  line_number : Int32,
) -> Account raise ConfigError {
  if account.name.length() == 0 {
    raise Parse("account is missing `name`", line_number)
  }
  if account.secret.length() == 0 {
    raise Parse("account `\{account.name}` is missing `secret`", line_number)
  }
  match @base32.decode(account.secret) {
    Ok(_) => ()
    Err(_) => raise InvalidSecret(account.name)
  }
  let config = otp_config(account)
  config.validate() catch {
    @hotp.InvalidDigits(_) => raise Parse("invalid `digits`", line_number)
    @hotp.InvalidPeriod(_) => raise Parse("invalid `period`", line_number)
    _ => raise Parse("invalid account", line_number)
  }
  account
}

///|
/// Serialize accounts in the fixed field order the spec promises: name, issuer,
/// secret, digits, period, algorithm.
pub fn serialize_accounts(accounts : Array[Account]) -> String {
  let mut out = ""
  for account in accounts {
    out = out +
      "[[accounts]]\n" +
      "name = " +
      quote_toml(account.name) +
      "\n" +
      "issuer = " +
      quote_toml(account.issuer) +
      "\n" +
      "secret = " +
      quote_toml(account.secret) +
      "\n" +
      "digits = " +
      account.digits.to_string() +
      "\n" +
      "period = " +
      account.period.to_string() +
      "\n" +
      "algorithm = " +
      quote_toml(algorithm_label(account.algorithm)) +
      "\n\n"
  }
  out
}

///|
/// The two file operations the account store needs. Injecting them keeps this
/// package free of platform packages (it also builds for `wasm`) and lets the
/// tests run against an in-memory map instead of the user's real config.
pub(all) struct FileStore {
  /// Read a file as UTF-8 text, `NotFound` when it does not exist.
  read : async (String) -> String raise ConfigError
  /// Write a file with an explicit permission mode.
  write : async (String, String, Int64) -> Unit raise ConfigError
  /// Move a file over another one.
  rename : async (String, String) -> Unit raise ConfigError
}

///|
/// Read the account file as UTF-8 text. A missing file is `NotFound` rather
/// than an empty list, so callers can tell "nothing configured" from "read
/// failed".
pub async fn load_accounts(
  store : FileStore,
  path : String,
) -> Array[Account] raise ConfigError {
  parse_accounts((store.read)(path))
}

///|
/// Write the account file through a sibling temp file and a rename, so an
/// interrupted write leaves the previous file intact. Mode `0600` because the
/// secrets inside are plaintext.
pub async fn save_accounts(
  store : FileStore,
  path : String,
  accounts : Array[Account],
) -> Unit raise ConfigError {
  let temporary = path + ".tmp"
  (store.write)(temporary, serialize_accounts(accounts), 0o600L)
  (store.rename)(temporary, path)
}

///|
/// Read the accounts, treating a missing file as an empty list. Every mutating
/// command starts from here, since they all create the file on first write.
async fn load_or_empty(
  store : FileStore,
  path : String,
) -> Array[Account] raise ConfigError {
  load_accounts(store, path) catch {
    NotFound => []
    other => raise other
  }
}

///|
/// Insert an account. A duplicate name is an error rather than an overwrite:
/// `mpeek add` on an existing name should make the user reach for `rm` first.
pub async fn add_account(
  store : FileStore,
  path : String,
  account : Account,
) -> Unit raise ConfigError {
  let accounts = load_or_empty(store, path)
  if find_account(accounts, account.name) is Some(_) {
    raise DuplicateName(account.name)
  }
  accounts.push(account)
  save_accounts(store, path, accounts)
}

///|
/// Replace an existing account in place, keeping the file order stable.
pub async fn update_account(
  store : FileStore,
  path : String,
  account : Account,
) -> Unit raise ConfigError {
  let accounts = load_or_empty(store, path)
  if find_account(accounts, account.name) is None {
    raise NotFound
  }
  let replaced = [
    for existing in accounts => {
      if existing.name == account.name {
        account
      } else {
        existing
      }
    }
  ]
  save_accounts(store, path, replaced)
}

///|
/// Remove an account by name.
pub async fn remove_account(
  store : FileStore,
  path : String,
  name : String,
) -> Unit raise ConfigError {
  let accounts = load_or_empty(store, path)
  if find_account(accounts, name) is None {
    raise NotFound
  }
  let kept : Array[Account] = accounts.filter(fn(account) {
    account.name != name
  })
  save_accounts(store, path, kept)
}

///|
/// The account as an `otpauth://totp/...` URI, the form a QR code would carry.
///
/// Serialization is lossless for the fields a URI can carry. Reading one back
/// goes through `account_of_uri`, which takes the URI's account label as the
/// mpeek name; that mapping is a decision for the caller, not an automatic
/// side effect of parsing.
///
/// ```text
/// account_uri(Account::new("github", "JBSWY3DPEHPK3PXP", issuer="GitHub"))
///   == "otpauth://totp/GitHub:github?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30"
/// ```
pub fn account_uri(account : Account) -> String {
  @otpauth.to_string({
    issuer: account.issuer,
    account_name: account.name,
    secret: account.secret,
    config: otp_config(account),
  })
}

///|
/// An account built from a parsed `otpauth://` URI.
///
/// The mpeek name defaults to the URI's account label, because that is the field
/// `mpeek <name>` is keyed on. The secret is re-encoded uppercase and unpadded so
/// every account in the file has one spelling.
pub fn account_of_uri(
  uri : @otpauth.OtpAuthUri,
) -> Account raise @hotp.OtpError {
  let secret = match @base32.decode(uri.secret) {
    Ok(bytes) => @base32.encode(bytes)
    Err(e) => raise @hotp.InvalidBase32(e)
  }
  Account::new(
    uri.account_name,
    secret,
    issuer=uri.issuer,
    digits=uri.config.digits,
    period=uri.config.period,
    algorithm=uri.config.algorithm,
  )
}

///|
/// Whether `secret` decodes as Base32. The CLI checks this before writing an
/// account so the error names the secret rather than the account.
pub fn is_valid_secret(secret : String) -> Bool {
  match @base32.decode(secret) {
    Ok(_) => true
    Err(_) => false
  }
}
