// otpauth:// URIs, the format every authenticator app exports as a QR code.
//
// The package is a leaf: it depends on base32 (to validate secrets) and on hotp
// (to reuse `OtpConfig` / `OtpError`), and nothing above it. HOTP URIs are
// rejected on purpose, not silently treated as TOTP.

///|
/// Upper bound accepted for `period`, the same one `OtpConfig::validate` uses.
const MAX_PERIOD : Int32 = 86400

///|
/// Errors raised by the `otpauth://` layer.
///
/// Messages never contain the secret: at most its length, never the Base32 text
/// itself, so an error can be logged or shown in the terminal as-is.
pub(all) suberror OtpAuthError {
  /// The string does not start with `otpauth://`.
  NotOtpAuth
  /// The URI names a type other than `totp` (HOTP is not supported).
  UnsupportedType(String)
  /// The `totp/` label part is missing or malformed.
  InvalidLabel
  /// No `secret` parameter.
  MissingSecret
  /// The `secret` parameter is present but not Base32.
  InvalidSecret(Int32)
  /// `digits` is not one of 6 / 7 / 8 / 9.
  InvalidDigits(Int32)
  /// `period` is not in `1..=86400`.
  InvalidPeriod(Int32)
  /// `algorithm` is not SHA1 / SHA256 / SHA512, under any spelling.
  UnknownAlgorithm(String)
  /// A parameter appears twice; the URI is ambiguous.
  DuplicateParameter(String)
  /// The percent-encoding of a label or parameter is malformed.
  InvalidEncoding
}

///|
/// A parsed `otpauth://totp/...` URI.
///
/// `secret` is the Base32 text as written (padding and case preserved): callers
/// that already hold a Base32 string should not have to re-encode it, and
/// `base32.decode` accepts both forms.
pub(all) struct OtpAuthUri {
  issuer : String
  account_name : String
  secret : String
  config : @hotp.OtpConfig
}

///|
/// Everything after the scheme: `totp/GitHub:me?secret=...`.
///
/// The scheme check is case-insensitive because some generators spell it
/// `OTPAUTH://`, and the result is the raw slice of `text` so the caller keeps
/// byte positions for the percent-decoder.
fn strip_scheme(text : String) -> String? {
  let prefix = "otpauth://"
  if text.length() < prefix.length() {
    return None
  }
  let head = text[:prefix.length()].to_lower()
  if head != prefix {
    return None
  }
  Some(text[prefix.length():].to_owned())
}

///|
/// Split `text` at the first occurrence of `sep`, returning both halves.
fn split_once(text : String, sep : Char) -> (String, String) {
  for i, c in text {
    if c == sep {
      return (text[:i].to_owned(), text[i + 1:].to_owned())
    }
  }
  (text, "")
}

///|
/// Hex value of a percent-encoding digit.
fn hex_value(c : Char) -> Int32? {
  let code = c.to_int()
  if code >= '0'.to_int() && code <= '9'.to_int() {
    Some(code - '0'.to_int())
  } else if code >= 'a'.to_int() && code <= 'f'.to_int() {
    Some(code - 'a'.to_int() + 10)
  } else if code >= 'A'.to_int() && code <= 'F'.to_int() {
    Some(code - 'A'.to_int() + 10)
  } else {
    None
  }
}

///|
/// Decode `%XX` escapes and turn `+` into a space.
///
/// The one place in the library where text becomes bytes and back, kept to ASCII
/// on purpose: labels beyond ASCII arrive percent-encoded, so no UTF-8 decoder is
/// needed and the result is still valid UTF-8.
fn percent_decode(text : String) -> String raise OtpAuthError {
  let mut out : Bytes = b""
  let chars = text.to_array()
  let mut i = 0
  while i < chars.length() {
    let code = chars[i].to_uint().reinterpret_as_int()
    if code == 0x25 {
      if i + 2 >= chars.length() {
        raise InvalidEncoding
      }
      let high = match hex_value(chars[i + 1]) {
        Some(v) => v
        None => raise InvalidEncoding
      }
      let low = match hex_value(chars[i + 2]) {
        Some(v) => v
        None => raise InvalidEncoding
      }
      out = out + Bytes::from_array([((high * 16 + low) & 0xFF).to_byte()])
      i = i + 3
    } else if code == 0x2B {
      out = out + Bytes::from_array([b' '])
      i = i + 1
    } else {
      out = out + Bytes::from_array([(code & 0xFF).to_byte()])
      i = i + 1
    }
  }
  @utf8.decode(out) catch {
    _ => raise InvalidEncoding
  }
}

///|
/// Percent-encode everything outside the unreserved set (RFC 3986 section 2.3).
/// Also encodes `:` and `/`, because a label separator must not survive inside a
/// single label: otherwise `A:B:C` and `A%3AB:C` would be two spellings of the
/// same thing.
fn percent_encode(text : String) -> String {
  let digits = "0123456789ABCDEF"
  let mut out = ""
  for byte in @utf8.encode(text) {
    let code = byte.to_int()
    let unreserved = (code >= 'A'.to_int() && code <= 'Z'.to_int()) ||
      (code >= 'a'.to_int() && code <= 'z'.to_int()) ||
      (code >= '0'.to_int() && code <= '9'.to_int()) ||
      code == '-'.to_int() ||
      code == '.'.to_int() ||
      code == '_'.to_int() ||
      code == '~'.to_int()
    if unreserved {
      out = out + char_text(code.to_byte())
    } else {
      out = out +
        "%" +
        char_text(digits[(code >> 4) & 0x0F].to_byte()) +
        char_text(digits[code & 0x0F].to_byte())
    }
  }
  out
}

///|
/// One code point back to text, `Char::to_string` renders the code point number.
fn char_text(c : Byte) -> String {
  let buf = StringBuilder()
  buf.write_char(Int32::unsafe_to_char(c.to_int()))
  buf.to_string()
}

///|
/// Normalize an `algorithm` value: case, surrounding space, and the `SHA-1`
/// spelling all fold into the same name.
fn algorithm_of(value : String) -> @hotp.Algorithm? {
  let mut letters = ""
  for c in value[:].trim().to_lower() {
    if c != '-' && c != '_' {
      letters = letters + char_text(c.to_uint().reinterpret_as_int().to_byte())
    }
  }
  match letters {
    "sha1" => Some(@hotp.Sha1)
    "sha256" => Some(@hotp.Sha256)
    "sha512" => Some(@hotp.Sha512)
    _ => None
  }
}

///|
/// Parse a non-negative decimal parameter, `None` when it is not one.
fn parse_uint(text : String) -> Int32? {
  let trimmed = text[:].trim()
  if trimmed.length() == 0 {
    return None
  }
  let mut value : Int32 = 0
  for c in trimmed {
    let digit = c.to_int() - '0'.to_int()
    if digit < 0 || digit > 9 {
      return None
    }
    if value > 100_000 {
      return None
    }
    value = value * 10 + digit
  }
  Some(value)
}

///|
/// Look up a parameter, `None` when absent.
fn find_param(params : Array[(String, String)], key : String) -> String? {
  for pair in params {
    if pair.0 == key {
      return Some(pair.1)
    }
  }
  None
}

///|
/// Parse a query string into decoded key/value pairs.
///
/// An empty segment (`?a=1&&b=2`, or a trailing `&`) is skipped rather than
/// reported: generators emit those, and they carry no meaning.
fn parse_params(query : String) -> Array[(String, String)] raise OtpAuthError {
  let params : Array[(String, String)] = []
  for segment in query.split("&") {
    if segment.length() == 0 {
      continue
    }
    let (raw_key, raw_value) = split_once(segment.to_owned(), '=')
    let key = percent_decode(raw_key)
    let value = percent_decode(raw_value)
    if find_param(params, key) is Some(_) {
      raise DuplicateParameter(key)
    }
    params.push((key, value))
  }
  params
}

///|
/// Index of the first `:` that is not part of a `%XX` escape.
///
/// Percent escapes are three ASCII bytes, so stepping over them keeps the scan
/// byte-safe; only an unescaped colon separates issuer from account name.
fn unescaped_colon(label : String) -> Int32? {
  let mut i = 0
  while i < label.length() {
    if label[i] == '%' {
      i = i + 3
      continue
    }
    if label[i] == ':' {
      return Some(i)
    }
    i = i + 1
  }
  None
}

///|
/// Split an unescaped label (`GitHub:me`) into issuer and account name.
///
/// Only an unescaped `:` separates the two: `GitHub%3Ame` is an account name
/// that happens to contain a colon, with no issuer.
fn split_label(label : String) -> (String, String) {
  // Splitting before decoding matters: decoding first would turn `%3A` into a
  // separator, and `a%3Ab` means an account name containing a colon.
  match unescaped_colon(label) {
    Some(i) =>
      (label[:i][:].trim().to_owned(), label[i + 1:][:].trim().to_owned())
    None => ("", label[:].trim().to_owned())
  }
}

///|
/// Parse an `otpauth://totp/...` URI.
///
/// Decisions, all of them the ones `docs/totp-design.md` froze:
///
/// - **Type**: only `totp`. Anything else, including `hotp`, raises
///   `UnsupportedType` — a counter-based URI needs a counter this library never
///   reads, and treating it as TOTP would hand out codes that never match.
/// - **Issuer**: the query `issuer=` wins over the one in the label. The label
///   is what a user typed into a form, the query is what the generator wrote
///   deliberately; when they disagree the query is the newer, more specific
///   intent. `issuer` therefore reports the winner, not the conflict.
/// - **Secret**: required, validated with `base32.decode` (which tolerates
///   missing padding), and kept as written. The error reports its length, never
///   the text.
/// - **Defaults**: `digits` 6, `period` 30, `algorithm` SHA-1 (RFC 6238).
/// - **Spelling**: parameter names are case-sensitive (RFC 3986), values for
///   `algorithm` are not; `SHA-1`, `sha1` and `sha_1` all mean SHA-1.
///
/// ```text
/// let uri = parse("otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXP")
/// uri.issuer == "GitHub"
/// uri.account_name == "me"
/// uri.secret == "JBSWY3DPEHPK3PXP"
/// uri.config.digits == 6
/// ```
pub fn parse(text : String) -> OtpAuthUri raise OtpAuthError {
  let rest = match strip_scheme(text[:].trim().to_owned()) {
    Some(rest) => rest
    None => raise NotOtpAuth
  }
  // Authority is empty for this scheme, so the type starts right away and the
  // query begins at the first `?`. A `#fragment` is not part of the standard and
  // is ignored.
  let (head, fragment) = split_once(rest, '#')
  let (path_and_type, query) = split_once(head, '?')
  let _ = fragment
  let (type_name, raw_label) = split_once(path_and_type, '/')
  if type_name != "totp" {
    raise UnsupportedType(type_name)
  }
  if raw_label.length() == 0 {
    raise InvalidLabel
  }
  let has_separator = unescaped_colon(raw_label) is Some(_)
  let (raw_issuer, raw_account) = split_label(raw_label)
  let label_issuer = percent_decode(raw_issuer)
  let account_name = percent_decode(raw_account)
  // The account name is mandatory; the issuer is not. A colon with an empty
  // side (`GitHub:` or `:me`) is a typo, while `me` alone is the legal form.
  if account_name.length() == 0 || (has_separator && label_issuer.length() == 0) {
    raise InvalidLabel
  }
  let params = parse_params(query)
  let raw_secret = match find_param(params, "secret") {
    Some(secret) => secret
    None => raise MissingSecret
  }
  let secret = raw_secret[:].trim().to_owned()
  if secret.length() == 0 {
    raise MissingSecret
  }
  match @base32.decode(secret) {
    Ok(_) => ()
    Err(_) => raise InvalidSecret(secret.length())
  }
  let digits = match find_param(params, "digits") {
    Some(raw) =>
      match parse_uint(raw) {
        Some(value) => value
        None => raise InvalidDigits(-1)
      }
    None => 6
  }
  if digits < @hotp.MIN_DIGITS || digits > @hotp.MAX_DIGITS {
    raise InvalidDigits(digits)
  }
  let period = match find_param(params, "period") {
    Some(raw) =>
      match parse_uint(raw) {
        Some(value) => value
        None => raise InvalidPeriod(-1)
      }
    None => 30
  }
  if period < 1 || period > MAX_PERIOD {
    raise InvalidPeriod(period)
  }
  let algorithm = match find_param(params, "algorithm") {
    Some(raw) =>
      match algorithm_of(raw) {
        Some(algorithm) => algorithm
        None => raise UnknownAlgorithm(raw)
      }
    None => @hotp.Sha1
  }
  let issuer = match find_param(params, "issuer") {
    Some(query_issuer) => query_issuer[:].trim().to_owned()
    None => label_issuer
  }
  { issuer, account_name, secret, config: { digits, period, algorithm, }, }
}

///|
/// Render a URI as the canonical `otpauth://totp/...` string.
///
/// The inverse of `parse` for everything it returns: label `issuer:name` with
/// both halves percent-encoded, `secret` unpadded and uppercase, and `digits` /
/// `period` / `algorithm` written out always rather than left to the defaults,
/// so a shared URI cannot silently pick up another app's default.
///
/// ```text
/// to_string({ issuer: "GitHub", account_name: "me", secret: "JBSWY3DPEHPK3PXP",
///             config: OtpConfig::default() })
///   == "otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30"
/// ```
pub fn to_string(uri : OtpAuthUri) -> String {
  let label = if uri.issuer.length() > 0 {
    percent_encode(uri.issuer) + ":" + percent_encode(uri.account_name)
  } else {
    percent_encode(uri.account_name)
  }
  let secret = match @base32.decode(uri.secret) {
    Ok(bytes) => @base32.encode_with_padding(bytes)
    // Only reachable when the struct was built by hand with a bad secret;
    // re-encoding an already-invalid value would be worse than passing it on.
    Err(_) => uri.secret[:].trim().to_owned()
  }
  let mut out = "otpauth://totp/" + label + "?secret=" + percent_encode(secret)
  if uri.issuer.length() > 0 {
    out = out + "&issuer=" + percent_encode(uri.issuer)
  }
  out = out +
    "&algorithm=" +
    algorithm_label(uri.config.algorithm) +
    "&digits=" +
    uri.config.digits.to_string() +
    "&period=" +
    uri.config.period.to_string()
  out
}

///|
/// The uppercase algorithm name used in URIs, `SHA1` / `SHA256` / `SHA512`.
pub fn algorithm_label(algorithm : @hotp.Algorithm) -> String {
  match algorithm {
    @hotp.Sha1 => "SHA1"
    @hotp.Sha256 => "SHA256"
    @hotp.Sha512 => "SHA512"
  }
}
