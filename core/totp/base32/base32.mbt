///|
/// RFC 4648 Base32 alphabet, shared by the encoder and the decoder.
let alphabet : String = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

///|
/// Errors raised while decoding a Base32 string.
///
/// Messages never carry the secret itself, only the offending character and its
/// position, so they are safe to surface in logs or CLI output.
pub(all) suberror Base32Error {
  InvalidChar(Char, Int32)
  InvalidLength(Int32)
}

///|
fn is_space(c : Int32) -> Bool {
  c == 0x20 || c == 0x09 || c == 0x0D || c == 0x0A
}

///|
/// Value of a Base32 alphabet character, case-insensitive.
fn decode_value(code : Int32) -> Int32? {
  if code >= 65 && code <= 90 {
    Some(code - 65)
  } else if code >= 97 && code <= 122 {
    Some(code - 97)
  } else if code >= 50 && code <= 55 {
    Some(code - 24)
  } else {
    None
  }
}

///|
/// Encode bytes as uppercase Base32 without padding, the form used by
/// `otpauth://` secrets.
///
/// ```text
/// encode(b"foobar") == "MZXW6YTBOI"
/// ```
pub fn encode(bytes : Bytes) -> String {
  encode_with_padding(bytes)[:].trim_end(chars="=").to_owned()
}

///|
/// Encode bytes as uppercase Base32 padded with `=` to a multiple of 8.
///
/// ```text
/// encode_with_padding(b"f") == "MY======"
/// ```
pub fn encode_with_padding(bytes : Bytes) -> String {
  let buf = StringBuilder()
  let mut acc : Int32 = 0
  let mut bits : Int32 = 0
  for i in 0..<bytes.length() {
    acc = (acc << 8) | bytes[i].to_int()
    bits += 8
    while bits >= 5 {
      bits -= 5
      buf.write_char(
        Int32::unsafe_to_char(
          alphabet[(acc >> bits) & 0x1F].to_uint().reinterpret_as_int(),
        ),
      )
    }
  }
  if bits > 0 {
    let idx = (acc << (5 - bits)) & 0x1F
    buf.write_char(
      Int32::unsafe_to_char(alphabet[idx].to_uint().reinterpret_as_int()),
    )
  }
  let unpadded = buf.to_string()
  let rem = unpadded.length() % 8
  if rem == 0 {
    unpadded
  } else {
    unpadded + "=".repeat(8 - rem)
  }
}

///|
/// Decode a Base32 string.
///
/// Returns `Result` instead of raising on purpose: a secret is user input, so
/// callers map the failure into their own error type
/// (`OtpError::InvalidBase32`) rather than catching here. Isolating that one
/// `Result` keeps the whole OTP layer free of `try`/`catch`.
///
/// Whitespace anywhere in the input and missing or partial `=` padding are
/// tolerated, because `otpauth://` secrets routinely omit the padding. Case is
/// ignored. Decoding stays strict about everything else: a character outside the
/// alphabet yields `InvalidChar` with its position, and residual bits that do
/// not fill a whole byte yield `InvalidLength`.
///
/// ```text
/// decode("MZXW6YTBOI") == Ok(b"foobar")
/// decode("my======") == Ok(b"f")
/// ```
#warnings("-result_error_return")
pub fn decode(s : String) -> Result[Bytes, Base32Error] {
  let mut out : Bytes = b""
  let mut acc : Int32 = 0
  let mut bits : Int32 = 0
  let mut seen_padding = false
  for i in 0..<s.length() {
    let code = s[i].to_uint().reinterpret_as_int()
    if is_space(code) {
      continue
    }
    if code == 0x3D {
      seen_padding = true
      continue
    }
    if seen_padding {
      // A data character after padding means the padding was not a suffix.
      return Err(InvalidChar(Int32::unsafe_to_char(code), i))
    }
    let value = match decode_value(code) {
      Some(v) => v
      None => return Err(InvalidChar(Int32::unsafe_to_char(code), i))
    }
    acc = (acc << 5) | value
    bits += 5
    if bits >= 8 {
      bits -= 8
      out = out + Bytes::from_array([((acc >> bits) & 0xFF).to_byte()])
    }
  }
  if bits > 0 {
    // Residual bits of a well-formed encoding are all zero; anything else is a
    // truncated character rather than a short but legal payload.
    if (acc & ((1 << bits) - 1)) != 0 {
      return Err(InvalidLength(s.length()))
    }
  }
  Ok(out)
}
