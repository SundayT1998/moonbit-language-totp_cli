///|
/// Lowercase hex, the form the NIST vectors are published in.
fn Bytes::to_hex(bytes : Self) -> String {
  let buf = StringBuilder()
  for i in 0..<bytes.length() {
    buf.write_string(bytes[i].to_hex())
  }
  buf.to_string()
}

///|
/// Case 1 of the FIPS 180-4 / NIST sample file: `"abc"`.
test "sha256 FIPS 180-4 abc" {
  assert_eq(
    @sha256.sha256(b"abc").to_hex(),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  )
}

///|
/// Case 2: the two-block message that forces an extra padding block
/// (`len = 56` bytes leaves no room for the length field in the same block).
test "sha256 FIPS 180-4 two-block message" {
  assert_eq(
    @sha256.sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").to_hex(),
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
  )
}

///|
test "sha256 empty message" {
  assert_eq(
    @sha256.sha256(b"").to_hex(),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  )
}

///|
/// One million `'a'` fed in chunks, which exercises the block boundary and the
/// streaming path rather than the one-shot tail.
test "sha256 streaming matches one-shot" {
  let chunk = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  let hasher = @sha256.Sha256Hasher::new()
  for _ in 0..<15625 {
    hasher.update(chunk)
  }
  assert_eq(
    hasher.finalize().to_hex(),
    "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
  )
}

///|
test "sha256 chunking does not change the digest" {
  let message = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
  let expected = @sha256.sha256(message)
  for split in [1, 7, 32, 55, 56, 63, 64, 65] {
    let hasher = @sha256.Sha256Hasher::new()
    hasher.update(message[:split].to_owned())
    hasher.update(message[split:].to_owned())
    assert_eq(hasher.finalize(), expected)
  }
}
