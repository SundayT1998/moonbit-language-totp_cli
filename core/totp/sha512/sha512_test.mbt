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
/// The 112 byte message from the FIPS 180-4 sample file, split into 32 byte
/// pieces so it reads as lines instead of one 112 character run.
fn two_block_message() -> Bytes {
  b"abcdefghbcdefghicdefghijdefghijk" +
  b"efghijklfghijklmghijklmnhijklmno" +
  b"ijklmnopjklmnopqklmnopqrlmnopqrs" +
  b"mnopqrstnopqrstu"
}

///|
/// Case 1 of the FIPS 180-4 sample file: `"abc"`.
test "sha512 FIPS 180-4 abc" {
  assert_eq(
    @sha512.sha512(b"abc").to_hex(),
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
  )
}

///|
test "sha512 FIPS 180-4 two-block message" {
  assert_eq(
    @sha512.sha512(two_block_message()).to_hex(),
    "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
  )
}

///|
test "sha512 empty message" {
  assert_eq(
    @sha512.sha512(b"").to_hex(),
    "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
  )
}

///|
/// One million `'a'` in 128 byte chunks, the long-message vector from the NIST
/// sample file. This is the path that goes through `update` many times instead
/// of a single buffered block.
test "sha512 one million a" {
  let chunk = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  let hasher = @sha512.Sha512Hasher::new()
  for _ in 0..<7812 {
    hasher.update(chunk)
  }
  hasher.update(chunk[:64].to_owned())
  assert_eq(
    hasher.finalize().to_hex(),
    "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b",
  )
}

///|
/// Splitting the same message at block boundaries (and around them) must not
/// change the digest.
test "sha512 chunking does not change the digest" {
  let message = two_block_message()
  let expected = @sha512.sha512(message)
  for split in [1, 7, 64, 111, 112, 127, 128, 129] {
    let hasher = @sha512.Sha512Hasher::new()
    hasher.update(message[:split].to_owned())
    hasher.update(message[split:].to_owned())
    assert_eq(hasher.finalize(), expected)
  }
}
