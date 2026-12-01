// Learn more about moon.mod configuration:
// https://docs.moonbitlang.com/en/latest/toolchain/moon/module.html
//
// To add a dependency, run this command in your terminal:
//   moon add moonbitlang/x
//
// Or manually declare it in `import`, for example:
// import {
//   "moonbitlang/x@0.4.6",
// }

name = "SundayT1998/mpeek"

version = "0.3.0"

readme = "README.mbt.md"

repository = "https://github.com/SundayT1998/moonbit-language-totp_cli"

license = "Apache-2.0"

keywords = [ "totp", "otp", "cli", "2fa", "authenticator" ]

preferred_target = "native"

description = "mpeek: a native TOTP one-shot code CLI, built on a self-contained TOTP core."

import {
  "SundayT1998/mtuck@0.1.14",
}
