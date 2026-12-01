// mpeek command line: one argument parse, one library call, one write.
//
// Exit codes follow docs/spec.md section 5: `0` success, `1` runtime failure,
// `2` usage error. Diagnostics go to stderr so `mpeek -q github | pbcopy` never
// picks them up.

///|
async fn main {
  let args = @env.args()
  // One clock read for the whole run: a code never rotates mid-table.
  let now_ms = @env.now().reinterpret_as_int64() & 0x7FFFFFFFFFFFFFFFL
  let (output, code) = run(
    args[1:].to_owned(),
    now_ms,
    native_store(),
    native_clipboard(),
  )
  if output.length() > 0 {
    if code == 0 {
      emit(@stdio.stdout, output)
    } else {
      emit(@stdio.stderr, output)
    }
  }
  if code != 0 {
    @env.exit(code)
  }
}

///|
/// Write one result. A closed stdout (`mpeek -q x | head -0`) is not an error
/// worth reporting, so the write failure is dropped.
async fn emit(channel : @stdio.Output, text : String) -> Unit {
  channel.write(@utf8.encode(text)) catch {
    _ => ()
  }
}
