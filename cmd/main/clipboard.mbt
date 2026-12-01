// The one place in the binary that touches the system clipboard.
//
// The clipboard itself is not implemented here: `SundayT1998/mtuck` 的
// `platform` 包已经做完了 pbcopy / xclip / wl-copy / 系统原生 API 的选择与
// 失败措辞，`availability()` 会告诉我们当前环境能不能复制、为什么不能。
// 这里只把它接成 CLI 需要的 `CopyBackend`。

///|
/// The real clipboard, as the CLI's `CopyBackend`.
///
/// The probe is the difference from a bare `write`: on a headless box it answers
/// with the sentence to print instead of letting the write fail after a code has
/// already been computed and thrown away.
fn native_clipboard() -> CopyBackend {
  {
    write: fn(text) { @platform.write_text(text) },
    probe: fn() {
      match @platform.availability() {
        @platform.Ready(_) => Ok(())
        @platform.Unavailable(reason) => Err("mpeek: \{reason}")
      }
    },
  }
}
