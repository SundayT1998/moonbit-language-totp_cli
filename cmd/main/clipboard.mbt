// The one place in the binary that touches the system clipboard.
//
// `execute` takes a `CopyBackend` — write plus a reason-to-refuse probe — so the
// CLI stays testable without a display and the library package keeps building
// for every target. Everything platform-specific lives in `platform/`.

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
      match @platform.detect(@platform.system_env()) {
        @platform.Ready(_) => Ok(())
        @platform.Unavailable(reason) => Err("mpeek: \{reason}")
      }
    },
  }
}
