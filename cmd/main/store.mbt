// The one place in the binary that touches the disk.
//
// The library takes a `FileStore` — three closures — so it never has to know
// about `@fs`. Everything here is `async` because `@fs` is, and every write goes
// through a temp file plus a rename, so an interrupted `mpeek add` cannot leave
// a half-written config behind.

///|
/// The real file system, as the library's `FileStore`.
fn native_store() -> @lib.FileStore {
  { read: read_store_file, write: write_store_file, rename: rename_store_file, }
}

///|
/// `NotFound` rather than an I/O error when the file is missing: `mpeek list` on
/// a fresh install prints a hint, not a failure.
async fn read_store_file(path : String) -> String raise @lib.ConfigError {
  let exists = @fs.exists(path) catch {
    _ => raise @lib.Io("无法访问 \{path}")
  }
  if !exists {
    raise @lib.NotFound
  }
  @fs.read_text(path) catch {
    _ => raise @lib.Io("无法读取 \{path}")
  }
}

///|
/// `permission` is the file mode: `0600`, because the secrets inside are
/// plaintext.
async fn write_store_file(
  path : String,
  text : String,
  permission : Int64,
) -> Unit raise @lib.ConfigError {
  @fs.write_text(path, text, permission=permission.to_int()) catch {
    _ => raise @lib.Io("无法写入 \{path}")
  }
}

///|
/// `replace=true`: the caller is always moving a temp file over the live config.
async fn rename_store_file(
  from : String,
  to : String,
) -> Unit raise @lib.ConfigError {
  @fs.rename(from, to, replace=true) catch {
    _ => raise @lib.Io("无法替换 \{to}")
  }
}
