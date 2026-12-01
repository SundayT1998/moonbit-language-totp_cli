// 写剪贴板的原生入口，以及从真实环境里造一份探测快照。
//
// 这一层只做 FFI、错误码翻译和环境读取，不判断「该不该用」：能不能用、
// 为什么不能用、该给用户看什么话，由 `backend.mbt` 里的探测逻辑决定，
// 那样才能喂假的 PATH / DISPLAY 覆盖各种失败分支。

///|
/// 原生实现的错误码，与 `clipboard_backend.c` 文件头的约定一一对应。
priv enum ClipRc {
  RcOk = 0
  WriteFailed = 2
  NoBackend = 3
  NoDisplay = 4
}

///|
fn ClipRc::from_int(code : Int32) -> ClipRc {
  match code {
    0 => RcOk
    2 => WriteFailed
    3 => NoBackend
    4 => NoDisplay
    // C 侧以后加新错误码时当作写入失败，不至于把失败误报成成功
    _ => WriteFailed
  }
}

///|
/// 把 `text` 放进系统剪贴板，失败时返回人话原因。
pub fn write_text(text : String) -> Result[Unit, String] noraise {
  match ClipRc::from_int(write_raw(@utf8.encode(text))) {
    RcOk => Ok(())
    WriteFailed => Err("写入剪贴板失败")
    NoBackend => Err("没有可用的剪贴板后端")
    NoDisplay => Err("连不上图形服务器，剪贴板不可用")
  }
}

///|
#borrow(text)
extern "C" fn write_raw(text : Bytes) -> Int32 = "mpeek_clipboard_write"

///|
/// 系统原生剪贴板 API 的名字：Windows 是 `Windows`，macOS 是 `AppKit`，
/// 走命令行后端的平台是空串。
pub fn native_kind() -> String {
  @utf8.decode_lossy(native_kind_raw()[:])
}

///|
extern "C" fn native_kind_raw() -> Bytes = "mpeek_clipboard_native_kind"

///|
/// 路径是否存在。`DISPLAY` 指向的 socket、`PATH` 里的命令都用它判定。
fn path_exists(path : String) -> Bool {
  path_exists_raw(@utf8.encode(path)) == 1
}

///|
#borrow(path)
extern "C" fn path_exists_raw(path : Bytes) -> Int32 = "mpeek_path_exists"

///|
/// 从真实环境读出一份探测快照。
///
/// PATH 的解析只认绝对路径目录：空段和相对目录会让当前工作目录里的同名程序
/// 被当成后端执行，探测阶段就得排除掉，免得「探测通过、exec 换成别的程序」。
pub fn system_env() -> Env {
  let path = match @env.get_env_var("PATH") {
    Some(value) => value
    None => ""
  }
  {
    native: native_kind(),
    has_command: fn(name) { command_in_path(path, name) },
    x11_display: @env.get_env_var("DISPLAY"),
    wayland_display: @env.get_env_var("WAYLAND_DISPLAY"),
    has_socket: fn(name) {
      match socket_path_candidates(name) {
        [] => false
        candidates => candidates.any(fn(candidate) { path_exists(candidate) })
      }
    },
  }
}

///|
/// `name` 是否是 `path` 里某个绝对路径目录下一个可执行的普通文件。
fn command_in_path(path : String, name : String) -> Bool {
  if name.is_empty() || name.contains("/") {
    return false
  }
  for dir in path.split(":") {
    // 只认 Unix 绝对路径；空段、`.`、相对目录统统跳过
    if dir.has_prefix("/") {
      let full = "\{dir}/\{name}"
      if path_exists(full) {
        return true
      }
    }
  }
  false
}
