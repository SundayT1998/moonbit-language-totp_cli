// Whitebox tests for the clipboard backend probe: every branch is driven from a
// fake environment snapshot, so no X server, clipboard tool or display is needed.

///|
/// A fake `Env`. `commands` is the set the PATH lookup claims to contain, and
/// `sockets` the set `has_socket` answers true for.
fn fake_env(
  native~ : String = "",
  commands~ : Array[String] = [],
  x11~ : String? = None,
  wayland~ : String? = None,
  sockets~ : Array[String] = [],
) -> Env {
  {
    native,
    has_command: fn(name) { commands.contains(name) },
    x11_display: x11,
    wayland_display: wayland,
    has_socket: fn(name) { sockets.contains(name) },
  }
}

///|
test "native backend wins over everything else" {
  // 有原生 API 时不再看 PATH / DISPLAY：Windows 与 macOS 的用户不该被迫装 xclip
  let env = fake_env(
    native="AppKit",
    commands=["wl-copy", "xclip"],
    x11=Some(":0"),
    sockets=[":0"],
  )
  assert_true(detect(env) is Ready(Native("AppKit")))
}

///|
test "wayland session prefers wl-copy" {
  let env = fake_env(commands=["wl-copy", "xclip"], wayland=Some("wayland-0"), sockets=[
    "wayland-0",
  ])
  assert_true(detect(env) is Ready(Wayland))
}

///|
test "a wayland session without wl-copy falls back to xclip" {
  let env = fake_env(commands=["xclip"], wayland=Some("wayland-0"), sockets=[
    "wayland-0",
  ])
  assert_true(detect(env) is Ready(Xclip))
}

///|
test "a wayland session with no write client says what to install" {
  let env = fake_env(wayland=Some("wayland-0"), sockets=["wayland-0"])
  match detect(env) {
    Unavailable(MissingTools(tools)) =>
      assert_true(tools.contains("wl-clipboard"))
    other => fail("expected MissingTools, got \{other}")
  }
}

///|
test "x11 session picks xclip, then xsel" {
  let both = fake_env(commands=["xclip", "xsel"], x11=Some(":0"), sockets=[":0"])
  assert_true(detect(both) is Ready(Xclip))
  let only_xsel = fake_env(commands=["xsel"], x11=Some(":0"), sockets=[":0"])
  assert_true(detect(only_xsel) is Ready(Xsel))
  // X11 会话里只有 wl-copy 也能用：XWayland 之外的情况少见，但写剪贴板本身可用
  let only_wayland = fake_env(commands=["wl-copy"], x11=Some(":0"), sockets=[
    ":0",
  ])
  assert_true(detect(only_wayland) is Ready(Wayland))
}

///|
test "an x11 session without tools reports the missing tools" {
  let env = fake_env(x11=Some(":0"), sockets=[":0"])
  match detect(env) {
    Unavailable(MissingTools(tools)) => assert_eq(tools, "xclip 或 xsel")
    other => fail("expected MissingTools, got \{other}")
  }
}

///|
test "no display at all blames the session, not the tools" {
  // 工具装了、但没有 DISPLAY：装工具的建议帮不上忙，先说会话更实用
  let env = fake_env(commands=["xclip"])
  assert_true(detect(env) is Unavailable(NoDisplay))
}

///|
test "no display and no tools reports the missing tools first" {
  let env = fake_env()
  match detect(env) {
    Unavailable(MissingTools(tools)) => assert_true(tools.contains("xclip"))
    other => fail("expected MissingTools, got \{other}")
  }
}

///|
test "a display whose socket is gone is unreachable" {
  let x11 = fake_env(commands=["xclip"], x11=Some(":0"))
  assert_true(detect(x11) is Unavailable(DisplayUnreachable(_)))
  let wayland = fake_env(commands=["wl-copy"], wayland=Some("wayland-0"))
  assert_true(detect(wayland) is Unavailable(DisplayUnreachable(_)))
}

///|
test "unsatisfied wayland still lets an x11 session be used" {
  // WAYLAND_DISPLAY 失效、DISPLAY 正常：按 X11 走，而不是直接判不可用
  let env = fake_env(
    commands=["xclip"],
    wayland=Some("wayland-9"),
    x11=Some(":0"),
    sockets=[":0"],
  )
  assert_true(detect(env) is Ready(Xclip))
}

///|
test "a tcp display is assumed reachable" {
  // host:0 走 TCP，没有本地 socket 可查，探测阶段不该替用户否定
  let env = fake_env(commands=["xclip"], x11=Some("localhost:10.0"))
  assert_true(detect(env) is Ready(Xclip))
}

///|
test "socket candidates only exist for local display numbers" {
  assert_eq(socket_path_candidates(":0"), ["/tmp/.X11-unix/X0"])
  assert_eq(socket_path_candidates(":10.0"), ["/tmp/.X11-unix/X10"])
  assert_eq(socket_path_candidates("localhost:10.0"), [])
  assert_eq(socket_path_candidates(":"), [])
}

///|
test "the probe only asks for write clients in PATH" {
  // 只有 wl-copy 没有 wl-paste 也算 Wayland 可用：mpeek 从不读剪贴板
  let asked : Array[String] = []
  let env : Env = {
    native: "",
    has_command: fn(name) {
      asked.push(name)
      name == "wl-copy"
    },
    x11_display: Some(":0"),
    wayland_display: None,
    has_socket: fn(_) { true },
  }
  assert_true(detect(env) is Ready(Wayland))
  assert_true(asked.contains("wl-copy"))
  assert_true(!asked.contains("wl-paste"))
}
