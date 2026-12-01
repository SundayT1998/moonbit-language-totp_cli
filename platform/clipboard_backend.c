/* 写剪贴板的原生实现。
 *
 * 分两条路：
 *   - Windows / macOS：直接调系统 API（Win32 剪贴板、AppKit NSPasteboard），不依赖外部命令。
 *   - Linux / 其他类 Unix：图形服务器没有统一 ABI，走 wl-copy / xclip / xsel。
 *
 * 这里只负责“怎么把一段文本放进去”。挑哪个后端、显示服务器能不能连、失败怎么措辞，
 * 都在 MoonBit 侧（platform/clipboard.mbt 与 platform/backend.mbt）做，便于测试。
 *
 * 错误码与 MoonBit 侧的 `ClipRc` 一一对应（见下方 MPEEK_RC_*）。
 */
#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "moonbit.h"

/* access()/F_OK 在 mpeek_path_exists 里跨平台（非 Windows）使用，
 * 不能只放在下面的类 Unix 分支里，否则 macOS 会缺少声明。 */
#if !defined(_WIN32)
#include <unistd.h>
#endif

#if defined(_WIN32)
#include <windows.h>
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#endif
#elif defined(__APPLE__)
#include <dlfcn.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <time.h>
/* execve 需要显式传入环境；POSIX 不在头文件里声明 environ。 */
extern char **environ;
#endif

#define MPEEK_RC_OK 0
#define MPEEK_RC_WRITE_FAILED 2
#define MPEEK_RC_NO_BACKEND 3
#define MPEEK_RC_NO_DISPLAY 4

/* 写入长度上限：mpeek 放进剪贴板的是一个六位口令，这个上限只用来挡住
 * 意外的巨大输入，避免为了一段文本去申请不可控的内存。 */
#define MPEEK_MAX_TEXT (1024 * 1024)

/* 子进程硬超时：后端卡在等图形服务器响应时不能把 mpeek 一起拖死。 */
#define MPEEK_CHILD_TIMEOUT_MS 2000

/* 单个子命令：可执行文件 + 参数（以 NULL 结尾）。 */
typedef struct {
  const char *program;
  const char *const *argv;
} mpeek_tool;

#if defined(_WIN32)
/* ------------------------------------------------------------------ Win32 */

static int mpeek_win32_status(DWORD err) {
  if (err == ERROR_ACCESS_DENIED || err == ERROR_CLIPBOARD_NOT_OPEN) {
    return MPEEK_RC_NO_DISPLAY;
  }
  return MPEEK_RC_WRITE_FAILED;
}

/* 打开剪贴板。别的程序短暂占着剪贴板时重试几次再认输；
 * 一次 mpeek 只写一次剪贴板，这点等待用户感知不到。 */
static int mpeek_win32_open(void) {
  for (int attempt = 0; attempt < 20; attempt++) {
    if (OpenClipboard(NULL)) {
      return 1;
    }
    Sleep(10);
  }
  return 0;
}

static int mpeek_write_native(const char *text, int32_t len) {
  if (len > MPEEK_MAX_TEXT) {
    return MPEEK_RC_WRITE_FAILED;
  }
  int wide_len = (int)MultiByteToWideChar(CP_UTF8, 0, text, len, NULL, 0);
  if (len > 0 && wide_len <= 0) {
    return MPEEK_RC_WRITE_FAILED;
  }
  /* 写入的是文本，先拒绝含 NUL 的内容，否则 SetClipboardData 会把它截断。 */
  if (memchr(text, '\0', (size_t)len) != NULL) {
    return MPEEK_RC_WRITE_FAILED;
  }
  HGLOBAL handle = GlobalAlloc(GMEM_MOVEABLE, ((size_t)wide_len + 1) * sizeof(wchar_t));
  if (handle == NULL) {
    return MPEEK_RC_WRITE_FAILED;
  }
  wchar_t *buffer = (wchar_t *)GlobalLock(handle);
  if (buffer == NULL) {
    GlobalFree(handle);
    return MPEEK_RC_WRITE_FAILED;
  }
  if (len > 0 && MultiByteToWideChar(CP_UTF8, 0, text, len, buffer, wide_len) <= 0) {
    GlobalUnlock(handle);
    GlobalFree(handle);
    return MPEEK_RC_WRITE_FAILED;
  }
  buffer[wide_len] = L'\0';
  GlobalUnlock(handle);

  if (!mpeek_win32_open()) {
    GlobalFree(handle);
    return MPEEK_RC_NO_DISPLAY;
  }
  if (!EmptyClipboard()) {
    int rc = mpeek_win32_status(GetLastError());
    CloseClipboard();
    GlobalFree(handle);
    return rc;
  }
  /* SetClipboardData 成功后所有权归系统，不能再 GlobalFree。 */
  if (SetClipboardData(CF_UNICODETEXT, handle) == NULL) {
    int rc = mpeek_win32_status(GetLastError());
    CloseClipboard();
    GlobalFree(handle);
    return rc;
  }
  CloseClipboard();
  return MPEEK_RC_OK;
}

#elif defined(__APPLE__)
/* ----------------------------------------------------------------- AppKit */

/* 链接期不依赖 libobjc / AppKit：两者都在运行时 dlopen。
 * objc_getClass / sel_registerName / objc_msgSend 也用 dlsym 取函数指针，
 * 这样 /usr/bin/cc 不会因 Objective-C 符号未定义而失败（macOS runner
 * 默认不传 -lobjc，而 moon.pkg 的链接参数又不能按操作系统区分）。 */
typedef void *mpeek_objc_id;
typedef void *mpeek_objc_sel;

#define MPEEK_OBJ_CALL(ret, ...) ((ret (*)(__VA_ARGS__))mpeek_msg_send)

static mpeek_objc_id (*mpeek_get_class)(const char *) = NULL;
static mpeek_objc_sel (*mpeek_register_name)(const char *) = NULL;
static void *mpeek_msg_send = NULL;
static int mpeek_appkit_loaded = 0;

static int mpeek_load_appkit(void) {
  if (mpeek_appkit_loaded) {
    return 1;
  }
  void *objc = dlopen("/usr/lib/libobjc.A.dylib", RTLD_LAZY);
  if (objc == NULL) {
    return 0;
  }
  mpeek_get_class =
    (mpeek_objc_id(*)(const char *))dlsym(objc, "objc_getClass");
  mpeek_register_name =
    (mpeek_objc_sel(*)(const char *))dlsym(objc, "sel_registerName");
  mpeek_msg_send = dlsym(objc, "objc_msgSend");
  if (mpeek_get_class == NULL || mpeek_register_name == NULL ||
      mpeek_msg_send == NULL) {
    return 0;
  }
  void *handle = dlopen(
    "/System/Library/Frameworks/AppKit.framework/AppKit", RTLD_LAZY);
  if (handle == NULL) {
    return 0;
  }
  /* NSApplicationLoad 在 AppKit 里，调用它保证类已注册、可以安全发消息。 */
  void (*load_fn)(void) = (void (*)(void))dlsym(handle, "NSApplicationLoad");
  if (load_fn != NULL) {
    load_fn();
  }
  mpeek_appkit_loaded = 1;
  return 1;
}

static mpeek_objc_id mpeek_send(mpeek_objc_id receiver, const char *selector) {
  return MPEEK_OBJ_CALL(mpeek_objc_id, mpeek_objc_id, mpeek_objc_sel)(
    receiver, mpeek_register_name(selector));
}

static int mpeek_write_native(const char *text, int32_t len) {
  int rc = MPEEK_RC_WRITE_FAILED;
  mpeek_objc_id value = NULL;
  mpeek_objc_id pool = NULL;

  if (!mpeek_load_appkit()) {
    return MPEEK_RC_NO_BACKEND;
  }
  /* 类型名等临时对象是 autorelease 的；和读路径一样开 pool，避免反复写剪贴板涨内存。 */
  mpeek_objc_id pool_class = mpeek_get_class("NSAutoreleasePool");
  if (pool_class != NULL) {
    pool = mpeek_send(pool_class, "new");
  }

  mpeek_objc_id pasteboard_class = mpeek_get_class("NSPasteboard");
  if (pasteboard_class == NULL) {
    rc = MPEEK_RC_NO_BACKEND;
    goto done;
  }
  mpeek_objc_id pasteboard = mpeek_send(pasteboard_class, "generalPasteboard");
  if (pasteboard == NULL) {
    rc = MPEEK_RC_NO_DISPLAY;
    goto done;
  }
  mpeek_objc_id string_class = mpeek_get_class("NSString");
  if (string_class == NULL) {
    rc = MPEEK_RC_NO_BACKEND;
    goto done;
  }
  if (memchr(text, '\0', (size_t)len) != NULL) {
    rc = MPEEK_RC_WRITE_FAILED;
    goto done;
  }
  /* [[NSString alloc] initWithBytes:len encoding:NSUTF8StringEncoding] */
  value = MPEEK_OBJ_CALL(
    mpeek_objc_id, mpeek_objc_id, mpeek_objc_sel, const void *, unsigned long,
    unsigned long)(
    MPEEK_OBJ_CALL(mpeek_objc_id, mpeek_objc_id, mpeek_objc_sel)(
      string_class, mpeek_register_name("alloc")),
    mpeek_register_name("initWithBytes:length:encoding:"),
    text,
    (unsigned long)len,
    4UL);
  if (value == NULL) {
    rc = MPEEK_RC_WRITE_FAILED;
    goto done;
  }
  /* 类型名用字面量字符串，免去依赖 AppKit 的 NSPasteboardTypeString 常量。 */
  mpeek_objc_id type_name = MPEEK_OBJ_CALL(
    mpeek_objc_id, mpeek_objc_id, mpeek_objc_sel, const char *)(
    string_class,
    mpeek_register_name("stringWithUTF8String:"),
    "public.utf8-plain-text");
  if (type_name == NULL) {
    rc = MPEEK_RC_WRITE_FAILED;
    goto done;
  }
  mpeek_send(pasteboard, "clearContents");
  signed char ok = MPEEK_OBJ_CALL(
    signed char, mpeek_objc_id, mpeek_objc_sel, mpeek_objc_id, mpeek_objc_id)(
    pasteboard, mpeek_register_name("setString:forType:"), value, type_name);
  rc = ok ? MPEEK_RC_OK : MPEEK_RC_WRITE_FAILED;

done:
  if (value != NULL) {
    mpeek_send(value, "release");
  }
  if (pool != NULL) {
    mpeek_send(pool, "drain");
  }
  return rc;
}

#else
/* --------------------------------------------------------------- 类 Unix */

/* 在 PATH 里解析出工具的绝对路径。与 MoonBit 侧 is_command_in 的判定一致：
 * 只接受绝对路径目录（以 '/' 开头），跳过空段和相对目录，避免 PATH 末尾的
 * `:` 或 `.` 让当前工作目录里的同名程序被当成后端执行。
 * 返回 malloc 出来的字符串（out），调用方负责 free；失败返回 0。 */
static int mpeek_resolve_tool(const char *name, char *out, size_t out_size) {
  if (name == NULL || name[0] == '\0' || strchr(name, '/') != NULL) {
    return 0;
  }
  const char *path = getenv("PATH");
  if (path == NULL || path[0] == '\0') {
    return 0;
  }
  const char *cur = path;
  for (;;) {
    const char *sep = strchr(cur, ':');
    size_t len = sep != NULL ? (size_t)(sep - cur) : strlen(cur);
    /* 只认 Unix 绝对路径；空段、'.'、相对目录统统跳过。 */
    if (len > 0 && len < out_size && cur[0] == '/') {
      int written = snprintf(out, out_size, "%.*s/%s", (int)len, cur, name);
      if (written > 0 && (size_t)written < out_size && access(out, X_OK) == 0) {
        return 1;
      }
    }
    if (sep == NULL) {
      break;
    }
    cur = sep + 1;
  }
  return 0;
}

/* 子进程硬超时。后端卡在等图形服务器响应时不能把 mpeek 一起拖死；
 * MPEEK_CLIPBOARD_TIMEOUT_MS 只是给调试留的逃生口。 */
static int32_t mpeek_child_timeout_ms(void) {
  const char *override = getenv("MPEEK_CLIPBOARD_TIMEOUT_MS");
  if (override != NULL && override[0] != '\0') {
    long value = strtol(override, NULL, 10);
    /* 上限与 MoonBit 侧 --interval 一致；防止环境变量意外设成天文数字
     * 让 watch / copy 卡住几十天。 */
    if (value >= 10 && value <= 60000) {
      return (int32_t)value;
    }
  }
  return MPEEK_CHILD_TIMEOUT_MS;
}

/* 跑完一个子命令，带超时。返回子进程退出码，-1 表示 fork/exec 失败或超时。
 * 超时后先 SIGTERM 再 SIGKILL，原因见 mpeek_child_timeout_ms。
 *
 * 只写不读：wl-copy / xclip / xsel 的写入模式不产出 stdout，读回来的是二进制数据，
 * mpeek 用不上，所以子进程的 stdout 直接丢进 /dev/null。 */
static int mpeek_run_child(
  const mpeek_tool *tool,
  const char *resolved_path,
  int input_fd
) {
  fflush(stdout);
  fflush(stderr);
  pid_t pid = fork();
  if (pid < 0) {
    return -1;
  }
  if (pid == 0) {
    int devnull = open("/dev/null", O_RDWR);
    if (input_fd >= 0) {
      /* 临时文件已经 unlink，只通过 fd 交给子进程，不存在路径被替换的窗口。
       * fork 后父子共享同一个 open file description，偏移量也共享，所以
       * 每次子进程读取前都先回到文件头，重试下一个工具时才有完整输入。 */
      if (lseek(input_fd, 0, SEEK_SET) < 0 || dup2(input_fd, STDIN_FILENO) < 0) {
        _exit(126);
      }
    } else if (devnull >= 0) {
      dup2(devnull, STDIN_FILENO);
    }
    if (devnull >= 0) {
      dup2(devnull, STDOUT_FILENO);
      dup2(devnull, STDERR_FILENO);
      close(devnull);
    }
    /* execve 用父进程已经解析好的绝对路径，绝不重新搜 PATH：
     * 否则探测阶段认可的工具名可能在 exec 时被当前目录里的同名程序顶掉。 */
    execve(resolved_path, (char *const *)tool->argv, environ);
    /* 沿用 shell 的约定：127 = 命令不存在，126 = 不可执行 */
    _exit(errno == ENOENT ? 127 : 126);
  }

  int32_t timeout_ms = mpeek_child_timeout_ms();
  struct timespec start;
  clock_gettime(CLOCK_MONOTONIC, &start);
  int status = 0;
  for (;;) {
    pid_t done = waitpid(pid, &status, WNOHANG);
    if (done == pid) {
      return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    }
    if (done < 0 && errno != EINTR) {
      return -1;
    }
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    int64_t elapsed_ms =
      (int64_t)(now.tv_sec - start.tv_sec) * 1000 +
      (now.tv_nsec - start.tv_nsec) / 1000000;
    if (elapsed_ms >= timeout_ms) {
      break;
    }
    struct timespec nap = {0, 5 * 1000 * 1000};
    nanosleep(&nap, NULL);
  }
  kill(pid, SIGTERM);
  for (int i = 0; i < 20; i++) {
    if (waitpid(pid, &status, WNOHANG) == pid) {
      return -1;
    }
    struct timespec nap = {0, 5 * 1000 * 1000};
    nanosleep(&nap, NULL);
  }
  kill(pid, SIGKILL);
  waitpid(pid, &status, 0);
  return -1;
}

/* 依次尝试工具列表，第一个成功的就是后端。全部失败时按“最像的原因”回报：
 * 全部不存在 → 没有后端；存在但不可执行 → 写失败；其余 → 写失败。 */
static int mpeek_try_tools(const mpeek_tool *tools, int count, int input_fd) {
  int saw_missing = 0;
  int saw_exec_error = 0;
  for (int i = 0; i < count; i++) {
    char resolved[4096];
    if (!mpeek_resolve_tool(tools[i].program, resolved, sizeof(resolved))) {
      saw_missing = 1;
      continue;
    }
    int rc = mpeek_run_child(&tools[i], resolved, input_fd);
    if (rc == 0) {
      close(input_fd);
      return MPEEK_RC_OK;
    }
    if (rc == 127) {
      saw_missing = 1;
    } else if (rc == 126) {
      saw_exec_error = 1;
    }
  }
  close(input_fd);
  if (saw_missing && !saw_exec_error) {
    return MPEEK_RC_NO_BACKEND;
  }
  return MPEEK_RC_WRITE_FAILED;
}

#if defined(__linux__)

static const char *const mpeek_wl_copy_argv[] = {"wl-copy", NULL};
static const char *const mpeek_xclip_write_argv[] = {
  "xclip", "-selection", "clipboard", "-i", NULL};
static const char *const mpeek_xsel_write_argv[] = {
  "xsel", "--clipboard", "--input", NULL};

static const mpeek_tool mpeek_write_tools[] = {
  {"wl-copy", mpeek_wl_copy_argv},
  {"xclip", mpeek_xclip_write_argv},
  {"xsel", mpeek_xsel_write_argv},
};

#define MPEEK_WRITE_TOOL_COUNT ((int)(sizeof(mpeek_write_tools) / sizeof(mpeek_write_tools[0])))

/* 临时文件：xclip / wl-copy 都要从 stdin 读，跨进程写管道容易在 fork 后
 * 复制一份写端导致子进程永远等不到 EOF，所以先把文本落到临时文件再重定向。
 * 创建后立即 unlink：只通过 fd 把内容交给子进程，路径不再出现在文件系统里，
 * 同用户其他进程也无法替换文件内容。返回打开的 fd（已定位到文件头），失败返回 -1。 */
static int mpeek_make_temp_file(const char *text, int32_t len) {
  char path[4096];
  const char *dir = getenv("TMPDIR");
  if (dir == NULL || dir[0] == '\0') {
    dir = "/tmp";
  }
  int written = snprintf(path, sizeof(path), "%s/mpeek-clip-XXXXXX", dir);
  if (written <= 0 || (size_t)written >= sizeof(path)) {
    return -1;
  }
  int fd = mkstemp(path);
  if (fd < 0) {
    return -1;
  }
  unlink(path); /* 之后内容只存在于这个 fd 里，没有任何路径可以替换它 */
  int32_t offset = 0;
  while (offset < len) {
    ssize_t put = write(fd, text + offset, (size_t)(len - offset));
    if (put <= 0) {
      if (errno == EINTR) {
        continue;
      }
      close(fd);
      return -1;
    }
    offset += (int32_t)put;
  }
  if (lseek(fd, 0, SEEK_SET) < 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static int mpeek_write_native(const char *text, int32_t len) {
  if (len > MPEEK_MAX_TEXT) {
    return MPEEK_RC_WRITE_FAILED;
  }
  int input_fd = mpeek_make_temp_file(text, len);
  if (input_fd < 0) {
    return MPEEK_RC_WRITE_FAILED;
  }
  return mpeek_try_tools(mpeek_write_tools, MPEEK_WRITE_TOOL_COUNT, input_fd);
}

#else

static int mpeek_write_native(const char *text, int32_t len) {
  (void)text;
  (void)len;
  return MPEEK_RC_NO_BACKEND;
}

#endif
#endif

/* ------------------------------------------------------------ 分发出口 */

/* 平台分派层：Windows / macOS 走原生 API，其余走图形服务器命令行后端。
 * 指向原生实现而不是直接写在 FFI 出口里，macOS 分支里才不用再套一层 #if。 */
static int mpeek_write_dispatch(const char *text, int32_t len) {
  return mpeek_write_native(text, len);
}

/* ------------------------------------------------------------- FFI 出口 */

static moonbit_bytes_t mpeek_bytes_or_empty(const char *data, int32_t len) {
  if (data == NULL || len <= 0) {
    return moonbit_make_bytes(0, 0);
  }
  moonbit_bytes_t bytes = moonbit_make_bytes(len, 0);
  memcpy(bytes, data, (size_t)len);
  return bytes;
}

/* 写剪贴板文本，text 是 UTF-8 字节。返回 0 成功，其他见文件头的错误码。 */
MOONBIT_FFI_EXPORT int32_t mpeek_clipboard_write(moonbit_bytes_t text) {
  int32_t len = Moonbit_array_length(text);
  return mpeek_write_dispatch((const char *)text, len);
}

/* 路径是否存在。符号链接按“存在”算；`DISPLAY` 的 socket 判定用它。 */
MOONBIT_FFI_EXPORT int32_t mpeek_path_exists(moonbit_bytes_t path) {
  char buffer[4096];
  int32_t len = Moonbit_array_length(path);
  if (len <= 0 || len >= (int32_t)sizeof(buffer)) {
    return 0;
  }
  memcpy(buffer, path, (size_t)len);
  buffer[len] = '\0';
#if defined(_WIN32)
  return GetFileAttributesA(buffer) == INVALID_FILE_ATTRIBUTES ? 0 : 1;
#else
  return access(buffer, F_OK) == 0 ? 1 : 0;
#endif
}

/* 原生后端（不依赖外部命令）的别名：Windows 是 "Windows"，macOS 是 "AppKit"。
 * macOS 上只有真正能加载 AppKit 时才报告，避免探测通过后每次读写都失败。 */
MOONBIT_FFI_EXPORT moonbit_bytes_t mpeek_clipboard_native_kind(void) {
#if defined(_WIN32)
  const char *kind = "Windows";
#elif defined(__APPLE__)
  const char *kind = mpeek_load_appkit() ? "AppKit" : "";
#else
  const char *kind = "";
#endif
  return mpeek_bytes_or_empty(kind, (int32_t)strlen(kind));
}
