# mpeek 规格说明

- 状态：与 `README.mbt.md` 对齐
- 日期：2026-12-01
- 适用范围：一次性 TOTP CLI，native 后端；无 TUI、无常驻进程

## 1. 目标与非目标

### 1.1 目标

- 把站点的 Base32 密钥保存在本地配置中，运行时按 RFC 6238 现算 TOTP 口令。
- 一次命令只做一件事：列出全部口令、只看一个口令、录入/删除账户、输出静默文本或 JSON。
- 输出对管道友好：`mpeek <name>` 与 `mpeek -q <name>` 只输出数字和换行，可直接交给 `pbcopy`、`xclip` 或 `wl-copy`。
- 想省掉管道时用 `mpeek <name> --copy`：口令直接进系统剪贴板，屏幕上不出现数字。
- 单二进制、离线、无后台服务；核心逻辑不依赖终端 I/O，可独立测试。

### 1.2 非目标

- TUI、状态机、250ms 心跳、三个视图、键位绑定。
- 加密保险库、密码解锁、`otpauth://` 导入、二维码导出。
- 剪贴板读取、变更监听、剪贴板历史——`--copy` 只写不读。
- 网络请求、云同步、自动填充、浏览器插件。
- wasm 目标；构建与运行均以 native 为准。

## 2. 项目结构与依赖

```text
.
├── cmd/main/          可执行入口，构建后就是 mpeek 二进制
├── mpeek.mbt          库代码：TOTP 计算与账户配置读写
├── mpeek_test.mbt     黑盒测试（面向公开 API）
├── mpeek_wbtest.mbt   白盒测试（面向内部不变量）
├── moon.pkg / moon.mod
├── core/totp/         自研 TOTP 库：base32 / sha1 / hmac / hotp / totp
└── docs/spec.md       本文档
```

依赖方向严格单向：`cmd/main → mpeek`、`cmd/main → SundayT1998/mtuck/platform`（后者只在命令行层，库不依赖它）。`cmd/main` 只负责解析参数、调用库、写 stdout/stderr；库不读取终端状态，不处理按键，但按 README 的分工负责账户配置文件的读写。

口令计算使用仓库内自研的 `core/totp` 目录族（`base32` / `sha1` / `hmac` / `hotp` / `totp`），不再引入第三方 OTP 依赖，见 `docs/totp-design.md`。配置文件使用手写的 TOML 子集解析，不引入额外依赖。

## 3. 配置文件

路径：

- macOS / Linux：`~/.config/mpeek/accounts.toml`
- Windows：`%APPDATA%\mpeek\accounts.toml`

权限：目录 `0700`，文件 `0600`。密钥以明文保存，`mpeek` 不是保险库，不要把配置文件提交到仓库或同步到不可信的地方。

格式（TOML 子集，写入时字段顺序固定）：

```toml
[[accounts]]
name = "github"
issuer = "GitHub"
secret = "JBSWY3DPEHPK3PXP"
digits = 6
period = 30
algorithm = "SHA1"

[[accounts]]
name = "gitea"
issuer = "Gitea"
secret = "JBSWY3DPEHPK3PXP"
digits = 6
period = 30
algorithm = "SHA1"
```

- `name` 必填且在文件内唯一；`secret` 必填且为合法 Base32。
- `issuer` 可选；缺省时显示为空字符串。
- `digits`、`period`、`algorithm` 写入默认值 `6`、`30`、`SHA1`。
- 解析遇到未知字段、重复 `name`、非法 Base32 时返回错误，不静默忽略。
- 写入使用同目录临时文件 + `rename`，避免留下半截配置；失败时原文件保持不变。

## 4. 数据模型与口令计算

```text
struct Account {
  name: String
  issuer: String
  secret: String        // Base32
  digits: Int           // 默认 6
  period: Int           // 默认 30
  algorithm: Algorithm  // Sha1 / Sha256 / Sha512，默认 Sha1
}
```

TOTP（RFC 6238）计算步骤：

1. 把 `secret` 按 Base32 解码为 HMAC 密钥。
2. `counter = floor(now_ms / 1000 / period)`，编码为 8 字节大端整数。
3. 按 `algorithm` 对 counter 做 HMAC（SHA-1 / SHA-256 / SHA-512）。
4. 取 HMAC 结果最后一个字节的低 4 位作为偏移 `offset`，从 `offset` 开始取 4 字节并去掉最高位，得到 31 位整数。
5. `code = value % 10^digits`，左补零到 `digits` 位。
6. `remaining = period - (floor(now_ms / 1000) % period)`；整除时显示 `period` 而不是 `0`。

`now_ms` 必须由调用方注入，库不读取系统时间，保证测试可重复。

## 5. 命令接口

| 命令 | 别名 | 作用 |
| --- | --- | --- |
| `mpeek` | | 列出全部账户名、剩余秒数与当前口令 |
| `mpeek <name>` | | 只打印该账户当前口令 |
| `mpeek list` | `ls` | 只列账户名与 issuer，不显示口令 |
| `mpeek add <name> <secret>` | | 录入 Base32 密钥；`--issuer`、`--digits`、`--period`、`--algorithm` 可选 |
| `mpeek rm <name>` | `remove` | 删除账户 |
| `mpeek -q <name>` | `--quiet` | 静默模式，只输出数字 |
| `mpeek <name> --copy` | `-c` | 把口令写进系统剪贴板，不打印数字 |
| `mpeek --json [name]` | `-j` | 以 JSON 输出，含 `code` 与 `remaining` |
| `mpeek help` / `version` | `-h` / `--help`、`--version` | 帮助 / 版本号 |

输出约定：

- 默认列表为人类可读表格，列名为 `名称`、`剩余`、`口令`；有 issuer 时多一列 `issuer`。六位口令按 3+3 分组显示，如 `483 912`；`--digits` 非 6 时不分组。列宽按终端显示宽度计算，中文名称不会把表头挤歪。
- `mpeek <name>` 和 `mpeek -q <name>` 只输出数字加一个换行，不输出账户名或提示。
- 空配置时打印一行提示（指向 `mpeek add`）而不是空表；`mpeek list` 同样。
- `mpeek --json <name>` 输出单个对象；不带 name 时输出同类对象的数组（只有一个账户也是数组）。字段为 `name`、`issuer`、`code`、`remaining`、`digits`、`period`、`algorithm`，例如 `{"name":"github","issuer":"GitHub","code":"483912","remaining":12,"digits":6,"period":30,"algorithm":"sha1"}`。字符串字段按 JSON 规则转义。
- `-q` 与 `--json` 互斥，`--copy` 与 `--json` 互斥，同时使用属于用法错误。
- `--copy`（别名 `-c`）只对 `mpeek <name>` 生效：写进剪贴板的是纯数字（不带 3+3 分组空格），stdout 上只输出一行 `已复制 <name> 的口令到剪贴板`，口令本身不打印。`mpeek --copy`、`mpeek list --copy`、`mpeek ls -c` 属于用法错误（退出码 `2`），因为没有「该复制哪一个」的语义。
- `--copy` 的可用性在算口令之前判定：图形会话不通或缺少后端工具时直接报错（退出码 `1`），不先算出一个用不上的口令。
- 成功结果写 stdout，错误写 stderr；退出码 `0` 成功、`1` 运行时错误、`2` 用法错误。

`--algorithm`（别名 `-a`）接受 `sha1` / `sha256` / `sha512`，大小写不敏感；其他值属用法错误，退出码 `2`。

当前实现范围：`--algorithm`（`sha1` / `sha256` / `sha512`）、`--digits`（6~9）、`--period`（1~86400 秒）全部生效，并随账户写入配置文件；读出时按账户各自的参数计算。HOTP（固定计数器）只在库层提供，没有对应命令。

参数校验的时机与退出码：

- 拼写错误（未知选项、`--algorithm` 未知值、缺值、`--digits` 非整数、`-q` 与 `--json` 同用、`--copy` 用在表格视图上）属于用法错误，退出码 `2`。
- 取值越界（`--digits 12`、`--period 0`）由 OTP 层报错，同样退出码 `2`。`mpeek add` 会在写文件之前先算一次口令，因此越界参数不会留下半条配置。
- 账户不存在、配置文件损坏属于运行时错误，退出码 `1`。

`mpeek <name>` 与 `mpeek -q <name>` 的输出一致（数字加一个换行）；`-q` 只在「列出全部账户」时与默认表格视图有区别，为的是保留 `pbcopy` 友好的纯数字输出。

配置文件路径可用 `MPEEK_CONFIG` 覆盖（端到端测试用它避开真实配置），其次是 `XDG_CONFIG_HOME`。

## 6. 库 API（mpeek.mbt）

示意定义，最终以 MoonBit 语法为准：

```text
struct FileStore { read, write, rename }        // 由可执行文件注入，库不碰平台包

fn load_accounts(store: FileStore, path: String) -> Array[Account] raise ConfigError
fn save_accounts(store: FileStore, path: String, accounts: Array[Account]) -> Unit raise ConfigError
fn add_account(store: FileStore, path: String, account: Account) -> Unit raise ConfigError
fn update_account(store: FileStore, path: String, account: Account) -> Unit raise ConfigError
fn remove_account(store: FileStore, path: String, name: String) -> Unit raise ConfigError

fn parse_accounts(text: String) -> Array[Account] raise ConfigError
fn serialize_accounts(accounts: Array[Account]) -> String
fn find_account(accounts: Array[Account], name: String) -> Account?
fn account_code(account: Account, now_ms: Int64) -> String raise OtpError
fn account_remaining(account: Account, now_ms: Int64) -> Int raise OtpError
fn render_table(accounts: Array[Account], now_ms: Int64) -> String raise OtpError
fn render_list(accounts: Array[Account]) -> String
fn render_json(accounts: Array[Account], now_ms: Int64, array~: Bool = true) -> String raise OtpError
```

文件 I/O 通过 `FileStore` 注入而不是直接调 `@fs`：库因此可以在不引入平台包的情况下为 `wasm` 目标编译，测试也能用内存 map 驱动整条账户流程。错误用 `raise` 而不是 `Result`，与 `core/totp` 保持一致。

`cmd/main` 负责参数解析、配置文件路径推导、输出与退出码；库函数不访问 stdout/stderr。

### 6.1 剪贴板层（复用 `mtuck/platform`）

剪贴板不自己实现，直接依赖同一作者的 MoonBit 项目 [mtuck](https://github.com/SundayT1998/moonbit-language-clipboard_history_cli) 的 `platform` 包（`SundayT1998/mtuck@0.1.14`，声明为 `supported_targets = "native"`）。用到的是两个入口：

```text
pub fn write_text(text: String) -> Result[Unit, String]      // 写入剪贴板
pub fn availability() -> Availability                        // Ready(Backend) | Unavailable(BackendError)
pub struct CopyBackend { write, probe }                      // cmd/main 注入给 execute
```

- 后端选择与分派在依赖包里：Windows 用 Win32 剪贴板，macOS 走 AppKit `NSPasteboard`（运行时 `dlopen`，链接期不依赖 `-lobjc`），Wayland 走 `wl-copy`，X11 走 `xclip`、退 `xsel`。
- 后端优先级：原生 API → Wayland（`wl-copy`）→ X11（`xclip`，退 `xsel`）。判定只看图形会话是否可达与写客户端是否在 `PATH` 里。
- 探测与写入分开：`availability` 先判环境，`mpeek <name> --copy` 在**算口令之前**就探测，无图形会话时直接报出「缺什么、装什么」，不白算一个口令。
- `cmd/main` 只保留 `cmd/main/clipboard.mbt`（把 `write_text` / `availability` 包成 `CopyBackend`，约 20 行），测试用内存实现，因此 `cmd/main` 的测试不需要剪贴板；库包不依赖平台包，仍然编得了 `wasm`。
- 本仓库不再包含任何剪贴板 C 代码或后端探测逻辑。

## 7. 错误处理

- `ConfigError`：`NotFound`、`Io`、`Parse`、`DuplicateName`、`InvalidSecret`。
- `OtpError`：非法 Base32、非法 `digits` 或 `period`。
- `CliError`：用法错误、账户不存在、命令执行失败；由 `cmd/main` 统一输出。
- 错误信息不得包含完整 secret。

## 8. 构建与平台

- 构建命令：`moon build --release --target native`。
- 产物路径：`_build/native/release/build/cmd/main/main.exe`，安装时改名为 `mpeek`。
- `moon.mod` 的 `preferred_target` 已改为 `native`，与 README 的安装方式一致；库本身仍然可以单独编到 `wasm` 目标（不依赖任何平台包）。
- 配置文件路径按操作系统区分，见第 3 节；不需要任何网络权限。

## 9. 测试策略

- `mpeek_wbtest.mbt`：内部不变量，包括 TOML 子集解析、引号转义、重复键与重复 `name`、字段顺序、中文名称的列宽对齐。
- `cmd/main` 的测试随包进行，`run` 拆成「解析 → 执行 → 返回文本 + 退出码」，因此不需要子进程也能断言输出与退出码。
- `mpeek_test.mbt`：公开 API 黑盒测试，使用固定 `now_ms` 与 RFC 6238 测试向量，断言口令字符串。
- `cmd/main`：端到端断言覆盖 add / list / rm / 单账户 / `--json` / 空配置提示 / 各退出码，全部通过注入的 in-memory `FileStore` 运行，不触碰真实用户目录。`--copy` 的用例注入内存 `CopyBackend`，覆盖「写进去的是纯数字、屏幕不打印口令」「probe 失败时不写也不算」「`--copy` 与表格视图 / `--json` 互斥」。
- 剪贴板后端的选择与探测分支由依赖包 `SundayT1998/mtuck` 自带测试覆盖，本仓库不重复测；这里只测 `CopyBackend` 的接线。
- 按项目约定运行 `moon test`，最后运行 `moon info && moon fmt` 并检查 `.mbti` 差异。

## 10. 已知限制与路线图

已知限制：

- 密钥明文落盘（目录 `0700`、文件 `0600`），不是保险库。
- 依赖系统时钟，偏差超过一个周期会导致口令不匹配。
- 目前只覆盖 TOTP；HOTP 尚无命令入口。
- 不提供自动填充、浏览器插件、云同步。
- 剪贴板只写不读；无图形会话（纯 SSH、CI、无 X11 容器）时 `--copy` 不可用，需要退回 stdout 或自接管道。

路线图：

- HOTP 命令入口。
- 可选的系统钥匙串存储（macOS Keychain / Windows Credential Manager / libsecret）。
- 交互式选择与 fzf 集成。

## 11. 早期设想（不在本规格内）

`core/store/qr/ui` 分层、加密保险库、二维码导出与 TUI 状态机均为更早的设想，本规格以 README 描述的「瞥一眼就走」一次性命令为准。剪贴板只做了「写入」这一件事（`--copy`，见第 6.1 节），读取 / 监听 / 历史仍不提供；不想用它时，`mpeek -q gitea | pbcopy` 照样是等价路径。
