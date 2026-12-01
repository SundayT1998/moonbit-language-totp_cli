# mpeek 规格说明

- 状态：与 `README.mbt.md` 对齐
- 日期：2026-12-01
- 适用范围：一次性 TOTP CLI，native 后端；无 TUI、无常驻进程

## 1. 目标与非目标

### 1.1 目标

- 把站点的 Base32 密钥保存在本地配置中，运行时按 RFC 6238 现算 TOTP 口令。
- 一次命令只做一件事：列出全部口令、只看一个口令、录入/删除账户、输出静默文本或 JSON。
- 输出对管道友好：`mpeek <name>` 与 `mpeek -q <name>` 只输出数字和换行，可直接交给 `pbcopy`、`xclip` 或 `wl-copy`。
- 单二进制、离线、无后台服务；核心逻辑不依赖终端 I/O，可独立测试。

### 1.2 非目标

- TUI、状态机、250ms 心跳、三个视图、键位绑定。
- 加密保险库、密码解锁、`otpauth://` 导入、二维码导出、mtuck 剪贴板集成。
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

依赖方向严格单向：`cmd/main → mpeek`。`cmd/main` 只负责解析参数、调用库、写 stdout/stderr；库不读取终端状态，不处理按键，但按 README 的分工负责账户配置文件的读写。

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
| `mpeek <name>` | | 只打印该账户当前六位数字 |
| `mpeek list` | `ls` | 只列账户名与 issuer，不显示口令 |
| `mpeek add <name> <secret>` | | 录入 Base32 密钥；`--issuer`、`--digits`、`--period` 可选 |
| `mpeek rm <name>` | `remove` | 删除账户 |
| `mpeek -q <name>` | `--quiet` | 静默模式，只输出数字 |
| `mpeek --json [name]` | `-j` | 以 JSON 输出，含 `code` 与 `remaining` |
| `mpeek help` / `version` | `-h` / `--help`、`--version` | 帮助 / 版本号 |

输出约定：

- 默认列表为人类可读表格，列名为 `名称`、`剩余`、`口令`；口令按 3+3 分组显示，如 `483 912`。
- `mpeek <name>` 和 `mpeek -q <name>` 只输出数字加一个换行，不输出账户名或提示。
- `mpeek --json <name>` 输出对象，例如 `{"name":"github","code":"483912","remaining":12}`；不带 name 时输出同类对象的数组。字符串字段按 JSON 规则转义。
- `-q` 与 `--json` 互斥，同时使用属于用法错误。
- 成功结果写 stdout，错误写 stderr；退出码 `0` 成功、`1` 运行时错误、`2` 用法错误。

`--algorithm`（别名 `-a`）接受 `sha1` / `sha256` / `sha512`，大小写不敏感；其他值属用法错误，退出码 `2`。

当前实现范围：默认 `6` 位、`30` 秒周期、SHA-1，算法可切换为 SHA-256 / SHA-512。README 的已知限制说明自定义位数与周期尚未实现；命令接受 `--digits`、`--period` 参数，但非默认值在 v0.1 不生效，应作为路线图项处理。

## 6. 库 API（mpeek.mbt）

示意定义，最终以 MoonBit 语法为准：

```text
fn load_accounts(path: String) -> Result[Array[Account], ConfigError]
fn save_accounts(path: String, accounts: Array[Account]) -> Result[Unit, ConfigError]
fn add_account(path: String, account: Account) -> Result[Unit, ConfigError]
fn remove_account(path: String, name: String) -> Result[Unit, ConfigError]
fn totp(secret: String, now_ms: Int64, digits: Int, period: Int) -> Result[String, OtpError]
fn remaining(now_ms: Int64, period: Int) -> Int
fn render_table(accounts: Array[Account], now_ms: Int64) -> String
fn render_json(accounts: Array[Account], now_ms: Int64) -> String
```

`cmd/main` 负责参数解析、配置文件路径推导、输出与退出码；库函数不访问 stdout/stderr。

## 7. 错误处理

- `ConfigError`：`NotFound`、`Io`、`Parse`、`DuplicateName`、`InvalidSecret`。
- `OtpError`：非法 Base32、非法 `digits` 或 `period`。
- `CliError`：用法错误、账户不存在、命令执行失败；由 `cmd/main` 统一输出。
- 错误信息不得包含完整 secret。

## 8. 构建与平台

- 构建命令：`moon build --release --target native`。
- 产物路径：`_build/native/release/build/cmd/main/main.exe`，安装时改名为 `mpeek`。
- `moon.mod` 当前 `preferred_target = "wasm"` 与 README 的 native 安装方式不一致，建议改为 `native`；无论是否修改，安装文档都显式指定 `--target native`。
- 配置文件路径按操作系统区分，见第 3 节；不需要任何网络权限。

## 9. 测试策略

- `mpeek_wbtest.mbt`：内部不变量，包括 Base32 解码、动态截断、TOML 子集解析/序列化、剩余秒数边界。
- `mpeek_test.mbt`：公开 API 黑盒测试，使用固定 `now_ms` 与 RFC 6238 测试向量，断言口令字符串。
- `cmd/main`：少量端到端测试，使用临时配置目录与管道输入，不依赖真实用户目录。
- 按项目约定运行 `moon test`，最后运行 `moon info && moon fmt` 并检查 `.mbti` 差异。

## 10. 已知限制与路线图

已知限制：

- 密钥明文落盘（目录 `0700`、文件 `0600`），不是保险库。
- 依赖系统时钟，偏差超过一个周期会导致口令不匹配。
- 目前只覆盖 TOTP、6 位、SHA-1；HOTP、SHA-256 / SHA-512、自定义位数与周期尚未实现。
- 不提供自动填充、浏览器插件、云同步。

路线图：

- HOTP、SHA-256 / SHA-512、自定义位数与周期。
- 可选的系统钥匙串存储（macOS Keychain / Windows Credential Manager / libsecret）。
- 交互式选择与 fzf 集成。

## 11. 早期设想（不在本规格内）

`core/store/qr/ui/clipboard` 分层、加密保险库、二维码导出、mtuck 剪贴板适配与 TUI 状态机均为更早的设想，本规格以 README 描述的「瞥一眼就走」一次性命令为准。剪贴板由用户通过 shell 管道自行处理，例如 `mpeek -q gitea | pbcopy`。
