# mpeek 规格说明

- 状态：草案
- 日期：2026-12-01
- 适用范围：一次性 CLI 命令；不包含 TUI、常驻进程与后台心跳

## 1. 目标与非目标

### 1.1 目标

- 用一次性命令管理 OTP 条目：从 `otpauth://` URI 导入、列出、查看当前码、导出二维码、复制到剪贴板。
- 条目保存在本地加密保险库中，读写必须是崩溃安全的。
- 核心逻辑保持纯函数，不依赖终端、文件系统、加密实现或剪贴板。

### 1.2 非目标

- TUI、状态机、250ms 心跳、三个视图、键位绑定（原方案中已取消）。
- 守护进程、自动同步、多用户、网络服务。
- 对 wasm 目标的完整支持；CLI 以 native 为准。

## 2. 目录结构与依赖

```text
.
├── core/          纯逻辑：模型、OTP 派生、URI、排序
├── store/         保险库加解密、原子写盘
├── qr/            终端文本 / SVG 渲染
├── clipboard/     mtuck platform 剪贴板适配
├── cmd/main/      唯一可执行入口，只做参数解析与装配
└── docs/          本文档
```

### 2.1 依赖方向

严格单向，禁止环：

```text
cmd/main  →  core
cmd/main  →  store  →  core
cmd/main  →  qr     →  core
cmd/main  →  clipboard（→ core，可选）
```

| 包 | 允许依赖 | 禁止依赖 |
| --- | --- | --- |
| `core` | `moon_otp` | UI / IO / 加密 / 剪贴板 / `store` / `qr` / `cmd` |
| `store` | `core`、`mooncry` | `qr` / `clipboard` / `cmd` |
| `qr` | `core`、二维码库 | `store` / `clipboard` / `cmd` |
| `clipboard` | 可选 `core`、`mtuck/platform` | `store` / `qr` / `cmd` |
| `cmd/main` | 上述全部 | 被任何包依赖 |

`clipboard` 不需要 `core` 类型时可以直接是零依赖叶子；若复用 `core` 的错误类型，则只允许依赖 `core`。

### 2.2 依赖清单

以下版本于 2026-12-01 在 MoonBit 模块仓库查询到，写入 `moon.mod` 时锁定具体版本：

| 用途 | 模块 | 说明 |
| --- | --- | --- |
| OTP / URI | `1726914517-spec/moon_otp@0.3.1` | HOTP/TOTP、Base32、`otpauth://` 构建与解析 |
| 加密 | `cc06b/mooncry@0.95.0` | PBKDF2、Argon2、AES-GCM、ChaCha20-Poly1305、Base64/Hex |
| 二维码 | `qrc`（占位） | 当前仓库尚未声明该依赖；候选公开库 `allenli178/moon-qrcode@0.2.0`，自带 ASCII 与 SVG 渲染 |
| 剪贴板 | `SundayT1998/mtuck@0.1.14` 的 `platform` 包 | 平台探测、后端选择、剪贴板读写 |

若最终采用候选二维码库替代 `qrc` 占位，只需替换 `qr/` 的实现，`core` 与 `cmd/main` 的契约不变。

### 2.3 目标平台

- `moon.mod` 当前 `preferred_target = "wasm"`，与 native 文件 IO、终端输出和剪贴板冲突；实现命令时改为 native。
- wasm 构建不是本阶段目标；若被迫在 wasm 下运行，剪贴板命令必须返回明确错误，不允许静默成功。

## 3. 数据模型（core）

以下为示意定义，最终以 MoonBit 语法为准：

```text
enum OtpKind { Totp, Hotp }
enum Algorithm { Sha1, Sha256, Sha512 }
enum SortKey { Issuer, Label, Algorithm, CreatedAt }

struct OtpParams {
  kind: OtpKind
  algorithm: Algorithm
  digits: Int
  period: Int?      // TOTP 秒数，默认 30
  counter: Int64?   // HOTP 计数器
}

struct Entry {
  id: String
  issuer: String
  label: String
  secret: String    // Base32，不含空格
  params: OtpParams
  note: String?
  created_at: Int64
  updated_at: Int64
}

struct Vault {
  version: Int      // 当前为 1
  entries: Array[Entry]
}
```

约束：

- `id` 在导入时生成，后续变更标签也不改变；同一保险库内唯一。
- `secret` 不实现会输出明文的 `Show` / `Debug`；日志和错误信息不得包含 secret 或密码。
- 校验规则：`digits` 为 6 或 8；TOTP 的 `period > 0`；HOTP 必须提供 `counter >= 0`；Base32 解码有效。
- 排序稳定：先按 `SortKey` 比较（不区分大小写），再按 `id` 打破平局。

## 4. 模块规格

### 4.1 core

职责：URI 解析与生成、OTP 码派生、条目校验与排序。

示意 API：

```text
fn parse_uri(s: String) -> Result[Entry, CoreError]
fn to_uri(entry: &Entry) -> String
fn derive(entry: &Entry, now_ms: Int64) -> Result[String, CoreError]
fn validate_entry(entry: &Entry) -> Result[Unit, CoreError]
fn sort_entries(entries: Array[Entry], key: SortKey) -> Array[Entry]
```

约束：

- 不读取系统时间：`now_ms` 由调用方注入，保证测试可重复。
- 不访问终端、文件、网络、剪贴板；不实现加密。
- `otpauth://` 解析可复用 `moon_otp`，但规范化、默认值填充和排序由 `core` 负责。

### 4.2 store

职责：保险库加解密与原子写盘。

**文件格式（version 1）**

```text
偏移      长度  字段
0..5      6     magic = "MPEEK1"
6         1     version = 1
7         1     kdf_id：1 = PBKDF2-HMAC-SHA256，2 = Argon2id
8..11     4     iterations（大端 u32）
12..27    16    salt
28..39    12    nonce
40..43    4     payload_len（大端 u32）
44..      可变   ciphertext
末尾      16    AEAD tag
```

- 明文 payload 为 UTF-8 JSON，结构对应 `Vault`；`secret` 以 Base32 字符串保存。
- 默认参数：PBKDF2-HMAC-SHA256，600000 次迭代，32 字节密钥；AES-256-GCM，12 字节 nonce，16 字节 tag。
- 每次保存生成新的随机 salt 与 nonce；改变密码时重新派生密钥。
- 若 `mooncry` 的实际 API 与上述算法名不同，保持 envelope 语义不变，只在实现层映射。

示意 API：

```text
fn init(password: String, path: String) -> Result[Unit, StoreError]
fn load(password: String, path: String) -> Result[Vault, StoreError]
fn save(password: String, path: String, vault: &Vault) -> Result[Unit, StoreError]
```

原子写步骤：

1. 在目标文件同目录创建唯一临时文件，权限 `0600`。
2. 写完整 envelope 并 `fsync` 文件。
3. `rename` 覆盖目标文件。
4. `fsync` 所在目录。
5. 任一步失败则删除临时文件，保留原文件不变。

错误分类：密码错误 `AuthFailed`、文件损坏或版本不支持 `FormatError`、权限/IO 问题 `IoError`。

### 4.3 qr

职责：把 `otpauth://` URI 或 `Entry` 转成可输出的字符串。

```text
fn render_terminal(uri: String, ecl: EcLevel) -> Result[String, QrError]
fn render_svg(uri: String, ecl: EcLevel, module_px: Int) -> Result[String, QrError]
```

- 默认纠错级别 `M`，静默区 4 个模块；终端渲染使用半高块字符。
- SVG 输出必须转义 XML 特殊字符，不嵌入不可信属性。
- 本包只生成字符串，不读取 tty、不写文件；宽度由参数传入，输出到 stdout 或文件由 `cmd/main` 决定。

### 4.4 clipboard

职责：封装 `SundayT1998/mtuck` 的 `platform` 包。

```text
fn copy(text: String) -> Result[Unit, ClipboardError]
fn is_available() -> Bool
```

- 按 `mtuck/platform` 的后端优先级探测（Native / Wayland / Xclip / Xsel）。
- native 之外的环境或没有可用后端时返回明确错误：`ClipboardUnavailable`。
- 不缓存剪贴板内容，不引入历史记录功能。

### 4.5 cmd/main

唯一可执行入口，只做装配：解析参数、读取密码、调用上述包、输出结果与退出码。

子命令：

| 命令 | 说明 |
| --- | --- |
| `mpeek init [--vault PATH]` | 创建空保险库；已存在则失败 |
| `mpeek list [--vault PATH] [--sort KEY]` | 列出条目摘要，不输出 secret |
| `mpeek show <id\|label> [--vault PATH] [--at UNIX_MS]` | 输出当前 OTP 码 |
| `mpeek add <otpauth://...> [--vault PATH]` | 导入条目并保存 |
| `mpeek remove <id\|label> [--vault PATH]` | 删除条目并保存 |
| `mpeek qr <id\|label> [--terminal \| --svg PATH] [--vault PATH]` | 导出二维码 |
| `mpeek copy <id\|label> [--vault PATH]` | 复制当前 OTP 码到剪贴板 |

约定：

- `--vault` 默认路径 `$HOME/.mpeek/vault.mpeek`。
- 密码从 stdin 读取；也支持环境变量 `MPEEK_PASSWORD`，stdin 优先。
- 成功结果写 stdout，错误写 stderr；退出码 `0` 成功、`1` 运行时错误、`2` 用法错误。
- 除读取密码外不做交互式提示，不实现 raw mode 或按键处理。

## 5. 错误处理

- 各包定义自己的错误类型；`cmd/main` 统一转换为 `CliError` 并输出。
- 错误信息必须可安全打印：不包含密码、secret、完整 URI。
- 密码错误与文件损坏要可区分，便于调用方决定是否重试。

## 6. 测试策略

- `core`：固定 `now_ms` 的单元测试，覆盖 URI 解析向量、OTP 派生、排序、校验与 secret 不泄露。`moon test` 不需要 tty。
- `store`：临时目录测试往返读写、错误密码、截断文件、原子写失败后原文件不变。
- `qr`：ASCII/SVG 快照或断言，覆盖 XML 转义。
- `clipboard`：CI 中无后端时跳过；不把平台行为作为稳定断言。
- `cmd/main`：少量端到端测试，用管道传入密码、临时目录作为保险库。
- 按项目约定，最后运行 `moon info && moon fmt`，检查 `.mbti` 差异符合预期。

## 7. 开放问题

1. `qrc` 的具体模块与版本；当前仓库未声明，需在 `moon.mod` 中确认。
2. `otpauth://` 的解析是直接用 `moon_otp` 的结果，还是在 `core` 中做完整规范化。
3. KDF 迭代数与 AEAD 算法最终取值；若采用 Argon2id，需要固定参数并记录在 envelope 中。
4. 是否彻底移除 `preferred_target = "wasm"`，还是仅对 `cmd/main` 指定 native。
5. 密码输入策略：仅 stdin、仅环境变量，还是两者都支持（当前规格为两者都支持）。
