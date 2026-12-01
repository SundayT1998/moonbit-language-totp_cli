# 自研 TOTP 库设计与规划（totp 包）

- 状态：M0~M5 与 `otpauth` 已落地（SHA-1 / SHA-256 / SHA-512 + HMAC 泛化 + HOTP + TOTP + URI 解析）；M6 的错误收口随本版一并进行，M7 前提不成立（见第 8 节）
- 关联：#2 分析规划实现
- 目标读者：mpeek 实现者、后续维护者、申报书技术路线读者
- 适用版本：mpeek v0.2.0 起，当前发布 v0.3.0

## 1. 为什么自研

现状盘点（`moon search totp`，2026-12-01）：

| 模块 | 下载量 | 覆盖 |
| --- | --- | --- |
| `moonbitstack/mooncrypt/otp` | ~1.8 万 | HOTP / TOTP |
| `cc06b/mooncry` | ~1.8 万 | HOTP / TOTP（SHA-1/256/512），大而全 |
| `1726914517-spec/moon_otp` | 88 | Base32 / otpauth / HOTP / TOTP / Steam Guard / CLI |
| `justinwongcn/moonauthn/totp` | 39 | TOTP + 注册/校验流程 |

也就是说：**TOTP 计算本身没有稀缺性**。如果只是「再写一个能算六位数的库」，这个包没有独立价值，也不会有人为它买单。自研成立的理由只有三条，且都必须写进代码与文档：

1. **可控的依赖面。** mpeek 是单二进制 CLI，要求 `moon build --release --target native` 一次编译、零配置运行。引入 `mooncry` 这种把 RSA / 后量子 / 国密全塞进来的库，会把二进制体积、审计面和上游破坏性变更一起带进来。TOTP 需要的原语只有三个：Base32、HMAC-SHA1、动态截断。
2. **确定性可测。** 时间与随机源必须由调用方注入。现有库多数把 `now` 藏在内部或只暴露字符串 API，端到端断言 RFC 向量很别扭。本设计把 `Int64` 毫秒时间戳作为唯一时间入口，`totp` 系列函数是纯函数。
3. **可复用的边界划分。** `SHA-1` / `HMAC` / `Base32` 三个原语单独拆包，mpeek 之外的 MoonBit 项目也能直接用——这样即使 TOTP 层撞车，原语层仍有价值，且 mpeek 的候选者（HOTP、SHA-256/512、otpauth 解析）都能在这层上增量长出来。

反向边界同样明确：**不追求**做通用密码学库，不提供加密、KDF、TLS、随机数生成器，不实现 `otpauth://` 之外的标准。

## 2. 目标与非目标

### 2.1 目标

- 实现 RFC 6238（TOTP）与 RFC 4226（HOTP），含 RFC 4648 的 Base32。
- 支持算法 SHA-1 / SHA-256 / SHA-512，位数 6~9（实现按 9 封顶，见第 5.1 节），周期 1~86400 秒。
- 全部时间来源由调用方注入 `now_ms : Int64`，库不读系统时钟。
- 纯 MoonBit，无第三方运行时依赖，`--target all`（wasm / wasm-gc / js / native）编译通过。
- 公开 API 稳定、错误可判别（`Error` 子类型，`match` 可穷举）。
- 测试覆盖 RFC 向量 + 边界不变量，`moon test --target all` 全绿。

### 2.2 非目标（v1 明确不做）

- 校验 / 比对时间窗漂移之外的策略（限速、防重放、一次性消费）——由上层业务决定。
- 二维码生成 / 图片解码。
- Steam Guard 特殊字符表、恢复码（recovery codes）。
- 常量时间比较以外的侧信道加固（这不是认证门禁库）。
- 密钥加密存储 / 钥匙串（属于 mpeek 的 CLI 层）。

## 3. 包结构与模块划分

命名口径（#3 结论）：TOTP 库不单独发模块，而是作为 mpeek 模块内的 `core/totp` 目录族存在，导入路径形如 `SundayT1998/mpeek/core/totp/totp`。

```text
core/totp/            库根目录（不是独立 moon.mod，归属 mpeek 模块）
- sha1/               SHA-1 压缩函数与一次摘要，无依赖
- sha256/             SHA-256 一次摘要 + 增量 hasher，无依赖
- sha512/             SHA-512 一次摘要 + 增量 hasher，无依赖
- hmac/               RFC 2104 HMAC，泛化到 SHA-1 / SHA-256 / SHA-512，依赖 sha1 / sha256 / sha512
- base32/             RFC 4648 Base32 编解码，无依赖
- hotp/               RFC 4226 HOTP + OtpConfig / OtpError，依赖 hmac
- totp/               RFC 6238 TOTP，依赖 hotp
- otpauth/            otpauth:// URI 解析与生成，依赖 base32 + hotp（复用 OtpConfig / 6~9 位口径），另需 core 的 utf8 做百分号转义
```

依赖方向严格单向，`totp → hotp → hmac → sha*`，`base32` 与其余包互不依赖，可在同一层并行开发。原语包不 import 上层，保证原语层可以独立发版。`otpauth` 是叶子包，**只允许** `otpauth → base32` / `otpauth → hotp`，禁止反向（#6 结论）。

版本口径只有一条线：本库跟随 mpeek 的 `v0.3.0`（`moon.mod` 的 `version`），本文档不出现第二套序号。早先草稿里把 `otpauth` 标成「v1.1」的写法已删除，`otpauth` 属于 v0.2 的交付内容、随 v0.3.0 一并发布；`docs/spec.md`、`README.mbt.md` 与 `core/totp/*/pkg.generated.mbti` 之间没有版本号差异。

包名与文件布局遵循项目约定：每个目录一个 `moon.pkg`，`xxx_test.mbt` 黑盒测试、`xxx_wbtest.mbt` 白盒测试，弃用 API 集中在 `deprecated.mbt`。

## 4. 公开 API 草案

以下签名已与 `core/totp/*/pkg.generated.mbti` 逐条对齐；`moon info` 之后再跑一次对比，`.mbti` 里没有本文档之外的名字。

### 4.1 原语层

```text
// base32
pub fn encode(bytes : Bytes) -> String                       // 大写，无填充
pub fn encode_with_padding(bytes : Bytes) -> String          // 带 '=' 填充
pub fn decode(s : String) -> Result[Bytes, Base32Error]      // 忽略空白、大小写不敏感、容忍缺省填充

// sha1
pub fn sha1(data : Bytes) -> Bytes                           // 20 字节
pub fn sha1_string(s : String) -> Bytes

// sha256（增量 hasher 用于 HMAC 的 ipad/opad || msg，避免拼接大消息）
pub fn sha256(data : Bytes) -> Bytes                         // 32 字节
pub fn Sha256Hasher::new() -> Sha256Hasher
pub fn Sha256Hasher::update(Self, Bytes) -> Unit
pub fn Sha256Hasher::finalize(Self) -> Bytes

// sha512
pub fn sha512(data : Bytes) -> Bytes                         // 64 字节
pub fn Sha512Hasher::new() -> Sha512Hasher
pub fn Sha512Hasher::update(Self, Bytes) -> Unit
pub fn Sha512Hasher::finalize(Self) -> Bytes

// hmac
pub(all) enum HashFunction { Sha1, Sha256, Sha512 }
pub fn hmac(hash : HashFunction, key : Bytes, msg : Bytes) -> Bytes
pub fn hmac_sha1(key : Bytes, msg : Bytes) -> Bytes          // RFC 4226 / 6238 默认值的别名
```

两处与早期草稿不同，以 `.mbti` 为准：

- 没有把 `hmac_sha256` / `hmac_sha512` 也各开一个具名函数。三个入口只是把 `HashFunction` 写死在第一参数上，多两个具名别名收益不抵噪音；SHA-1 保留别名，因为它是最常用的一行读法。
- `base32` 只有一个 `decode`，没有 `decode_lenient`：填充、大小写、空白的宽容度都并进了 `decode` 本身，两种宽松度并存的 API 只会让调用方猜该用哪个。

### 4.2 OTP 层

`OtpConfig` 与 `OtpError` 定义在 `core/totp/hotp`（HOTP 与 TOTP 共用同一份参数与错误），`totp` 包直接复用，`totp` / `hotp` 之外的调用方 import 一次即可。

```text
pub(all) enum Algorithm { Sha1, Sha256, Sha512 }

pub(all) struct OtpConfig {
  digits : Int        // 6..=9，默认 6
  period : Int        // > 0，默认 30（秒）
  algorithm : Algorithm // 默认 Sha1
}

pub fn OtpConfig::default() -> OtpConfig

// HOTP：counter 由调用方给定
pub fn hotp(secret : Bytes, counter : Int64, config : OtpConfig) -> Result[String, OtpError]

// TOTP：唯一时间入口是 now_ms
pub fn totp(secret : Bytes, now_ms : Int64, config : OtpConfig) -> Result[String, OtpError]
pub fn totp_step(now_ms : Int64, period : Int) -> Int64        // floor(now_ms/1000/period)
pub fn totp_remaining(now_ms : Int64, period : Int) -> Int     // (0, period]

// 便捷层：接受 Base32 字符串，内部先解码
pub fn totp_from_base32(secret_b32 : String, now_ms : Int64, config : OtpConfig) -> Result[String, OtpError]

// 校验（含 ±window 步漂移），返回命中的 offset 便于上层决策
pub fn verify(totp_code : String, secret : Bytes, now_ms : Int64, config : OtpConfig, window~ : Int = 1) -> Result[Int, OtpError]
```

设计取舍说明：

- **密钥类型是 `Bytes` 而不是 `String`。** Base32 只是存储格式，不该渗进核心计算；也避免「密钥是字符串」诱导调用方把它拼进日志。
- **`totp_step` / `totp_remaining` 独立导出。** mpeek 的列表视图要显示「剩余秒数」，把它当成 TOTP 的旁支函数而不是内部实现，可以被单独测试，也不用为了拿一个 `remaining` 跑一次 HMAC。
- **`verify` 返回 `Int`（命中的步偏移）。** 上层要做「首次命中才允许提交」或者窗口告警都有信息可用；只返回 `Bool` 会把决策能力吃掉。
- **`OtpConfig` 用 `struct` 而非多参数裸传。** mpeek 与未来的 otpauth 解析共享同一份配置，参数膨胀时不需要改所有签名。构造时校验一次，之后各函数不再重复校验。

### 4.3 `otpauth://` 层

```text
pub(all) struct OtpAuthUri {
  issuer : String          // query 的 issuer 优先，其次取 label 里 `:` 之前的部分
  account_name : String    // label 里 `:` 之后的部分，必填
  secret : String          // 原样保留的 Base32 文本（填充、大小写都不改写）
  config : OtpConfig       // digits / period / algorithm，缺省 6 / 30 / SHA-1
}

pub fn parse(text : String) -> OtpAuthUri raise OtpAuthError
pub fn to_string(uri : OtpAuthUri) -> String
pub fn algorithm_label(algorithm : Algorithm) -> String   // SHA1 / SHA256 / SHA512
```

解析口径逐条定死（#6 的验收要求）：

| 情形 | 决策 |
| --- | --- |
| `type` 非 `totp`（含 `hotp`） | `UnsupportedType`，明确报错而不静默当 TOTP |
| `secret` 缺失或为空 | `MissingSecret` |
| `secret` 的 Base32 填充被省略 | 接受，交给 `base32.decode` 的宽松模式 |
| `secret` 非法 | `InvalidSecret(length)`，**只带长度，不带密钥原文** |
| `issuer` label 与 query 双写冲突 | query 优先 |
| label 里只有 unescaped `:` 才分隔 issuer；`a%3Ab` 是含冒号的账户名 | 按此拆分 |
| `algorithm` 大小写、`SHA-1` / `sha_1` 写法 | 折成同一值；无法识别则 `UnknownAlgorithm` |
| `digits` 缺省 6，越界（<6 或 >9）或非数字 | `InvalidDigits` |
| `period` 缺省 30，越界（<1 或 >86400）或非数字 | `InvalidPeriod` |
| 同一参数出现两次 | `DuplicateParameter` |
| `%` 转义残缺或UTF-8 解不开 | `InvalidEncoding` |

生成侧 `to_string` 把 `digits` / `period` / `algorithm` **全部写出来**，不依赖对端默认值；`secret` 重新编码成大写无填充。二维码导出不在本版范围内。

### 4.4 错误类型

```text
pub suberror Base32Error {
  InvalidChar(Char, Int)   // 字符与位置
  InvalidLength(Int)
}

pub suberror OtpError {
  InvalidBase32(Base32Error)
  InvalidDigits(Int)       // 不在 6..=9
  InvalidPeriod(Int)       // <= 0
  NegativeTime(Int64)      // now_ms < 0
  CodeMismatch             // verify 在窗口内一步都没命中
}

pub suberror OtpAuthError {
  NotOtpAuth               // 不以 otpauth:// 开头
  UnsupportedType(String)  // 类型不是 totp
  InvalidLabel             // label 缺失或分隔符某一侧为空
  MissingSecret
  InvalidSecret(Int)       // 只带长度
  InvalidDigits(Int)
  InvalidPeriod(Int)
  UnknownAlgorithm(String)
  DuplicateParameter(String)
  InvalidEncoding
}
```

错误信息中**禁止**出现密钥原文，最多出现长度。所有长度、位置类错误都带数值，便于上层直接展示而不是解析字符串。

`CodeMismatch` 是本版补上的：早先 `verify` 在没命中时抛 `InvalidDigits(-1)`，把「校验没过」和「参数非法」混成了同一个值，调用方只能靠魔数区分。现在校验失败独立成一个构造器，参数类错误仍归 `InvalidDigits` / `InvalidPeriod` / `NegativeTime`。

## 5. 算法细节与实现约束

### 5.1 计算流程

1. `counter = floor(now_ms / 1000) / period`（整除向零，但 `now_ms >= 0` 已由校验保证）。
2. `counter` 编码为 8 字节大端；用 `Int64` 右移逐字节生成，不依赖平台字节序。
3. `hash = HMAC(key, counter_bytes)`。
4. `offset = hash[hash.length()-1] & 0x0F`。
5. 从 `offset` 起取 4 字节，`& 0x7FFFFFFF` 得 31 位无符号值 `v`。
6. `code = v % 10^digits`，左补 `'0'` 到 `digits` 位。
7. `remaining = period - (floor(now_ms/1000) % period)`，整除时为 `period` 而非 `0`。

注意点（都是踩坑位，写进实现注释与白盒测试）：

- **动态截断的偏移只看最后一个字节的低 4 位**，与位数、算法无关；SHA-512 结果 64 字节同样取最后字节。
- **31 位掩码必须做**（`& 0x7FFFFFFF`），否则某些语言会有符号问题；MoonBit 用 `UInt` 承载更稳妥。
- **`10^digits` 与取模**：`10^9` 仍然适配 `Int32`，`10^10` 则溢出。**决策：v1 支持 6~9 位，`10^digits` 用 `Int64` 计算后取模，避免 32 位溢出；超过 9 位返回 `InvalidDigits`。** 实际生态里几乎只用 6 / 8 位，但把上界留到 9 只需一次 `Int64` 取模，成本可忽略。
- **密钥长度**：HMAC 对任意长度密钥都得先按规范处理（超过 block size 先哈希，不足补零）。Base32 解码后长度为 0 必须报错。

### 5.2 Base32 细节

- 字母表 `ABCDEFGHIJKLMNOPQRSTUVWXYZ234567`，解码大小写不敏感。
- 解码容忍：首尾与中间的空白、结尾 `=` 填充（个数不正确时按规范宽松处理或报 `InvalidLength`，二选一，**决策：宽松接受**，因为在 `otpauth://` 里填充常被省略）。
- 非法字符返回 `InvalidChar`，定位到字符与下标。
- 位拼接用 `UInt` 累积：每 5 bit 写入，攒满 8 bit 输出一字节，末尾不足 8 bit 的残位必须为 0。

### 5.3 时间与溢出

- `now_ms` 为 `Int64`，等于 Unix 毫秒。负值直接 `NegativeTime`。
- `period` 为 `Int`（秒），上限控制在 `86400`，避免 `period` 过大导致 `counter` 精度问题。
- `now_ms / 1000` 用 `Int64` 整除；`totp_step` 结果理论上界 `2^63/1000/period`，对 `period >= 1` 不会溢出。

## 6. 性能与体积

不是性能敏感项（一次口令计算是一次 SHA-1 与一次 HMAC），因此**优先可读性与正确性**，不为速度做不可读优化。但有三条硬约束：

- 不做 base32 全表预计算以外的花哨优化；SHA-1 用标准 80 轮循环，w 消息表用 `FixedArray[UInt]` 复用，避免每次分配。
- `hmac` 内部拼接 `ipad/opad` 时避免长密钥的多次拷贝：先算出 `key_block : FixedArray[Byte]`（64 或 128 字节），再原地 xor。
- 目标体积：全库（不含测试）编译进 native 二进制不超过 60KB 增量；若超过，优先砍 `otpauth` 与 `sha512` 这类可选包。

## 7. 测试策略

三层，每层都有明确的「测什么、用哪个标准源」：

### 7.1 原语层（白盒为主）

- `sha1` / `sha256` / `sha512`：NIST 官方短向量 + 空串 + 跨 block 边界长度（55、56、63、64、65、111、112、119、120、127、128、129 字节）。SHA-256 的 padding 边界是 56 mod 64，SHA-512 是 112 mod 128，两者都要在「刚好放不下长度字段」的 56/112 字节上单独断言。
- `hmac`：RFC 2202（HMAC-SHA1）与 RFC 4231（HMAC-SHA256/512）全部向量。
- `base32`：RFC 4648 §10 测试向量；再补 0/1/2/3 字节的边界长度；解码非法字符、非法长度、缺省填充。

### 7.2 OTP 层（黑盒为主）

- **RFC 4226 附录 D** 全部 10 个 HOTP 向量（secret `12345678901234567890`）。
- **RFC 6238 附录 B** 全部向量：`59`、`1111111109`、`1111111111`、`1234567890`、`2000000000`、`20000000000` 六个时间点 × SHA-1/256/512（注意各算法的种子长度不同）。
- `totp_remaining` 边界：整除时刻返回 `period`；`period-1` 时刻返回 `1`；`now_ms` 非整秒。
- `digits` 6/7/8/9 各跑一遍向量，验证补零（含结果首字节为 0 的场景）。
- 非法输入：负时间、`period <= 0`、`digits` 越界、空密钥、非法 Base32。

### 7.3 `otpauth` 层（黑盒 + 白盒）

- 解析成功的基线：issuer / label / secret / 缺省 `digits=6` / `period=30` / `SHA1`
- `secret` 填充缺失（`MY======` 与 `MY`）、大小写混写
- `issuer` 单写 label、单写 query、双写冲突（query 胜）
- label 里 `%3A` 与 `:` 的区分、非 ASCII issuer 的百分号编码往返
- `algorithm` 的 `SHA1` / `sha1` / `Sha-1` / `SHA_1` 四种写法折成同值
- `digits` 6~9 全档，`period` 1 / 60 / 86400 边界
- 非法：缺 secret、非 Base32、非 `totp` 类型、缺 label、参数越界、重复参数、残缺转义
- 生成侧：与解析互逆、`issuer` 为空时 label 不带冒号

### 7.4 端到端（`*_test.mbt`）

- 与 `cmd/main` 解耦的集成用例：给定固定 `now_ms` 与 `otpauth://` 风格的输入，断言输出字符串与 JSON 字段。
- 快照测试（`moon test --update`）只用于「渲染层」输出，算法断言一律用 `assert_eq`，避免快照掩盖回归。

覆盖率目标：`totp` / `hotp` / `hmac` / `base32` 四个包语句覆盖率 ≥ 90%，通过 `moon coverage analyze` 核对，未覆盖行需在 PR 中说明理由。

## 8. 里程碑与交付节奏

按「每个里程碑一个可合并 PR」拆分，每个 PR 自带测试，`moon check --deny-warn --target all` + `moon fmt --check` + `moon test --target all` 全绿。

| 里程碑 | 内容 | 出口条件 |
| --- | --- | --- |
| M0（0.5 天） | 目录骨架、`moon.pkg`、CI 接入、空接口 | `moon build --target all` 通过，`.mbti` 只有占位 |
| M1（2 天） | `sha1` + `base32` | NIST / RFC 4648 向量全绿 |
| M2（1 天） | `hmac`（SHA-1） | RFC 2202 全绿 |
| M3（1.5 天） | `hotp` + 动态截断 | RFC 4226 附录 D 全绿 |
| M4（1 天） | `totp` + `totp_step` + `totp_remaining` | RFC 6238 附录 B（SHA-1）全绿 |
| M5（1.5 天） | `sha256` / `sha512` + HMAC 泛化 | RFC 4231、RFC 6238 SHA-256/512 全绿 ✅ |
| M6（1 天） | 错误类型收口、`verify`、文档与 `.mbti` 整理 | `moon doc` 可读，覆盖率达标 ✅（本版补 `CodeMismatch`） |
| M7（1 天） | ~~mpeek 切换到本地包、删掉对 `moon_otp` 的引用~~ | 前提不成立，见下 |
| M8（可选，1~2 天） | `moon publish` | 模块可被 `moon add` 拉取 |

**M7 作废**：#3 里写的是「mpeek 切换到本地包、删掉对 `moon_otp` 的引用」，但仓库从来没有过 `moon_otp` 依赖——`mpeek` 一开始就直接引用 `core/totp` 里的本地包。所以 M7 不是「切换」，它想表达的「mpeek 端到端行为不变」这件事，由 CLI 层自己的测试承担（`cmd/main/cli_test.mbt`），不再单列里程碑。

`otpauth`（原 M8 的一部分）已按 #6 结论提前到 v0.2 交付：作为 M5~M7 之后的独立小包，不阻塞主线。

总计约 10~12 个工作日（单人），其中 M1~M5 是主体，可并行化到两人各做一半（一人 SHA、一人 Base32+HOTP/TOTP 骨架，M2 汇合）。

## 9. 风险与对策

| 风险 | 影响 | 对策 |
| --- | --- | --- |
| 生态已有多个 TOTP 库，自研被视为重复造轮子 | 申报书「创新性」被质疑 | 文档与 README 明确「单二进制、零运行时依赖、时间可注入」三条差异，并把原语层单独发布作为复用价值 |
| 手写 SHA-1 / SHA-256 出现常量抄错 | 隐蔽的向量失败，难定位 | 每条向量失败时打印中间状态（消息调度表、状态字）做白盒断言，先跑 NIST 短向量再跑长向量 |
| `native` 与 `wasm` 行为差异（移位、字节序） | 平台间结果不一致 | CI 跑 `--target all`；不依赖任何平台字节序，大端编码手动移位生成 |
| `digits` 上限、`period` 上限等边界决策反复 | 后期改 API 破坏兼容 | 本文档第 5.1 节的决策即为冻结口径，改动需新开 Issue 讨论 |
| 与 mpeek 的 spec 第 4/6 节签名不一致 | 落地时返工 | M7 之前先回改 `docs/spec.md` 的执行方案，以本文档的 `OtpConfig` 为准 |

## 10. 与 mpeek 的衔接

- mpeek 的库层直接以本地包的方式引用 `SundayT1998/mpeek/core/totp/totp`（`moon.pkg` 里 `import "SundayT1998/mpeek/core/totp/totp"`），从来没有过 `moon_otp` 依赖。`Account.secret` 保持 Base32 字符串，落盘格式不变。
- `docs/spec.md` 第 4 节的 `totp(secret, now_ms, digits, period)` 签名已换成 `OtpConfig` 版本（密钥为 `Bytes`，另有 `totp_from_base32` 便捷层），spec 与本文档第 4.2 节现在一致。
- `--digits` / `--period` 已是真支持（6~9 位、1~86400 秒），spec 第 5 节不再有「接受但无效」的说法。
- `--algorithm`（`sha1` / `sha256` / `sha512`）已开放到命令层，并随账户落盘。
- 库不引入任何 I/O、不读环境变量、不写 stdout，保持「核心逻辑可独立测试」这一条不变。

## 11. 验收清单

- [x] `moon check --deny-warn --target all` 通过
- [x] `moon fmt --check` 通过（`moon fmt` 后 `git diff --exit-code` 无输出）
- [x] `moon test --target all` 全绿，且含 RFC 4226 / RFC 6238 / RFC 4231 / RFC 4648 全部向量
- [x] `moon coverage analyze` 核心包 ≥ 90%：`base32` / `sha1` / `hmac` / `hotp` / `totp` / `otpauth` 100%，`sha256` 57/59、`sha512` 54/55（未覆盖的是 `rotl` 的 `n == 0` 分支与 `finalize` 的 56~63 字节 padding 分支）
- [x] `moon info` 后 `.mbti` 公开接口与本文档第 4 节一致（差异已在第 4 节就地标注）
- [x] 每个公开函数有文档注释与一段示例（形如 `totp(b"12345678901234567890", 59_000L, @hotp.OtpConfig::default()) == "287082"`，数值都能在 `moon test` 的向量里对上）
- [x] `otpauth` 解析与生成通过第 7.3 节全部用例（#6）
- [x] mpeek 端到端行为无回归（列表、单账户、`--json`、退出码，见 `cmd/main/cli_test.mbt`）
- [x] README 增加「自研 TOTP 库」章节，说明差异点与不用现成库的理由（`README.mbt.md`「项目结构」一段）

覆盖率未覆盖行的说明：`sha256` / `sha512` 的 `rotl(x, 0)` 分支在设计上不会走到（调用点固定传 5~30 之类的非零位移），保留 `if n == 0` 是为了让辅助函数对任意入参都成立；`Sha256Hasher::finalize` 的 `128 - buffered` 分支需要增量哈希正好停在 56~63 字节，现有向量都是整块消息，没有触发。这两处都在纯函数里，靠向量覆盖而非构造性用例，所以留着并在此注明理由。
