# mpeek — 终端里的一次性口令，瞥一眼就走

名字取自 MoonBit + peek（瞥一眼 / 偷瞄）——一次性口令这东西，本来就该是「瞥一眼就走」：打开、看一眼六位数字、关掉。不是要住进去的保险库，是随手一瞄。这个动作感也是最贴近日常使用的：你从来没打算在里面停留。

`mpeek` 是一个用 MoonBit 写的终端 TOTP 工具：把站点的 base32 密钥收在本地，需要时敲一下，六位数字直接落在眼前，复制、粘贴、走人。

- 一瞥即走：默认只输出口令，没有常驻进程、没有 TUI、没有需要「管理」的会话。
- 离线计算：按 RFC 6238 在本地现算口令，不联网、不上传密钥，也不需要手机在旁边。
- 单二进制：macOS / Windows / Linux 原生编译（native 后端），不依赖 Node / JVM 之类的语言运行时。
- 脚本友好：可只输出数字，也可输出 JSON，接进 shell、fzf 或自动化都合适。

```bash
$ mpeek
  名称          剩余    口令
  github        12s     483 912
  gitea         27s     007 631
  mail          08s     915 204

$ mpeek github
483912
```

## 安装

需要 MoonBit CLI（国内可用镜像）。

从源码构建并安装：

```bash
git clone https://github.com/SundayT1998/moonbit-language-totp_cli.git
cd mpeek
moon update
moon build --release --target native
install -m 755 _build/native/release/build/cmd/main/main.exe ~/.local/bin/mpeek
```

确认 `~/.local/bin` 在 PATH 里，然后 `mpeek version` 验证安装。

作为库依赖引入（如果你想在自己的 MoonBit 项目里复用口令计算逻辑）：

```bash
moon add SundayT1998/mpeek
```

## 快速上手

```bash
mpeek add github JBSWY3DPEHPK3PXP   # 录入站点的 base32 密钥
mpeek                              # 瞥一眼：所有账户的当前口令
mpeek github                       # 只要一个：只输出六位数字
mpeek -q gitea | pbcopy            # 直接丢进剪贴板（macOS）
```

不带参数时列出全部账户与当前口令；指定账户名时只打印六位数字，末尾只有一个换行，方便直接管道给 `pbcopy`、`xclip` 或 `wl-copy`。

```text
$ mpeek --json github
{"name":"github","code":"483912","remaining":12}
```

## 命令

| 命令 | 别名 | 作用 |
|---|---|---|
| `mpeek` | | 列出全部账户与当前六位口令（默认动作，瞥一眼就走） |
| `mpeek <name>` | | 只打印该账户当前六位数字 |
| `mpeek list` | `ls` | 只列账户名与 issuer，不显示口令 |
| `mpeek add <name> <secret>` | | 录入 base32 密钥（`--issuer`、`--digits`、`--period` 可选） |
| `mpeek rm <name>` | `remove` | 删除账户 |
| `mpeek -q <name>` | `--quiet` | 静默模式，只输出数字 |
| `mpeek --json [name]` | `-j` | 以 JSON 输出，含 `code` 与 `remaining` |
| `mpeek help` / `version` | `-h` / `--help`、`--version` | 帮助 / 版本号 |

默认参数：6 位数字、30 秒周期、SHA-1。`-q` 与 `--json` 互斥；两者都不带时走默认的人类可读输出。

`--algorithm`（别名 `-a`）选择摘要算法：`sha1` / `sha256` / `sha512`，大小写不敏感，非法值属于用法错误（退出码 `2`）。算法必须与站点注册时的一致，否则算出来的数字永远对不上。

## 工作原理

`mpeek` 实现的是 TOTP（RFC 6238）：把 base32 密钥解码成字节，以当前 Unix 时间戳除以周期（默认 30 秒）得到计数器，按所选算法（默认 SHA-1）做一次 HMAC，再按动态截断取低 6 位、左补零成字符串。动态截断的偏移只看摘要最后一个字节的低 4 位，所以 SHA-512 的 64 字节结果同样取末字节，没有特例。

口令每次运行都现算，既不缓存也不写盘；落盘的只有本地账户配置。配置文件在 macOS / Linux 下是 `~/.config/mpeek/accounts.toml`，Windows 下是 `%APPDATA%\mpeek\accounts.toml`，目录权限 `0700`、文件权限 `0600`。没有网络请求，没有后台服务。

## 项目结构

```text
cmd/main/                可执行入口，构建后就是 mpeek 二进制
mpeek.mbt                库代码：账户配置读写与渲染
core/totp/               自研 TOTP 库（base32 / sha1 / sha256 / hmac / hotp / totp）
mpeek_test.mbt           黑盒测试（面向公开 API）
mpeek_wbtest.mbt         白盒测试（面向内部不变量）
```

依赖方向单向：`cmd/main → mpeek → core/totp`；核心逻辑不依赖终端 I/O，可独立测试。

`core/totp` 是自己写的 TOTP 实现，不引第三方 OTP 依赖：原语层（Base32 / SHA-1 / SHA-256 / SHA-512 / HMAC）与 OTP 层（HOTP / TOTP）分开成包，时间只从 `now_ms` 注入，所以 RFC 4226 / RFC 4231 / RFC 6238 的测试向量可以直接断言。HMAC 按 RFC 2104 泛化：三种算法各自的 block size（64 / 64 / 128 字节）与长密钥先哈希的分支分开走，TOTP 按 `config.algorithm` 分派摘要。设计见 `docs/totp-design.md`。

## 已知限制

- 密钥以明文存在本地配置文件里（目录 `0700`、文件 `0600`）。`mpeek` 不是保险库，别把配置文件提交到仓库或同步到不可信的地方。
- 依赖系统时钟：机器时间偏差超过一个时间步（默认 30 秒）时口令会不匹配，校准时间即可。
- 库层支持 SHA-1 / SHA-256 / SHA-512；CLI 的 `--digits`、`--period` 与账户存储尚未接上，`mpeek add` 仍在路线图上。
- 不提供自动填充、浏览器插件、云同步——这些不是「瞥一眼就走」的一部分，见下方路线图。
- 项目处于早期阶段，命令行选项与配置格式仍可能变动。

## 路线图

- TOTP（6 位 / 30 秒 / SHA-1）、明文本地配置、静默与 JSON 输出
- 原语层补齐 SHA-256 / SHA-512，HMAC 泛化，TOTP 支持三种算法（RFC 4231 / RFC 6238 多算法向量）
- HOTP、自定义位数与周期
- 可选的系统钥匙串存储（macOS Keychain / Windows Credential Manager / libsecret）
- 交互式选择与 fzf 集成

## 许可

Apache-2.0。
