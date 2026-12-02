# aTrust 设备客户端身份：逆向记录

本文记录 aTrust 网关如何区分「原生客户端」与「网页版」，以及 zju-connect 为通过
只允许原生客户端登录的策略（`authCheck` 返回 `75500000`）所做的改动，包括
`x-sdp-env` 的加密算法与 AES 密钥派生公式的完整还原过程。

目标错误：

```
authCheck failed with code 75500000:
Login failed because this account can only be logged in on client with virtual net component.
```

分析样本为 `cn.com.sangfor.atrust 2.5.16.30` 的 deb 包，实测环境为容器内的
aTrust 2.5.16.20 客户端，服务端为某真实 aTrust 网关（`Server: Sangine`）。

> 本文的结论分「已证实」与「未证实」两部分，见[验证程度](#验证程度)。
> 最要紧的一条：`75500000` **没有被端到端复现或消除**，因为实测环境里服务端
> 并未开启该策略。请据此判断可信度，不要当成已验证的结论。

## 结论

网关区分两种身份，依据是两个彼此独立的信号：

| 信号 | 网页身份 | 原生客户端身份 |
|---|---|---|
| `auth/psw` 上的 `x-sdp-env` | base64 JSON，约 18~60 字节 | 512 个十六进制字符（256 字节 AES 密文） |
| 是否调用 `POST /controller/v1/public/reportEnv` | 调用，且 `device.type:"browser"` | UI 进程不调用（见下节的进程边界说明） |

zju-connect 原本两个信号都指向网页身份。更糟的是「自相矛盾」的组合：上游代码在
`psw` 上发过设备形态的 env、下一步又上报自己是 `browser`——这正是触发
「只能由装虚拟网卡的客户端登录」策略的典型来源。

把这两条同时对齐到原生客户端，就是本仓库这部分改动的全部目的。

## 两个进程：UI 与 agent

这个客户端是**双进程**的，读本文之前必须先分清，否则会得出错误结论：

```
aTrustTray2 / Electron UI（Chromium，netlog 抓到的就是它）
   │ HTTPS → localhost.sangfor.com.cn:54631   （agent 在本地起的 HTTPS 服务）
   │    POST /v1/service/getEnv                  → {"encryptEnv":"<512 hex>"}
   │    POST /v1/service/reportEnvBeforeLogin
   │    POST /v1/service/checkMITMAttack         ← 触发 agent 去做真正的 MITM 校验
   │ HTTPS → 网关 /passport/v1/*                 （登录认证流程，带 x-sdp-env）
   ▼
aTrustAgent（C++，插件 aTrustCore/*.so）
   │ HTTPS → 网关 /controller/v1/*              （控制面：env 上报、策略、anti-MITM）
   ▼
aTrust 控制中心
```

关键点：**`--log-net-log` 只能看到 UI 进程的流量，看不到 agent 进程的出站请求。**
agent 是独立进程，它的 HTTPS 连接由 `libNetwork.so` 自己发起，Chromium 的网络栈
完全不经过它。所以「netlog 里没有某个 URL」只等于「UI 没发过」，不等于「真实客户端
没发过」。

按二进制里的能力分布可以确认这条分工：

| 二进制 | 网关端点 | `X-Request-Sig` | 签名盐 | 归属 |
|---|---|---|---|---|
| `aTrustTray2`（UI） | 0 | 0 | 0 | UI，只管本地 54631 |
| `plugins/aTrustCore/libaTrustCore.so` | 21 | 1 | 1 | agent |
| `plugins/aTrustCore/libaTrustAuth.so` | 41 | 1 | 1 | agent |
| `plugins/aTrustCore/libaTrustEnvReportor.so` | 12 | 0 | 1 | agent |
| `libSdpPcMITMAdapter.so` | 11 | 1 | 1 | agent（anti-MITM） |

UI 进程里既没有网关端点字符串，也没有签名盐，它**不可能**自己算出 `X-Request-Sig`；
而 `X-Request-Sig` 正是网关 `/controller/v1/public/antiMITMRequest` 要求的头。
所以这个 anti-MITM 往返在真实客户端里是 **agent 出站**完成的，UI 只负责通过本地
`/v1/service/checkMITMAttack` 踢一脚。

> 早期版本的本文曾写「真实客户端从不调用 `antiMITMRequest`」——那是只读 netlog
> 得出的错误结论。更正：UI 不调用，agent 调用。

## 真实客户端的完整链路

用 Chromium `--log-net-log` 抓到的真实 Linux 客户端登录序列（已去掉静态资源）：

| # | 方法 | URL | 备注 |
|---|---|---|---|
| 1 | GET | `/public/manifest` | |
| 2 | GET | `/passport/v1/public/authConfig?needTicket=1` | 下发 `challenge` / 设备公钥 |
| 3 | POST | *(本地 agent)* `/v1/service/reportEnvBeforeLogin` | 发给 agent，非网关 |
| 4 | GET | `/controller/v1/public/endpointStrategy?timing=pre-login` | 网关要求上报哪些 env 变量 |
| 5 | POST | `/passport/v1/auth/psw` | **带 `x-sdp-env`** |
| 6 | POST | `/passport/v1/auth/sms?action=sendsms` | **带 `x-sdp-env`** |
| 7 | POST | `/passport/v1/auth/sms?action=checkcode` | **带 `x-sdp-env`** |
| 8 | GET | `/passport/v1/auth/authCheck` | **不带** `x-sdp-env` |
| 9 | GET | `/passport/v1/user/onlineInfo` | |
| 10 | POST | `/controller/v1/user/clientResource` | |
| 11 | GET | `/controller/v1/public/reportEnv` | 登录**后**由 agent 周期上报 |

两个容易看漏的点：

1. **`authCheck` 自己不带 env。** 服务端在 `auth/psw` 阶段就收下 env 并缓存进会话，
   到 `authCheck` 再拿这份缓存跑准入策略——所以 `75500000` 在 `authCheck` 才爆发，
   排查时容易误以为是 `authCheck` 的请求有问题。
2. **登录阶段没有 `public/reportEnv`。** 那个接口是网页版专用，它把端点标成
   `device.type:"browser"`。原生客户端的 env 上报发生在**登录后**，且是 agent 进程
   往 `/controller/v1/user/reportEnv`（注意是 `user` 不是 `public`）周期上报。
   UI 进程的 netlog 看不到这条，因为它是 agent 出的站（见上一节的进程边界）。

真实客户端与本项目改动前的对比：

| | 真实客户端 | 改动前的 zju-connect |
|---|---|---|
| `auth/psw` 的 `x-sdp-env` | 512 hex AES 密文 | base64 JSON（网页形态） |
| `public/reportEnv`（登录阶段） | UI 不调用，agent 也不调这一步 | 在 `psw` 与 `authCheck` 之间调用，写死 `device.type:"browser"` |
| `Accept` / `Sec-Fetch-*` | 有 | 无 |

## `x-sdp-env` 的明文结构

真实客户端发的是这段紧凑 JSON（无空格，243 字节，PKCS#7 后为 256 字节）：

```json
{"deviceId":"A0DF991157A325BB26ED201E993F9A00","deviceName":"atrust","deviceOs":"Linux","deviceOsVersion":"7.2.11","mac":["36:e6:81:bc:1f:ae"],"modelName":"Default string","subOs":"Debian GNU/Linux","edrAgentId":"","clientVersion":"2.5.16.20"}
```

字段来源：

| 字段 | 来源 | 证据 |
|---|---|---|
| `deviceName` | 主机名（`uname` / `gethostname`） | `libaTrustEnvChecker.so` 的 `os_hostname` 与 `getDeviceName get hostname fail`；抓包容器以 `-h atrust` 启动，所以值就是 `atrust` |
| `deviceOsVersion` | 内核 release，**按第一个 `-` 截断** | 抓包内核为 `7.2.11-arch1-1`，上报值 `7.2.11`；`.so` 里有 `split OsVersion fail` / `getOsVersion get utsversion fail` |
| `modelName` | `/sys/class/dmi/id/product_name` | `getHostModel get product name fail` |
| `subOs` | `/etc/os-release` 的 **`NAME`**，不是 `PRETTY_NAME` | `.so` 里同时有 `NAME=` 和 `/etc/os-release`，但**完全没有 `PRETTY_NAME`**；且抓包值 `Debian GNU/Linux` 无版本号，正是 Debian 的 `NAME`（`PRETTY_NAME` 会是 `Debian GNU/Linux 12 (bookworm)`） |
| `mac` | 本机网卡（或持久化的 `mac_addresses`） | `mac_address` 检查函数 |
| `edrAgentId` | 需要真实 EDR agent，本项目留空 | — |
| `clientVersion` | 客户端版本号 | 抓包为 `2.5.16.20`（安装版本） |

> `deviceName` 这一项我一度以为真实客户端发的是固定串 `atrust`，其实那是抓包容器的
> 主机名（`podman run -h atrust`）。本项目用 `os.Hostname()`，与真实客户端一致。

> **这段明文里没有 `device.type`。** `device.type:"browser"` 属于
> `public/reportEnv` 接口，与 `x-sdp-env` 是两条独立通道，不要混淆。

Go 侧对应结构体是 `client/atrust/auth/env.go` 的 `sdpEnv`。用 struct 而不是 map
是为了保持字段顺序——真实客户端发的是稳定顺序的紧凑 JSON，字节级比对时顺序有意义。

## 加密算法

```
明文   = 紧凑 JSON（上面的结构）
密文   = AES-256-CBC，IV = 16 个 0 字节，PKCS#7 填充
header = 密文的小写十六进制（512 字符）
```

一次真实调用的参数：

| 项目 | 值 |
|---|---|
| key（32 字节） | `6dcc2bee653baab458a7cee13821bd4a3d0b379603bd84aef5e8070eac5a3fd7` |
| IV | 全 0 |
| 明文长度 | 243 字节 |
| 密文长度 | 256 字节 → 512 hex |

该 key 是分析时从某台设备抓到的样本值，仅用于测试向量。它随设备与 challenge
变化，不是通用凭据。

`TestEncodeSDPEnvMatchesRealClient` 用这组 key + 明文做回归：输出必须与真实客户端
发出的 512 hex 完全一致。算法一旦漂移即失败。

## AES 密钥派生公式

这是整个逆向里最关键的一步，也是为什么这个改动能「不抓包」的原因。

出处是 `sangfor::utilities::accordingSandCertGenerateSignKey`
（`libSdpPcMITMAdapter.so+0xd0910`）。关键指令在 `+0xb82`：
`xor (%rax,%r12,1),%r14b` —— 一个**逐字节 XOR 循环**，不是再哈希一次。

```
base = devicePubKeyMod + devicePubKeyExp        # 517 字符，来自 authConfig
A    = sha256(base + salt)                      # 32 原始字节
B    = sha256(UPPER_HEX(A) + challenge)         # 32 原始字节
key  = A XOR B                                  # ← AES-256 密钥
salt = 3uW5IEy8KwDaOMK8uw1TmNr50U3aK1Qdu8b6vopXxGstzan3AJXxVNR6piuKi5Nq
```

验证方式：在 `+0xb82` 下断点同时 dump 两个操作数。

| | 值 |
|---|---|
| 操作数 A | `d8f24d0d72c75be5bbe3bb87a968a852664e7e2bc07c9216f7d10653b14e6be0` = `sha256(base+salt)` |
| 操作数 B | `78c8712fe5299968c6be380b4bd2fcf7a5f85662d885efcfee77d9bbcf89ecb9` = `sha256(UPPER_HEX(A)+challenge)` |
| A XOR B | `a03a3c2297eec28d7d5d838ce2ba54a5c3b6284918f97dd919a6dfe87ec78759` |
| 实际的 AES key | `a03a3c2297eec28d7d5d838ce2ba54a5c3b6284918f97dd919a6dfe87ec78759` ✅ |

另用一个不同 challenge 的旧样本独立复算，同样得到当时的 key，两次都对上。

**这个 salt 和这套派生，与 anti-MITM 请求签名用的是同一套。** 仓库里
`sangforSignatureSalt`（`client/atrust/auth/anti_mitm.go:25`）的值完全相同，
`sangforSignatureKey`（同文件 `:114`）就是这段派生。因此
`DeriveSDPEnvKey`（`client/atrust/auth/env.go:181`）直接委托给
`sangforSignatureKey`，不再重复实现常量和 XOR 循环。

**关键推论：key 跟着 `challenge` 走。** `authConfig` 每次登录都下发新的
`challenge`，所以 key 每次都要重算——这也意味着「抓一次 env 或 key 长期复用」
只在同一 challenge 窗口内成立。本仓库因此把派生放在登录路径里
（`Session.resolveEnv`，`client/atrust/auth/auth.go:590`），而不是启动时算一次。

## 本仓库的实现

| 位置 | 作用 |
|---|---|
| `client/atrust/auth/env.go:216` `DeriveSDPEnvKey` | `A XOR B` 派生 AES key |
| `client/atrust/auth/env.go:229` `EncodeSDPEnvWithServerData` | 从 authConfig 三要素直接产出 hex 密文 |
| `client/atrust/auth/env.go:46` `EncodeSDPEnv` | 给定 16/24/32 字节 hex key 加密一段 `sdpEnv` |
| `client/atrust/auth/env.go:89` `CollectSDPEnvWithMACs` | 采集本机设备信息，MAC 可外部指定 |
| `client/atrust/auth/env.go:158` `kernelVersion` | 内核 release 按第一个 `-` 截断 |
| `client/atrust/auth/env.go:180` `osReleaseName` | 取 os-release 的 `NAME`（回退 `NAME_EN`/`PRETTY_NAME`） |
| `client/atrust/auth/auth.go:627` `Session.resolveEnv` | 登录时一次性定下本次会话的 env 与身份 |
| `client/atrust/auth/auth.go:600` `browserSDPEnv` | 旧版网页 payload（base64 JSON） |
| `client/atrust/auth/auth.go:609` `applyDeviceHeaders` | 补原生客户端的 `Accept` / `Sec-Fetch-*` 头 |
| `client/atrust/auth/env_report.go:79` `reportEnvBeforeLogin` | 界面要求时执行 pre-login env 上报 |
| `client/atrust/auth/env_report.go:32` `fetchEndpointStrategy` | 取网关要求的 env 变量表 |
| `client/atrust/auth/request.go:271` `reportEnv` | 旧版浏览器上报，设备身份下不再调用 |
| `client/atrust/auth/psw.go:81` | 唯一发出 `x-sdp-env` 的凭证请求 |
| `main.go:475` `resolveSDPEnvWithOptions` | 处理 `-sdp-env*` 三个显式参数 |

### 与原版客户端的差异

按「Go 实现的逻辑是否和 aTrust 原版一致」逐项核对后的结果。判定分四类：
**一致**、**比原版更保守**、**已知不同**、**未证实**（没有对照抓包，不下结论）。

| 行为 | 原版客户端 | 本仓库 | 判定 |
|---|---|---|---|
| `x-sdp-env` 出现在哪些请求 | 抓包只见到 `auth/psw` 一个 | `auth/psw` 必发；`sendSms`/`auth/sms`/`auth/token`/`enhanced` 也发 | **未证实**：只抓了密码登录，SMS/token 链路没有对照抓包，故保留现状不动 |
| `authCheck` 是否带 env | 不带 | 不带 | 一致 |
| `clientResource` / `onlineInfo` 是否带 env | 不带 | 不带 | 一致 |
| `Accept` / `Accept-Language` / `Sec-Fetch-*` | `application/json, text/plain, */*` / `en-US` / `cross-site,cors,empty` | 同 | 一致 |
| `deviceName` | 主机名 | `os.Hostname()` | 一致 |
| `deviceOsVersion` | 内核 release 首段 | 同（`kernelVersion`） | 一致 |
| `subOs` | os-release 的 `NAME` | 同（`osReleaseName`） | 一致 |
| `clientVersion` | 安装版本（抓包 `2.5.16.20`） | 取自 `UserAgent` 常量 → `2.4.10.50` | **已知不同**：本仓库没有真实安装包可查版本，只能与自己的 UA 保持一致 |
| `mac` | 本机网卡 | 持久化 `mac_addresses` 优先，否则探测 | 比原版更保守（避免容器/NIC 变化导致设备身份漂移） |
| `edrAgentId` | 有 EDR 时填 | 恒空 | **已知不同**：没有 EDR agent |
| `-login-mode device` 派生失败 | 不适用（原版从不缺 key） | 直接登录失败 | 比原版严格（宁可失败也不静默降级） |
| anti-MITM 请求签名 | 由 agent 完成 | 由本仓库完成（`X-Request-Sig`） | 一致（同一算法，实测网关返回 `code:0`） |
| 预登录 env 上报 | UI 经本地 agent 转交 | 直接 POST 网关 `reportEnv` | 架构差异：单进程无法复刻双进程，但网关接受的 wire format 相同 |

### 身份的确定时机

身份必须在 `authConfig` **之后**决定，因为那时才知道服务端有没有下发 challenge。
`Login`（`client/atrust/auth/auth.go:423`）里在 `authConfig` 与「已有会话直接返回」
两个分支之后调用一次 `resolveEnv`（`:466`），此后整个会话的 `x-sdp-env` 与上报行为
都由这一次决定，不再在请求路径上重复判断。

这点是刻意的：早先把 env 的构造放在请求路径上惰性求值，导致两个后果——
browser 模式会把调用方提供的设备 env 原样发出去（会话自相矛盾），以及派生失败时
只打日志然后静默降级成网页 payload。放在登录路径上，失败就是一个明确的登录错误：

```
login mode device: cannot build x-sdp-env (no -sdp-env supplied and server did not provide an anti-MITM challenge)
```

### 三种身份

`-login-mode`，对应 `LoginMode` 枚举与 `ParseLoginMode`（`client/atrust/auth/auth.go:236`）：

| 模式 | `x-sdp-env` | `public/reportEnv` |
|---|---|---|
| `auto`（默认） | 能产出就用 512 hex，否则 base64 JSON | 跟随身份 |
| `device` | 强制 512 hex；产不出则**报错** | **不发** |
| `browser` | 强制 base64 JSON（即使提供了设备 env 也不用） | 发（`device.type:"browser"`） |

`device` 模式故意做严格：宁可失败也不静默降级。否则用户以为在用设备协议、实际走了
网页，排查起来非常痛苦——`75500000` 本身就不带任何诊断信息。

源码里 `client` / `native` 是 `device` 的别名，`web` / `portal` 是 `browser` 的别名。

### 设备信息的持久化

`-client-data-file` 这套本来就有：

```json
{"cookies":[...],"device_id":"...","mac_addresses":["..."],"server_version_info":{...}}
```

本改动把 env 里的 `deviceId` 与 `mac` 都接到这份持久化数据上
（`client/atrust/client.go:410` 恢复 MAC，`:418` 传入登录选项，
`CollectSDPEnvWithMACs` 优先使用它）。这么做的原因很实际：容器重建、VPN 网卡增删
都会改变本机 MAC 列表，如果每次重新探测，服务端看到的「设备」就跟着变——对做了设备
绑定的环境是灾难。

#### `client_data.json` 能恢复什么、不能恢复什么

这一点容易误解，值得写清楚。`ClientAuthData`（`client/atrust/auth/auth.go:59`）只有
四个字段：`cookies`、`device_id`、`mac_addresses`、`server_version_info`。**没有 SID
字段**——sid 只作为 `cookies` 数组里的一条 `sid` cookie 存在。

而 `canResume`（`client/atrust/client.go:114`）的判据是：

```go
return c.SID != "" && c.DeviceID != "" && resourceData != nil
```

`c.SID` 只来自 `-sid` 或配置文件，**不从 `client_data.json` 里读**。但这不等于
「`client_data.json` 恢复不了会话」——它走的是另一条路：

| 场景 | 走哪条路 | 说明 |
|---|---|---|
| 只给了 `-client-data-file`（cookie 含 sid） | **登录路径的「已登录」分支** | `canResume` 为假 → 走 `Login`；`Login` 先用存下的 cookie 请求 `authConfig`，服务端答 `isLogin=1`，于是打印 `Already logged in`、调 `onlineInfo`，直接返回新 SID 与 cookie。**没有任何凭证交互、也不构造 env** |
| `-sid` + `-device-id` + `-resource-file` 齐备 | 纯恢复路径（`Restore`） | 连 `authConfig` 都不发，直接用 SID cookie 发 `getIP` |
| `-client-data-file` 里 cookie 已失效 | 真正的登录 | `authConfig` 答 `isLogin=0`，此时才需要登录方法（`main.go:155` 没有构造就会报 `login method is nil, but user is not logged in`） |

第一条容易看漏：`client/atrust/auth/auth.go:487` 的 `isLogin == 1` 早返回发生在
`resolveEnv` **之前**，所以「已登录」分支全程不发、也不构造 `x-sdp-env`。这一点是
刻意的——已有会话不该因为网关这次没下发 challenge 而登录失败。代价是这条路径上
设备身份完全不参与；如果策略只认设备身份，走这条路的会话不会体现它。

纯恢复路径下 `Restore`（`client/atrust/auth/refresh.go:16`）会把 `s.env` 设成
base64 JSON（网页形态），但这个值永远不会发出去：`Restore` 之后只调 `ClientResource`
与 `getIP`，两者都不带 `x-sdp-env`，而整个恢复路径上也没有任何 `resolveEnv` 调用把它
换成设备形态。这是刻意的——设备身份绑定在 `authConfig` 下发的 challenge 上，而恢复
路径即使后来跑 `Refresh`（`client/atrust/auth/refresh.go:39`，确实会发 `authConfig`）
也只更新 cookie/SID，不会再走一遍身份判定；此时再临时派生一个 env 反而会与会话里早已
存在的那份不一致。

#### `-login-mode device` 在恢复时会失效吗

不会报错，但也**不会生效**。三条路径各自的行为：

| 入口 | 是否用设备身份 |
|---|---|
| 完整登录（`isLogin=0`） | 是，`resolveEnv` 按 `-login-mode` 决定 |
| 登录路径的 `isLogin=1` 早返回 | 否，`resolveEnv` 根本没被调用，走的是浏览器的 cookie 会话 |
| 纯恢复路径 `Restore` | 否，不发任何 env |

所以 `-login-mode device` 的约束力只覆盖「这一次真的要登录」。前两条路径是
**沿用服务端已有的会话**，此时再传一个设备 env 没有意义（网关拿不到配套的 challenge），
硬要报错反而会让「cookie 还有效、只是网关这次没发 challenge」变成一次登录失败。

要验证设备身份确实生效，看日志里这一行：

```
Presenting as device client for this session
```

它由 `identityName`（`client/atrust/auth/auth.go:672`）产出、在 `resolveEnv` 末尾打印
（`:665`）。打印的是**实际解析出的身份**，不是请求的模式——auto 模式回退到网页身份时
这里会显示 `browser`，而那正是最需要看见的情况。

只有真正走了登录路径才会打出来；看到 `Already logged in` 就说明本次会话根本没判定身份。

> 如果你需要「必须验证设备身份」的语义（例如排查策略），用 `-sid` 之外的方式强制
> 重新登录：清掉 `client_data.json` 里的 cookie，或直接不传 `-client-data-file`。

### `-sdp-env-self-built` 的局限

这个模式在启动时用静态 `-sdp-env-key` 造一次 env，然后整轮运行都发这一个值。但如上
所述 key 随 challenge 变化，所以它只在那个 key 仍然有效时可用。**一般直接用
`-login-mode device`**：它在每次登录时按当时下发的 challenge 现算，不受此限。

`-sdp-env` / `-sdp-env-file` 同理，整轮钉死一个值。适合一次性排查，不适合长期运行。

## 验证程度

### 已证实

1. 真实 Linux 客户端登录时 `auth/psw` 等凭证请求带 512 hex 的 `x-sdp-env`，
   值等于本地 agent `/v1/service/getEnv` 返回的 `data.encryptEnv`。
2. 该值来自前端 bundle 的 `yb()` 函数，条件是 `capacities.getEnv == true`；
   服务端不下发该能力时前端退回 `btoa(JSON.stringify({deviceId}))`。
3. 改动前 zju-connect 发的正是那个 base64 JSON 分支。
4. 加解密算法逐字节可复现：`TestEncodeSDPEnvMatchesRealClient` 用真实 key + 明文
   产出的 512 hex 与真实客户端完全相同；`TestEncodeSDPEnvRoundTrip` 解回来是那段
   243 字节 JSON。
5. key 派生公式两次独立样本交叉验证一致（见上）。
6. 真实客户端的 env 变量表、`reportEnvBeforeLogin` 请求结构、`device.type` 由
   DMI 推导，均已从二进制与抓包中提取。
7. 三种身份的实际请求序列都已用桩服务器验证（`device` 不发 `reportEnv`、
   `browser` 发、`auto` 跟随能否产出 env），见下节测试。

### 未证实

- **`75500000` 没有被端到端复现或消除。** 实测环境里服务端没开这条策略，无法构造
  「带旧 env 应失败、带新 env 应成功」的 A/B 对照。所以「对齐这两条信号就能过
  `75500000`」是基于机制的**强推断**，不是实测结论。
- 若策略真正判定的字段不是 `x-sdp-env` 而是别的（例如 agent 侧更完整的 env 集，
  或 `endpointStrategy` 下发的 `skip_check_virtualnet_web_resource`），改动还需要
  继续扩展。**判断依据**：策略开启后如果错误码从 `75500000` 变成别的、或仍是
  `75500000`，说明判定点不在这里，需回头查 agent 侧上报。

## 测试

`client/atrust/auth` 下与本改动相关的用例：

| 用例 | 覆盖点 |
|---|---|
| `TestEncodeSDPEnvMatchesRealClient` | 512 hex 真实密文向量，算法不漂移 |
| `TestEncodeSDPEnvRoundTrip` | 解密回 243 字节紧凑 JSON |
| `TestDeriveSDPEnvKeyMatchesRealClient` | （mod, exp, challenge）→ key 三元组 |
| `TestDeriveSDPEnvKeyVariesWithChallenge` | challenge 变化则 key 必变 |
| `TestCollectSDPEnvPrefersPersistedMACs` | 持久化 MAC 优先于本机探测 |
| `TestResolveEnvUsesSuppliedValueVerbatim` | 显式给定值原样透传 |
| `TestResolveEnvBrowserIgnoresSuppliedValue` | browser 模式不用设备 env |
| `TestResolveEnvAutoUpgradesWhenChallengeAvailable` | auto 有 challenge 时升设备身份 |
| `TestResolveEnvAutoFallsBackWithoutChallenge` | auto 无 challenge 时回网页身份 |
| `TestLoginModeDeviceForcesNativeIdentity` | device 模式跳过 `reportEnv` |
| `TestLoginModeDeviceFailsWithoutChallenge` | device 模式产不出 env 时报错 |
| `TestDeviceModeSendsSuppliedEnvOnWire` | 实际发出的 header 值 |
| `TestLoginModeBrowserSuppressesEnv` | browser 模式发出的 header 是网页 payload |
| `TestPreLoginEnvReportRunsWhenRequested` | 网关要求时执行 pre-login 上报 |
| `TestLiveGatewayAntiMITMDataVerifies` | 真实网关下发的 `antiMITMAttackData` 能通过 challenge 与 mitmSig 校验 |
| `TestAntiMITMSignatureCoversFieldValues` | 签名覆盖的是规范化字段值，改 `mitmSig`/任意值即失效，重排版不影响 |
| `TestKernelVersionTruncatesAtDash` | `deviceOsVersion` 只取内核 release 首段 |
| `TestOSReleaseNamePrefersName` | `subOs` 取 os-release 的 `NAME` 而非 `PRETTY_NAME` |
| `TestConfiguredSignKeySurvivesLogin` | `-sign-key` 不会被随机值覆盖 |

`TestDeviceModeSendsSuppliedEnvOnWire` 和 `TestLoginModeBrowserSuppressesEnv` 断言的是
**实际写进请求头的值**，而不只是内部的 `deviceEnv` 标志。这一点很关键：早期的用例只
检查标志位，所以「browser 模式仍然发设备 env」这个 bug 是绿的。

`TestLiveGatewayAntiMITMDataVerifies` 里的 `antiMITMAttackData` 是从真实网关抓的
（未登录的 `authConfig` 响应，`enable=1`）。它的价值在于：如果密钥派生或签名重建
有任何偏移，这两个校验会立刻失败——不必等一次完整登录。

## 复现方法

需要一台能装 aTrust 客户端的机器（或容器）。

### 抓包

```bash
podman run -d --name atrust -h atrust --privileged \
  -p 5901:5901 -p 8080:8080 -e PASSWORD='<vnc 密码>' -e VNC_SIZE=1280x800 -e USE_NOVNC=1 \
  docker.io/hagb/docker-atrust:latest

# 让容器里的 Electron 打开 net-log（改 vpn-config.sh 的 vpn_ui()）：
#   $VPN_UI --no-sandbox --log-net-log=/tmp/netlog.json \
#           --net-log-capture-mode=IncludeSensitive
podman cp atrust:/tmp/netlog.json .

# 解析出请求序列与 x-sdp-env
python3 hack/atrust/parse_netlog.py netlog.json --dump-urls
python3 hack/atrust/parse_netlog.py netlog.json --env
```

### 向本地 agent 要 env

```bash
./hack/atrust/grab-sdp-env.sh <网关域名> atrust sdp_env.txt
```

### 抓 AES key（gdb）

在 `EncodeAESPkcs5` 下断点，直接读 key 与明文参数：

```bash
./hack/atrust/extract-env-key.sh atrust sdp_env_key.txt
```

断点函数（mangled）：

```
_ZN7sangfor7encrypt12EncryptUtils14EncodeAESPkcs5ERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEES9_S9_RNS_18context_error_codeE
```

参数：`$rsi` = key（`std::string*`），`$rcx` = plain（`std::string*`），`$rdx` = IV（空）。

## 踩坑记录

记录下来纯粹是为了让后来者少绕一圈。

- **AES key 是 32 字节原始二进制，不是 64 字符 hex 字符串。** 用 gdb `%s` 打印会显示成
  `dvP*R[]RQ\`sCUu` 这种看着像文本的东西——那是 gdb 把二进制当字符串读了，会误导好几轮。
- **`std::string` 的短串数据在对象 `+0x10`（SSO 内联），不在 `data` 指针指向处。**
  按 `%s` 读对象首地址读到的是对象头。
- **断点偏移是 `0xb82 - 0x910 = 0x272`**，不是 `0x552`。
- **agent 会缓存 env 值。** 要让 `EncodeAESPkcs5` 重新执行，必须
  `pkill -9` 掉 aTrustCore 插件进程，或换一个全新 challenge。否则断点永远不触发。
- **gdb 异常退出会残留 int3 断点**，表现为后续 attach 直接 SIGTRAP/SIGSEGV，
  需要 `podman restart` 才能清干净。
- **agent 的本地 API 要求 `Origin` 头**，缺了会返回 `{"code":11119003,"message":"Invalid request."}`。
- **netlog 有进程盲区。** `--log-net-log` 只记录 UI（Chromium）进程的流量；agent 是独立
  进程，它的出站 HTTPS 走 `libNetwork.so`，完全不出现在 netlog 里。据此断言「真实客户端
  不调用某接口」是错的——要先确认那个接口是 UI 发还是 agent 发。
- **早前试过一批看似 key 的常量**（`SangforAtrustSDPSangforSDPAtrust` 等），
  用它们 + MD5/SHA256 派生做 AES 解密，PKCS#7 padding 全都不成立——那些不是 key。

## anti-MITM 请求的签名

网关的 `/controller/v1/public/antiMITMRequest` 要求 `X-Request-Sig`，算法与 `reportEnv`
同一套：

```
X-Request-Sig = HMAC-SHA256(sangforSignatureKey(data), "<path>?<query>" + <body>)
```

其中 `sangforSignatureKey` 就是上面 [AES 密钥派生公式](#aes-密钥派生公式)里那个
`A XOR B`（`client/atrust/auth/anti_mitm.go:114`）。签名输入是**路径 + `?` + 原始 query
串 + 原始请求体字节**，注意别用排序后的 query 或重新序列化的 body。

漏发这个头会得到：

```json
{"code":10000008,"data":{},"message":"interface sig verify failed"}
```

坑在于 **`10000008` 同时用于「检测到 MITM 攻击」和「请求签名校验失败」**，只看 code
会把它误读成真的攻击告警。带上签名后同一请求返回：

```json
{"code":0,"data":{"antiMITMEnable":1,"nonce":"…"},"message":"OK"}
```

`nonce` 由客户端生成（`sangforNonce`），服务端原样回显，用来确认这条链路对端没被替换。
`10000004` 则是 `session not found`，通常在 `needTicket=0` 拿到空 ticket 时出现——
`needTicket=1` 才会下发 73 字节的 ticket。

## 附：环境与证据

分析用的容器是 `docker.io/hagb/docker-atrust`（内含 aTrust 2.5.16.20 客户端），
`--privileged` 运行，可选 noVNC。抓包证据包括 Chromium 全量 net-log（含
`x-sdp-env` 原文与完整请求序列）与 agent 返回的 256 字节 `encryptEnv`。

这些原始证据（net-log、gdb 日志、中间版本二进制、Ghidra 工程）体量较大且含环境
相关信息，未纳入本仓库。
