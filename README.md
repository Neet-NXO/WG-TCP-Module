# wg_tcp

Linux 内核模块：把 WireGuard 的 UDP 传输透明转换成 TCP 形态，绕开运营商对 UDP 的限速和 DDoS 清洗的误杀，并在弱网下自动修复丢包、稳定速率。

两端加载模块，WireGuard 照常启动即可。不改 WireGuard 配置，不改 MTU，不需要额外进程。

## 一键安装

**两端都要装，先装服务端。** 按机器所在的网络选一条，用 root 运行。两条命令装的是同一个版本，可以一端用国内的、一端用海外的。

**海外服务器**（直连 GitHub）：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Neet-NXO/WG-TCP-Module/main/install.sh)
```

**国内服务器**（加速地址，全程不连 GitHub）：

```bash
bash <(curl -fsSL https://gh-proxy.com/https://raw.githubusercontent.com/Neet-NXO/WG-TCP-Module/main/install.sh) --cn
```

国内备用，上一条连不上时用：

```bash
bash <(curl -fsSL https://ghproxy.net/https://raw.githubusercontent.com/Neet-NXO/WG-TCP-Module/main/install.sh) --cn
```

装完照常启动 WireGuard，例如 `wg-quick up wg0`。

脚本会装好编译依赖（用系统自带的软件源）、编译模块、注册 DKMS（内核升级后自动重编）、设为开机加载并立即生效。不需要 Rust 编译器。重复运行就是升级或改配置。

加速站是第三方公益服务，可能变慢或失效。安装包下载后会核对 SHA-256，但 `install.sh` 本身也来自加速站，介意的话先下载下来看过再运行。

选项加在命令末尾：

| 选项 | 作用 |
|---|---|
| `--cn` | 只从加速站下载安装包。不加时先试 GitHub，不通再自动换加速站，会多等几秒 |
| `--ports 51820` | 用户态 WireGuard（wireguard-go 等）的端口；内核自带的会自动识别，不用填 |
| `--polite` | 与其他流量共用线路时礼让，不抢带宽 |
| `--set hold_ms=300` | 设置其他[参数](#参数)，可重复 |
| `--no-load` / `--no-autoload` | 不立即加载 / 不设开机加载 |

**防火墙**：云安全组和上游防火墙要放行 WireGuard 端口的 **TCP**（如 TCP/51820）。本机的 iptables/nftables 不用改，它们看到的仍是 UDP。

**确认生效**，看到 `established` 就是已经在走 TCP：

```bash
$ cat /proc/net/wg_tcp
10.1.0.1:46821 -> 10.3.0.1:51820 established mss 1460 connects 1 resets 0
  path: rtt 50000/50029/49 us ... loss 1.61% link 1.02% bw 11995 KB/s ... cruise
  tx: data 22833 parity 2582 retx 45 ...
  rx: ... fixed 202 lost 0 ...
```

`fixed` 是 FEC 直接恢复的包数，`lost` 是最终没能修复的包数。

### 卸载

安装时已在本机存了一份卸载脚本，国内海外都一样，不需要联网：

```bash
bash /usr/src/wg-tcp-*/uninstall.sh
```

也可以在线运行：

```bash
# 海外
bash <(curl -fsSL https://raw.githubusercontent.com/Neet-NXO/WG-TCP-Module/main/uninstall.sh)
# 国内
bash <(curl -fsSL https://gh-proxy.com/https://raw.githubusercontent.com/Neet-NXO/WG-TCP-Module/main/uninstall.sh)
```

立即停用模块并清除 DKMS 注册和配置，WireGuard 恢复为 UDP。它不动 WireGuard 本身，也不删除编译依赖。**两端都要卸载。**

### 环境要求

- 内核 5.15 ～ 7.4：5.15、6.1、6.8、6.12、6.18、7.0 上实际运行过，7.4 仅验证编译
- x86-64。arm64 只验证过代码生成，没有运行过
- 脚本在 Ubuntu 24.04 和 Debian 13 上测试过，RHEL 系和 Arch 有支持但未测试
- 支持用 clang 编译的第三方内核，脚本会自动安装 clang。在 XanMod 6.18.8（x64v3）上测试过
- 编译需要内核头文件，脚本会自动安装。内核太久没升级、软件源里已经没有对应头文件时（Debian、Ubuntu），脚本会自动装上最新内核，并为它装好模块，最后询问是否重启
- 不能装在 LXC、Docker 等容器里，要装在宿主机上
- 开启 Secure Boot 的机器需要登记 DKMS 的签名密钥（`mokutil --import /var/lib/dkms/mok.pub`）

从源码安装：`make dkms-install && make autoload && modprobe wg_tcp`，需要 gcc、dkms、python3、内核头文件和 rustc 1.88 以上（`rustup target add x86_64-unknown-none`）。**内核不需要**开启 Rust 支持；rustc 只在安装时用到，之后内核升级重编不再需要。

## 效果

100 Mbps、50 ms RTT（另注除外），内层单条 TCP（CUBIC），原生 WireGuard → 加载模块：

| 场景 | 吞吐 (Mbps) | UDP 业务丢包 | 下载 20 MB |
|---|--:|--:|--:|
| 丢包 1% | 2.7 → **85** | 1.1% → **0** | >60 s → **2.4 s** |
| 丢包 5% | 0.9 → **76** | 5.1% → **0** | >60 s → **2.5 s** |
| 丢包 10% | 0.5 → **67** | 10% → **0** | >60 s → **2.9 s** |
| 丢包 20%（50 Mbps，80 ms） | <0.1 → **24** | 20% → **0** | >60 s → **7.5 s** |
| 突发丢包 2.4% | 3.2 → **74** | 2.3% → **0** | >60 s → **2.8 s** |
| 移动网络（20 Mbps，抖动 + 2% 丢包） | 1.2 → **15** | 2.2% → **0** | >60 s → **11.4 s** |
| 跨洋（200 Mbps，200 ms，1%） | 0.6 → **144** | 1.0% → **0** | >60 s → **7.1 s** |
| 运营商把 UDP 限到 10 Mbps | 9.6 → **89** | 47% → **0** | 17.7 s → **2.2 s** |
| UDP 被完全封锁 | 不通 → **89** | – | 不通 → **2.2 s** |

10 Gbps、20 ms RTT，单条连接稳态（Gbps）。只反映协议能否用满线路，不代表某台机器的处理能力：

| 场景 | 原生 + CUBIC | 原生 + BBR | 模块 + CUBIC |
|---|--:|--:|--:|
| 无丢包 | 9.2 | 9.1 | 9.0 |
| 丢包 1% | 0.006 | 8.5 | **8.2** |
| 丢包 5% | 0.002 | 5.1 | **7.1** |
| 缓冲很浅（2 ms） | 2.6 | 8.8 | **8.6** |

**与其他流量共用线路**时，模块默认会尽量多占带宽。隧道晚 3 秒加入时分到的份额（内层 CUBIC）：

| 线路 | 对手 | 原生 | 模块 |
|---|---|--:|--:|
| 200 Mbps | CUBIC | 19% | **62%** |
| 200 Mbps | BBR | 10% | **30%** |
| 50 Mbps，缓冲浅 | BBR | 7% | **41%** |
| 10 Gbps | CUBIC / BBR | 未测 | 14% / 7% |

其他要点：

- **满载延迟**：同一隧道里跑下载时，另一条小包流的 p99 延迟在 500 ms 缓冲的线路上从 519 ms 降到 32 ms
- **干净线路没有好处**：吞吐低约 1%～2%（包头多 20 字节，加上少量冗余），CPU 开销也更高
- **内层已经用 BBR 时**：BBR 本来就不怕丢包，轻度丢包下吞吐与原生持平或略低，5% 以上才明显更快；换来的是 UDP 业务零丢包

数据来自可复现的虚拟时钟测试平台，见 [bench/](bench/README.md)。第一张表每项取 2 次平均，另外两张每项只测一次，波动约一成；真实线路的数值会有出入。

## 升级现有部署

- **先装服务端再装客户端**。服务端加载后，没装模块的客户端仍按 UDP 正常工作
- 会话进行中加载也可以，会无缝切到 TCP
- 只在主动发起连接的一端加载、对端没有模块时，新建的隧道**连不上**（不会悄悄退回 UDP）
- 两端版本要一致，0.2 与 0.1 互不兼容
- 临时关闭：`sysctl net.wg_tcp.enabled=0`，按 netns 生效

## 参数

默认值适合绝大多数情况。带 * 的只能在加载时指定，其余可在 `/sys/module/wg_tcp/parameters/` 实时修改。

| 参数 | 默认 | 说明 |
|---|---|---|
| `fec` | 1 | 0 关闭；1 按丢包率自适应；2～16 固定每组校验包数 |
| `arq` | 1 | 丢包重传 |
| `ordered` | 1 | 修复期间保持同一内层流的顺序 |
| `pace` | 1 | 拥塞控制、平滑发送、按流公平排队 |
| `aggressive` | 1 | 与其他流量共用线路时尽量多占带宽；0 为礼让。与自己的其他业务共用出口时，它们也会被挤，可设为 0 |
| `gso` | 1 | 排队的包合并成大段交给网卡切分 |
| `classify` | 1 | 识别内层 UDP，使其不等待修复 |
| `hold_ms` | 600 | 等待修复的最长时间 |
| `auto_mtu` | 1 | 路径放不下时自动调低 WireGuard 接口 MTU |
| `ports`* | – | 用户态 WireGuard（wireguard-go 等）的端口，如 `ports=51820` |
| `window`* | 131072 | 每流每方向最多缓存的包数（按需增长） |
| `mem_mb`* | 内存的 1/16 | 缓存总上限 |

## 限制

- **不能经过会终结 TCP 的设备**（四层/七层代理，或以代理方式回源的高防）。线上不是真正的可靠字节流，只是形态和状态机合法。普通路由、NAT、有状态防火墙没有问题
- WireGuard 监听端口对应的 TCP 端口会被模块接管，不能再跑别的 TCP 服务
- 不是抗审查工具，没有隐藏协议特征
- 路径上的观察者可以从附加头里看出隧道内的包如何分属不同的流（内容仍是加密的），原生 WireGuard 不暴露这一点；用 `ordered=0` 可以关闭，代价是弱网下内层 TCP 的吞吐

工作原理见 [docs/DESIGN.md](docs/DESIGN.md)。

## 许可证

GPL-2.0，见 [LICENSE](LICENSE)
