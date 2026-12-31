# 测试平台

每个用例跑在独立的 User Mode Linux 虚拟机里，使用**虚拟时钟**：时间只在 CPU 空闲时前进，因此结果只取决于协议行为，与宿主机快慢无关；`netem` 使用固定随机种子，丢包序列可复现。

```
c ── r1 ══════ r2 ── s        r1/r2 出口：瓶颈队列（tbf）→ 对端侧时延与丢包（netem）
```

```bash
bench/setup.sh --deps     # 首次：装依赖，编译 UML 内核（约 5 分钟）
bench/build.sh            # 为该内核编译模块
bench/bench.py run -v udp -v wg_tcp -s loss5,burst          # 对比原生与模块
bench/bench.py run -v wg_tcp -v nofec:fec=0 -s all -n 3 -o out.json
bench/bench.py report out.json
bench/bench.py run -v udp -v wg_tcp -s cpu -w down -j 1     # 每包 CPU 开销
```

场景定义在 `scenarios.py`，指标含义：

| 列 | 含义 |
|---|---|
| up s | 接口启动到第一个 ping 通 |
| down / up / 4x | 单流下行、单流上行、4 流下行的 TCP 有效吞吐（内层 CUBIC） |
| CoV | 每 0.5 s 吞吐的变异系数，越小越稳 |
| load p50/p99 | 满载时另一条小包流的单向延迟 |
| wire/good | 线上字节 / 有效字节，含全部包头、冗余与重传 |
| 1M / 20M | 下载 1 MB / 20 MB 的完成时间，60 表示超时 |
| rr / cbr | 游戏类（100 pps）与视频类（链路 20%）UDP 流的丢包与延迟 |

`results/matrix.json` 是 README 中数据的原始结果（每场景 2 个随机种子，`report` 可还原表格）。

# 功能测试

```bash
tests/run.py              # 21 项，UML
tests/run.py --debug      # 同上，KASAN + lockdep + kmemleak（linux-<版本>-debug，配置见 uml-debug.config）
tests/vm.sh 6.8.0-163-generic 7.0.0-56-generic 3 20    # 两台 QEMU 虚拟机，发行版内核，3% 丢包
WGT_BENCH_KVER=5.15.227 tests/run.py                   # 换内核版本
```
