# bgp-route-policy-handoff-validator

边缘路由集群在同一时间窗口内进行 **策略代次替换、聚合前缀调整、Route Reflector 重启、上游撤销和延迟旧更新重放**。本仓库是一个零第三方依赖的 Python 确定性验证器：它在进程内建模 BGP 控制面、RR 层级、前缀聚合、策略代次、墓碑/版本围栏、隔离队列、受保护回退路径和数据面转发，并用同一故障剧本比较“安全交接平面”和“缺少围栏的朴素平面”。

它不连接真实路由器，也不发送 BGP 报文；所有时间、事件和流量都是确定性的。核心状态机和门禁可作为生产 BGP 变更方案的设计与测试基线。

## 一分钟运行

```bash
# 编译 + 15 个 unittest + seed 7 快速验收
./run_checks.sh

# 默认安全场景，输出 artifacts/bgp-route-handoff-report.json
python3 validate.py run --seed 7

# 故意关闭代次/墓碑/聚合一致性防护的负对照；门禁失败时退出码为 1
python3 validate.py run --no-mitigation --no-replay

# 多种子安全战役 + 朴素负对照，输出完整验收报告和 result.json
python3 validate.py acceptance --seeds 7,11,23,76338
```

Python 3.8+ 即可；当前环境使用 Python 3.14 验证。无需安装依赖或联网。

## 当前默认结果

默认 seed `7` 的确定性剧本覆盖题目给出的 26 个时间点。安全平面最近一次 RIB 变化在 `6300ms`；从首个策略变更 `1000ms` 算起收敛时间为 `5300ms`，从 RT1 重启故障 `3000ms` 算起为 `3300ms`，均低于 `8000ms` 上限。

| 门禁 | 阈值 | 安全平面实测 | 结果 |
| --- | ---: | ---: | --- |
| 每个目的地唯一确定最佳路径与聚合一致性 | 重放一致、无顺序依赖、聚合/成员同路径 | 签名一致；40 组聚合/成员比对全部一致 | PASS |
| 转发环 | 0 个环包/最终环 | `loops=0`，最终扫描无环 | PASS |
| 黑洞/上游黑洞 | 0 | `blackholes=0`、`upstreamBlackholes=0` | PASS |
| 已撤销路由复活 | 0 | 复活 0；5 个延迟旧更新全部被墓碑/版本围栏拒绝 | PASS |
| 新旧策略跨 RR 层级混用 | 0 | 混合安装 0、导出代次不匹配 0、最终隔离队列空 | PASS |
| 收敛时间 | ≤ 8000ms | 首次变更后 5300ms；关键故障后 3300ms | PASS |
| 业务丢包率 | < 0.1% | 5776 个关键流包，丢失 0，比率 0 | PASS |
| CPU / 待处理更新 / 状态内存 | 150 单位/100ms；300；65536B | 高水位 150 / 210 / 42672B | PASS |
| 未受影响前缀稳定 | 路径不变、零丢包 | `203.0.113.0/24` 的 2888 个探针全部送达，4 条流路径不变 | PASS |

8 条关键流以 10ms 间隔采样 `0..7210ms`，每条 722 包，总计 `8 × 722 = 5776` 包。另有 4 条访问未受影响前缀的稳定流，共 2888 个探针。

同一剧本下的朴素平面会真实复现题述故障：`2256/5776` 丢包（约 `39.06%`）、`1296` 个环包、`960` 个黑洞包，并且 5 个旧聚合/旧具体前缀在回滚后重新进入多个路由器 RIB；因此验收门禁不是恒真检查。

## 拓扑与前缀计划

```text
U1 ── BR1 ── RT1 ── RL1 ── E1/E2
│    │  ╲  │  ╲  │  ╱
└── BR2 ── RT2 ── RL2 ── E3/E4
     └──── 互连/冗余链路 ────┘
```

- `U1`：上游源；`BR1/BR2`：边界路由器；`RT1/RT2`：核心 Route Reflector；`RL1/RL2`：聚合层 Reflector；`E1..E4`：边缘路由器。
- 旧聚合计划：`172.16.0.0/16` 与 `172.16.1.0/24`..`172.16.4.0/24`。
- 新聚合计划：`10.0.0.0/20` 与 `10.0.1.0/24`..`10.0.4.0/24`；`/24` 均为 `/20` 的更具体前缀。
- 未受影响前缀：`203.0.113.0/24`，使用避开 RT1 的固定保护路径。

时间线严格按题目事件回放：BR1/BR2 先切 gen2，RT1 切换后执行聚合调整，RT2/RL1/RL2 依次切换；RT1 在 `3000ms` 重启、`4200ms` 恢复；E1..E4 在 `3400..4000ms` 完成 gen2；`3600ms` 撤销旧计划；`4400ms` 和 `6600ms` 分别注入 3 个和 2 个延迟旧更新；`5000..6300ms` 按 BR→RT→RL→E 顺序回滚 gen1。

## 安全协议机制

- **单调策略代次**：每个路由器只有一个原子可见的 `policy_gen`（`1` 或 `2`）。导入路由携带发送方策略代次；与本地代次不一致的更新进入按对端/前缀键控的隔离队列，不安装、不参与选路、不导出。路由器切换代次时只接纳匹配新代次的隔离项，其余旧代次项丢弃并由新的当前状态更新替换。
- **撤销墓碑与版本围栏**：每个撤销记录保存 `(prefix, version)` 高水位。旧版本更新在入站和选路两个位置都会被拒绝或从 Adj-RIB-In 驱逐；RT1 重启恢复后先与邻居同步墓碑，再接收全量重同步，因此 `3600ms` 的撤销不会因 `3000..4200ms` 重启窗口丢失。
- **聚合-具体一致性锚点**：gen1 使用确定性锚点 `BR1`，gen2 使用 `BR2`。选路键首先比较路由根边界是否等于当前代次锚点，再比较 local-pref、AS/path 长度、链路时延和路由器 ID。聚合前缀与其覆盖的具体前缀因此选择同一根边界；`INV-1` 逐路由器比对聚合前缀与 4 个成员 `/24` 的 `root`、下一跳和完整路径，默认剧本共 40 组且无分歧。
- **无环转发**：控制面使用 path vector 环检查（接收路径包含本节点即拒绝）和水平分割（不向最佳路由来源邻居回播）；数据面每个包执行最长前缀匹配并记录完整转发路径，TTL/重复节点检测环。
- **中断期保护路径**：每个非上游路由器预置 generation-neutral 的 fallback 路由；只有不存在可接受的当前代次候选时才安装。未受影响前缀使用固定 pinned 路径，避开重启的 RT1。保护路由是本地状态，不作为跨代次 BGP 策略导出。
- **有界控制面资源**：CPU 按 `100ms` 窗口计量；窗口配额耗尽时更新消息顺延到下一窗口，形成背压。待处理更新、隔离表、Adj-RIB-In、Loc-RIB、墓碑和事件队列均有报告高水位；内存按逻辑状态条目和报文编码规模估算，硬门禁为 `65536` 字节。
- **确定性与负对照**：相同 seed 和事件脚本两次运行产生相同最终 RIB 签名。`--no-mitigation` 关闭代次门、墓碑过滤、聚合锚点和保护路径，用于证明检查器能检出真实故障。

## 代码结构

```text
bgp_handoff_validator/
  model.py        # Limits、Route、Tombstone、Flow、PacketOutcome、CheckResult
  prefix.py       # IPv4 前缀包含与最长匹配
  topology.py     # 拓扑、链路时延、前缀计划、8+4 条流量流、26 个时间点
  router.py       # 代次状态机、隔离队列、墓碑、选路、环检查、转发下一跳
  simulator.py    # 离散事件堆、消息传播、CPU/队列/内存计量、流量采样
  verifier.py     # INV-1..INV-9 不变量、聚合一致性与最终转发扫描
  scenario.py     # 单次确定性场景、重放比较、多种子验收战役
  cli.py          # run / acceptance 命令和 JSON 输出
  __main__.py     # python3 -m bgp_handoff_validator
tests/
  test_validator.py  # 15 个 unittest：前缀、端到端门禁、聚合一致性、负对照、CLI、预算
validate.py       # 根入口
run_checks.sh     # compileall + unittest + 快速验收
pyproject.toml    # 标准库零依赖打包元数据
docs/DESIGN.md    # 状态机、证明思路和生产落地映射
artifacts/        # 运行生成的 JSON 报告与 result.json
```

## 作为库使用

```python
from bgp_handoff_validator import run_scenario, run_acceptance

report = run_scenario(seed=7, mitigation=True, replay=True)
assert report["pass"]

campaign = run_acceptance(seeds=(7, 11, 23, 76338))
assert campaign["pass"]
```

也可以直接驱动模拟器：

```python
from bgp_handoff_validator.simulator import Simulation

sim = Simulation(seed=7, mitigation=True).run()
print(sim.last_rib_change_at, sim.mechanisms, sim.traffic_summary())
```

## 生产落地映射

本验证器是协议逻辑 oracle，不是真实 BGP 实现。接入现网时应把内存事件替换为 BGP OPEN/UPDATE/WITHDRAW、BGP Add-Path/version vector、Route Reflector 策略和真实 FIB 下发，并将这里的规则映射为：

- 策略变更使用配置 generation/transaction ID，按 BR→RR→RL→Edge 的层级分批原子提交，避免跨层半新半旧。
- 路由携带单调 `route-version` 或 withdrawal epoch；RR 重启后通过 session resync、GR/LLGR 或控制器墓碑台账恢复高水位。
- 聚合路由配置 `aggregate-address` 与聚合感知策略；对聚合和成员具体前缀使用相同 community/local-preference/锚点约束，并在控制器中做一致性校验。
- 下发 FIB 前运行环路/黑洞静态分析；设备侧启用 uRPF、BGP loop prevention、路径最大跳数和告警。
- 控制面队列、CPU、RIB/Adj-RIB/隔离缓存设置硬上限和背压；变更窗口内持续采集收敛时间、丢包、流路径和资源高水位。

更详细的状态机和不变量论证见 [docs/DESIGN.md](docs/DESIGN.md)。
