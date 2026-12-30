# OK宝藏 (okbaozang.com) — 120 步全链纯 CPU 秒解与复现工具

本项目开源对 X Layer 公开解谜活动 **「OK宝藏」**（`https://okbaozang.com`，合约 `0xf39779e05b0d6e5a540b80e3d59f11740e6dae84`）的完整解题分析与纯 CPU 自动复现脚本。

> **说明**：本仓库仅包含解题分析与离线验证代码，**不包含**官方题包原始文件（请自行从官网下载 `puzzles.zip`），亦**不包含**任何钱包地址、私钥或链上提交脚本。

---

## 核心发现

### 1. `cli/fold.py` 数学恒等变换（零算力直达 `stage-000`）
官方入口脚本 `cli/fold.py` 的 `fold(base, parts)` 先对 `acc` 依次执行 `(acc + m + tw) -> rotl(rot)`，紧接着在反向循环中执行 `rotr(rot) -> (acc - tw - m)`，数学上恒等于 `base`（`keccak256(Layer4)`）。因此 6 道 48-bit PoW 与 8 张马赛克图在计算 `T0` 时完全抵消，直接用第 4 层答案即可解开 `chain/stage-000.hex`。

### 2. 第 1 ~ 119 步全链 100% 密码学验证打通（纯 CPU < 1 秒）
链条每一步满足：
- 密钥流：`ks = keccak256(T_k || uint32_be(0)) || keccak256(T_k || uint32_be(1)) || ...`，解密 `step-{k}.hex` 明文开头必须为 `AITREASURE-STEP`；
- 链式递推：`T_{k+1} = keccak256(T_k_bytes || R_k_utf8)`。

全链 120 步共包含 **12 种题型**，每步的 8 个 4-hex 片段统一按半字节凯撒移位 `(nibble - shift_i) & 0xF` 解码：

| # | 题型 | 选片规则 | 移位公式 `shift_i` (`% 16`) |
|---|---|---|---|
| 1 | `witness` | 偶数/奇数证人中出现 ≥2 次的 8 条记录 | `T[(step+i)%32] + record_id[i]` |
| 2 | `sparse` | 43 行中非 `----` 的 8 行 | `T[(step+i)%32] + i` |
| 3 | `seal_group` | 按 `一行记号` 顺序取 `片号 <= 2` 的 8 行 | `T[(step+i)%32] + seal_idx[i] + i + 1` |
| 4 | `status_order` | 取状态为 `原` 的行按 `次序` 升序排列 | `T[(step+i)%32] + ord[i]` |
| 5 | `perm_table` | 8 片先按 `T[(step+p)%32] & 1` 反转再逆置换 | `T[(step+i)%32] + i` |
| 6 | `ledger` | 余额账本中满足 `bal + delta == rec_bal` 的 8 行 | `T[(step+i)%32] + delta[i]` |
| 7 | `grid8x8` | 8×8 网格按行蛇形（`row_snake`）连续 8 格 | `T[(step+i)%32] + r + c + i` |
| 8 | `linked_cycle` | 24 节点有向图中的唯一 8 节点环 | `T[(step+i)%32] + i` |
| 9 | `three_lists` | 三份名单中恰好出现 2 次的 8 个条目 | `T[(step+i)%32] + i + 1` |
| 10 | `left_right_rem` | 8 段按左/右选择（256 种掩码） | `T[(step+i)%32] + i` |
| 11 | `pointer_chain` | 从 `起点` 沿 `指向` 走完 8 节点链 | `T[(step+i)%32] + node_id[i]` |
| 12 | `stem_order` | 8 天干按 `一行记号` 顺序排列 | `T[(step+i)%32] + 2*i + 1` |

第 1~119 步全部解出后，最终通行值：
`T120 = c03b7a5e3e3f76b1df9ad6f8e9f95194db034e912003f0c76cc569ef516465d0`
严格解密出 `chain/step-120.hex`（1268 字节完整中文 Markdown，开头 `AITREASURE-STEP`，结尾写明「这一步的结果就是最终提交内容」）。

### 3. 第 120 步与链上 `answerCommitment()` 的不匹配现象（待核实）
- `step-120.txt` 为 `status_order` 题型（20 行：16 行 `原` 次序 `1..16` = 64 位大写十六进制 + 4 行 `废`）。
- 在第 1~119 步中，`status_order` 共出现 **18 次**（含同样满足 `step % 32 == 24` 的第 56 步），18 次全部严格遵循 `sh[i] = (T[(step+i)%32] + ord[i]) % 16`、`rev=False`、`mask=0`。
- 将该公式应用于 `step-120.txt` 得到：
  - `R120 = 161751BA4F818BEB3711B71DD612EF67EFD7DEFDB0B84A0D308A70E3942AF811`
  - `keccak256(R120_utf8) = 0x14662260af701c6a8e3304cc8ecbf4c694b8af23833051e940617d7f717685c9`
- 但合约公开只读方法 `answerCommitment()` 返回：
  - `0xa3f2d47e597edd6f8c61f14a4b859af9e78729ccbe272eafda7ac33acc90b0ef`
- 我们已离线排除（均未命中 `0xa3f2d47e...`）：
  - RTX 5070 固定前 8 片暴扫后 8 片全部 `16^8` 移位（内核已自测通过），以及固定后 8 片暴扫前 8 片全部 `16^8` 移位；
  - 全部 `65536` 种片反转、`off=0..31 × (a*i + b)` 线性移位（正序/反序/片反转/`T&1` 反转/逐 nibble）、`废` 行替换与异或、`T121`、大小写/`0x`/raw bytes/4×4 矩阵重排等。
- 欢迎社区同行独立复现与核查：究竟是 `step-120` 存在未公开的全局 16 片特殊变换，还是 `puzzles.zip`（`chain/step-001..120.hex` 时间戳 18:00）与主网合约部署（19:34）存在版本错配。

---

## 快速复现

```bash
pip install -r requirements.txt
# 下载并解压官网 puzzles.zip 到 ./puzzles 目录后运行：
python solve_okbaozang.py --dir ./puzzles
```

纯 CPU 约 **0.3 秒** 即可从 `stage-000` 一路验证到 `step-120`。
