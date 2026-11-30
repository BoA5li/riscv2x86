# Phase222：原机器分析中的映射表读取与有界入口区域

基线：Phase221 e03bc252753500b9d9d98cc7bcbd2ef4cb955799。

## 实质修订

1. 保留原 ELF 符号声明字节及其缺口。另由当前映像的可执行文件映射推导候选入口区域，要求全部保留路径结构闭合或存在明确的待证明调用出口。逐一核验指令边界、映射和其他函数入口屏障；默认最多尝试 32 个前缀、额外 512 字节，仍受原函数总预算限制。不是固定加六字节，也不是扫描到第一个 ret 或下一个符号后认定函数范围。
2. 候选区域使用同一个原 SLEIGH 解码与 CFG。只有满足条件才产生 machineRegionAnalysis；声明范围、原始 gaps、functionExtentVerified=false 均保留。新的帧引理绑定实际机器区域、代码摘要和原符号主体；不把“机器入口区域闭合”冒充“符号范围已修复”。
3. 有界 LOAD 仅能读取当前完整 ELF 中同时由唯一文件节和 PT_LOAD 映射支持的非可写字节。检查权限、范围、文件偏移一致性、重叠映射、写入型别名、重定位写入范围和打包重定位。不解释重定位后的值，不读取任意可变内存。任何可能地址不合法时整个加载结果保持未知，不能挑选合法子集。
4. 继续使用原有限值运算、符号扩展和 CFG 目标边界检查。表项变化使图像身份与证据变化，即使指令字节完全不变也不能复用旧证明。调用和未知用户操作清除静态只读内存可用状态。
5. 进入原帧分析和原工程机器清单，并经原独立检查重新派生。程序证据记录区分声明代码摘要与实际分析代码摘要。没有另设翻译路径，没有按 GMP 函数名称、表地址或字节串挑选策略。

## 证明范围必须明确

只读数据取值属于“记录映像、非可写映射与字节保持不变”模型。此环境前提现已列入正常帧合同；它不是自然运行中映像未变的证明。真实装载、并发或映射变化仍需原程序级环境与运行证据消解，不能从 ELF 的静态属性直接推成完整运行证明。

可写表、受重定位影响的表、越界或部分合法的目标集合继续未决。本轮不承诺当前 GMP 两张表必然符合只读条件；结果会报告 imageReadRejections 和具体原因。普通指针写入也不会因此获得对象隔离证明。

完整机器 ABI、对象生命周期/边界/别名、实际动态槽绑定、外部效果、程序级证明生产与消费、实例执行覆盖及 L3 意图验证尚未全部闭合。本轮不承诺完整 L0–L3 通过。原声明区域的缺口可以仍然存在，同时另一个机器区域产生有效的局部前提；两者不是矛盾。

## 通俗理解

20 个源端函数和 18 个目标端函数是同一个种子入口的调用依赖，不是 38 个种子。优化、内联、辅助例程选择和 ISA 实现差异可以导致数量不同，不能仅凭数量判断翻译遗漏。

C 中的 switch/函数指针由原程序编译器生成机器跳转。此工具评估编译后的机器控制，不重写这些 C 代码。内联汇编的任意间接跳转是另一问题：原结构化控制流翻译仍要求其语义合同，不支持的情形明确拒绝；机器表取值能力不等于已实现任意跨 ISA 间接跳转翻译。

## 1. 获取与版本检查

在原可运行回归的 Python 环境中逐块执行。先恢复现有 PHASE216_PARENT，每块成功后再继续。

```bash
export REPO=/root/src/poc_trans/path_b/riscv2x86
test -s "${PHASE216_PARENT:?请先恢复原实验目录}/proof-analysis-inputs/manifest.json"
```

```bash
git -C "${REPO:?}" fetch origin phase222-mapped-machine-regions
```

```bash
PHASE222_TOOLING=$(mktemp -d "${REPO:?}/experiment/results/tooling-phase222-XXXXXX") && export PHASE222_TOOLING
```

```bash
git -C "${REPO:?}" worktree add --detach "${PHASE222_TOOLING:?}" origin/phase222-mapped-machine-regions
```

```bash
export PYTHONPATH="${PHASE222_TOOLING:?}/pytools"
export PYTHONDONTWRITEBYTECODE=1
git -C "$PHASE222_TOOLING" rev-parse HEAD
```

## 2. 原回归与新增反例

```bash
python3 - <<'PY'
import os
import re
import subprocess
import sys
from pathlib import Path
root = Path(os.environ['PHASE222_TOOLING']).resolve(strict=True)
paths = re.findall(r'^          (pytools/tests/\S+\.py)$', (root / '.github/workflows/phase222-mapped-regions.yml').read_text(), re.M)
if len(paths) != 50 or len(set(paths)) != 50 or not all((root / p).is_file() for p in paths):
    raise SystemExit('Regression selection invalid')
raise SystemExit(subprocess.call([sys.executable, '-m', 'pytest', '-q', '-rs', *[str(root / p) for p in paths]]))
PY
```

保留实际通过、跳过和失败数量。不得因为新增分析更强，就删除不利反例或跳过原检查。

## 3. 原库派生与独立检查

输出目录必须不存在，已存在时换成 02 等后缀。

```bash
export PHASE222_PARENT="${PHASE216_PARENT:?}/phase222-mapped-regions-01"
```

```bash
python3 "${PHASE222_TOOLING:?}/experiment/verify_program_machine.py" --manifest "${PHASE216_PARENT:?}/proof-analysis-inputs/manifest.json" --function __gmpn_sec_powm --output "${PHASE222_PARENT:?}"
```

该原工具依次执行分析、缓存检查、零缓存检查，并比较检查输出；任一步失败即停。不会执行语料二进制，不修改原库，不覆盖旧记录。

## 4. 结果核查

```bash
python3 -m json.tool "${PHASE222_PARENT:?}/summary.json"
```

请提供 summary.json、machine-analysis.json 和三份 *-profile.json，或粘贴其摘要。无需再次上传库 Base64。

重点字段：

- machineRegionEvidence、declaredRegionGaps、declaredExtentEvidence：声明范围与实际分析区域分别是什么，是否越过函数入口屏障，局部证明绑定哪一个区域。
- indirectControlTargets、imageReadEvidence、imageReadRejections：是否所有可能表项地址均被核验；仍未决是可写、映射、重定位、预算还是非法目标造成。
- normalControlFlowClosed、normalFrameContract、consumedNormalFrameCallCount：基础控制是否推进，是否仍被对象隔离或动态绑定阻塞。
- semanticApproval、programProofProduced：本工具仍应为 false；静态机器前提不等同正式程序验收。

本地执行环境不可用时由远端 CI 校验本轮代码。CI 不含用户原始 GMP 库，不能替代以上原库复验。全仓库旧接口检查也应与本轮回归分开记录，不能把一组回归成功称为全部检查通过。
