# Phase219：机器帧合同生产、核验和原控制图消费

基线：Phase218 `e49995cee5b335c7d6e4f98a657bc5663d723d5c`。

## 修订原因与实现范围

Phase218 已连接静态转移身份，但 `program_machine_cfg._transfer()` 对所有调用清空状态，所有返回行为均为 unknown，尾出口与不返回调用没有可消费的证明生产者。真实记录中第一次本地 redcify 调用后，后续 22 个调用点的 SP 均未知。

本轮增加通用的 **正常执行下的整数寄存器机器帧引理**。所有指令和微操作仍来自原 `program_machine_inventory` 的 SLEIGH 解码；未增加翻译路线，也不按种子、函数名称、反汇编文本或测试用例选择语义。

- 递归展开精确图像内可定位的被调用函数；默认预算为 64 个函数、12 层、256 KiB 代码，每函数帧相对位移上限 1 MiB。递归环、间接目标、缺少定义和预算耗尽均保留明确缺口。
- 对结构化 P-code 进行有限高度的保守数据流分析，跟踪入口 SP、返回继续地址、GPR 身份和精确栈单元。保留全部条件路径；合流不一致扩大为未知；部分写入使重叠值失效。
- 证明正常返回的 SP、继续地址及被调用者保存 GPR 关系；检测返回槽破坏、保存寄存器破坏、栈未恢复、重叠栈写入和未证明隔离的非局部写入。函数代码中存在未解释的重定位时，不会从装载前字节授予帧合同。
- 原仿射 SP 证明与新帧证明按知识合并：未知不覆盖已知，确定值冲突时拒绝。新引理未覆盖的表达式不会删除原有效 SP 证据，也不会把 SP 单项证据冒充保存状态证明。
- 调用进入条件还须满足实际微操作生成的继续地址、调用栈对齐，以及被调用帧位于调用者入口控制帧下方的边界关系。帧位移预算避免跨层模地址回绕被误当作内存不相交；超限明确未决。仅对确切机器地址绑定且引理成立的调用保留已证明状态。
- 对完整正常控制图中无正常返回路径的函数产生 noNormalReturn 引理。它不证明会终止、会成功退出、异常行为正确或满足 L3。名称和 noreturn 声明不能代替该证明。
- 对尾转移检查进入子函数前的入口 SP、返回地址和保存 GPR；尾参数、完整内存效果及完整 ABI 仍为单独义务。
- 普通 PLT 目标的候选函数即使存在、且候选帧引理成立，也不自动成为已绑定合同。候选证明、绑定条件和消费结果分别保留。
- 新生产者直接接入原控制图、原工程机器清单、原正式评估的子事实消费和原独立重派生检查。不能提交 JSON 中的 true 标记授予合同；重新哈希篡改的记录仍会被重派生拒绝。
- 递归分析在一次精确图像派生中复用已解码区域；读取 ELF 元数据使用原只读纯派生接口，避免反复深复制。所有公共检查仍重新检查图像和验证器身份。

## 不能宣称已完成的部分

这是在所记录 ELF 虚拟地址坐标下派生的正常 GPR/栈帧引理，不是完整机器 ABI、内存合法性、异常语义、终止证明或程序验收。实际装载基址、ASLR 以及 PC 相关数据运算与该坐标模型之间的关系尚须在运行映像/环境证明中连接，不能直接宣称覆盖所有装载环境。引理明确列出 ABI 入口栈对齐、有效且指令对齐的继续地址、有效入口返回存储、未修改代码与正常机器执行等入口假设。

任意指针写入不能自动假定与返回槽、保存寄存器区不别名。缺少对象隔离证明时报告 `MACHINE_FRAME_NONLOCAL_WRITE_SEPARATION_REQUIRED`。对浮点/向量保存状态、栈上传参、可变参数、信号/异常/非局部退出等，不能用本轮整数帧引理替代完整合同。递归函数、通用间接调用和叶函数 red-zone 写入也可能保持未决。

本轮对 GMP 不承诺所有调用已闭合。redcify 自身包含依赖调用与指针写入；本轮会自动展开可获得的函数体，并报告依赖为什么无法消费，而不会凭常见库名给予效果。完整 L1 的三上下文精化、对象访问、依赖/装载、输入、自然映像及输出终止域等义务仍需要相应生产者。源排除实例不获得机器执行覆盖；L3 只消费种子已有意图合同，缺失时报告。

## 1. 获取本轮代码

在原 `.venv-l2` 终端逐块执行。先检查变量，失败时停止恢复，不要继续创建输出。

```bash
export REPO=/root/src/poc_trans/path_b/riscv2x86
python3 - <<'PY'
import os
from pathlib import Path
repo = Path(os.environ['REPO']).resolve(strict=True)
value = os.environ.get('PHASE216_PARENT')
if not value:
    raise SystemExit('请恢复原 PHASE216_PARENT，再继续')
parent = Path(value).resolve(strict=True)
if repo not in parent.parents or not (parent / 'proof-analysis-inputs/manifest.json').is_file():
    raise SystemExit('原实验目录或 manifest.json 无效')
print('输入存在：', parent / 'proof-analysis-inputs/manifest.json')
PY
```

```bash
git -C "$REPO" fetch origin phase219-derived-call-contracts
```

```bash
PHASE219_TOOLING=$(mktemp -d "$REPO/experiment/results/tooling-phase219-XXXXXX") && export PHASE219_TOOLING
```

```bash
git -C "$REPO" worktree add --detach "$PHASE219_TOOLING" origin/phase219-derived-call-contracts
```

```bash
export PYTHONPATH="$PHASE219_TOOLING/pytools"
export PYTHONDONTWRITEBYTECODE=1
git -C "$PHASE219_TOOLING" rev-parse HEAD
```

## 2. 执行原工作链及新增正反例回归

```bash
python3 - <<'PY'
import os
from pathlib import Path
import re
import subprocess
import sys
root = Path(os.environ['PHASE219_TOOLING']).resolve(strict=True)
workflow = root / '.github/workflows/phase219-call-contracts.yml'
paths = re.findall(r'^          (pytools/tests/\S+\.py)$', workflow.read_text(), re.M)
if len(paths) != 47 or len(set(paths)) != 47 or not all((root / p).is_file() for p in paths):
    raise SystemExit('Regression selection invalid')
raise SystemExit(subprocess.call([sys.executable, '-m', 'pytest', '-q', '-rs', *[str(root / p) for p in paths]]))
PY
```

应全部通过。新增正例必须实际消费机器帧证明；反例不得因候选定义、熟悉的函数名、重新哈希标记、错误栈对齐或部分保存状态而获得证明。

## 3. 对原真实库派生合同并独立检查

使用尚不存在的输出目录。已存在时换后缀，不覆盖旧记录。

```bash
export PHASE219_PARENT="${PHASE216_PARENT:?请先恢复 PHASE216_PARENT}/phase219-call-contracts-01"
```

```bash
python3 "$PHASE219_TOOLING/experiment/verify_program_machine.py" --manifest "$PHASE216_PARENT/proof-analysis-inputs/manifest.json" --function __gmpn_sec_powm --output "$PHASE219_PARENT"
```

此命令复用原分析/检查 CLI，分别启动分析、缓存检查、零缓存检查；任一步失败即停。不会执行语料程序或重新编译 GMP。0 仅表示产物及独立检查成功，不表示完整语义验收。

## 4. 核对结果

```bash
python3 - <<'PY'
import json
import os
from pathlib import Path
root = Path(os.environ['PHASE219_PARENT'])
summary = json.loads((root / 'summary.json').read_text())
print('检查状态：', summary['stageStatuses'])
print('检查输出一致：', summary['checkOutputsMatch'])
for row in summary['functions']:
    print('\n端：', row['side'])
    print('已分析函数数：', row['analyzedFunctionCount'])
    print('已消费正常帧调用数：', row['consumedNormalFrameCallCount'])
    print('入口函数帧引理：', json.dumps(row['normalFrameContract'], ensure_ascii=False))
    print('控制流缺口：', row['reasonCodes'])
    print('栈前提缺口：', row['stackReasonCodes'])
    for dep in row['unclosedDependencies']:
        print('未闭合依赖：', json.dumps(dep, ensure_ascii=False))
PY
```

不要要求未知状态一律变为满足。优先检查 redcify 是否已展开，其内部调用、可选定义、绑定状态和未证明内存写入是否明确列出。存在实际缺口时保持未决是正确结果；只有匹配图像和实际入口条件的已证明引理才能被消费。

请提供 `summary.json` 和 `machine-analysis.json`。若需核对开销，再提供三份 `*-profile.json`。无需再次整体上传库的 Base64，也无需先重复执行已知排除实例的 API 活动。

## 后续完整验收

先依据本轮自动生成的依赖图补齐对象隔离、实际绑定和所需效果生产者，再通过原工程评估入口产生新的正式 L1/L2 结果。不能把本轮候选帧引理当作完整机器 ABI，不能跳过源实例覆盖条件，也不能从输出一致性推断 L3 意图。本轮尚未实现所有完整程序级证明生产者。
