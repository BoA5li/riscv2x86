# Phase220：精确函数身份、有限间接控制与子函数缺口证据

基线：Phase219 `0f6394aa47f342cbf56d50f3ee54272020346760`。

## 原因与修订

Phase219 实验中两个入口的第一次本地调用均指向已识别的 `redcify` 地址，但递归使用名称重新查找函数体。同一 ELF 中不同翻译单元可含有同名静态函数，名称唯一性检查因而错误阻断已绑定地址的分析。根入口名称有歧义时应拒绝；内部已绑定的目标应按完整符号身份选择，不能任取同名函数。

本轮在原 `program_machine_inventory` / `program_machine_call_contracts` 路线上修订：

1. 用图像内容摘要及完整 ELF 符号记录（含符号表索引、表项索引、节、地址、大小等）绑定函数体、递归缓存和引理身份。每次结构化选择重新校验实际记录；根入口按名称查找仍要求唯一函数区域。别名不能掩盖不同的区域；递归环及预算仍拒绝自证。
2. 原结构化 SLEIGH P-code 接入有界有限值分析。常量、整数计算、有限掩码及多路径合流形成目标集合；全部条件边保留。只有完整集合全部落在当前函数的已解码指令起点时，原 CFG 才消费间接跳转边。新发现回边使旧常量失效时恢复未决，不能凭第一次分析结果授权。分析不读取跳转表内存，不解开间接调用或外部跳转。
3. 保留子函数解码失败地址、最多 16 字节的原区域字节窗口、控制节点、相应结构化指令及末尾三条指令。明确这些区域诊断位于派生调用合同消费之前，不能把其中未消费调用的缺口误读为最终合同结论。绝不扫描到下一个 ret 或下一个符号来改变函数边界。
4. 对帧分析可达的 LOAD/STORE 输出访问宽度、地址表达式、当前帧内位置与待证明事实。它们是对象访问证明的输入要求，不是权限、别名隔离或合法性证明。非帧写入仍需对象隔离；不能默认指针不指向返回槽。
5. 原独立检查重新派生全部新事实。`verify_program_machine.py` 摘要增加精确调用者身份、未闭合函数区域及内存要求数量。正式评估沿用原入口；没有新增翻译路线，没有放宽 L1/L2/L3 门槛。

有限值预算：最多 64 个值、16 轮控制边展开、总计 200000 次数据流步骤，每次原 CFG 分析分别计数。未知输入为 top，部分寄存器写入使重叠值失效，调用使值状态失效，跨指令清除临时量。预算耗尽及非法目标集合保留未决。有限目标证明只涉及所记录 ELF 虚拟地址坐标下的正常控制，不证明装载基址关系、异常或执行覆盖。

## 不能宣称已完成的能力

当前真实库未在本地重新获得；新增反例及原集成测试不能代替用户环境中的原库重派生。本轮预期消除按名称重新定位导致的错误拒绝，并为有限可计算的内部跳转提供证明能力。不能预先承诺所有 GMP 子函数合同转为通过。

完整机器 ABI（含浮点/向量、参数、退出和环境）、内部对象生命周期/边界/别名、动态绑定与调用效果、三编译上下文精化、自然运行映像、输入及输出终止关系仍需完整生产者。本轮访问要求只定位这些义务，尚未实现通用对象证明。内存跳转表、未知间接控制、缺少外部函数定义也可能保持未决。源条件排除的实例仍不获得规范指令覆盖；L3 按种子已有意图合同路由，缺失时报告。下面的检查成功不是完整 L0–L3 验收。

## 1. 检查输入并获取代码

在原已安装依赖的 Python 虚拟环境执行；每块成功后再执行下一块。恢复现有 `PHASE216_PARENT`，不要新建一个空目录替代原输入。

```bash
export REPO=/root/src/poc_trans/path_b/riscv2x86
test -s "${PHASE216_PARENT:?请先恢复原 PHASE216_PARENT}/proof-analysis-inputs/manifest.json"
```

```bash
git -C "$REPO" fetch origin phase220-bound-function-subjects
```

```bash
PHASE220_TOOLING=$(mktemp -d "${REPO:?}/experiment/results/tooling-phase220-XXXXXX") && export PHASE220_TOOLING
```

```bash
git -C "$REPO" worktree add --detach "${PHASE220_TOOLING:?}" origin/phase220-bound-function-subjects
```

```bash
export PYTHONPATH="${PHASE220_TOOLING:?}/pytools"
export PYTHONDONTWRITEBYTECODE=1
git -C "$PHASE220_TOOLING" rev-parse HEAD
```

## 2. 回归原工作链及新反例

```bash
python3 - <<'PY'
import os
import re
import subprocess
import sys
from pathlib import Path
root = Path(os.environ['PHASE220_TOOLING']).resolve(strict=True)
workflow = root / '.github/workflows/phase220-function-subjects.yml'
paths = re.findall(r'^          (pytools/tests/\S+\.py)$', workflow.read_text(), re.M)
if len(paths) != 48 or len(set(paths)) != 48 or not all((root / p).is_file() for p in paths):
    raise SystemExit('Regression selection invalid')
raise SystemExit(subprocess.call([sys.executable, '-m', 'pytest', '-q', '-rs', *[str(root / p) for p in paths]]))
PY
```

应全部通过；依赖环境不同可能出现明确的 skip，需保留其原因。

## 3. 原库分析与两次独立检查

以下输出目录须不存在；已存在时换 `02` 等后缀，不覆盖原记录。

```bash
export PHASE220_PARENT="${PHASE216_PARENT:?}/phase220-function-subjects-01"
```

```bash
python3 "${PHASE220_TOOLING:?}/experiment/verify_program_machine.py" --manifest "${PHASE216_PARENT:?}/proof-analysis-inputs/manifest.json" --function __gmpn_sec_powm --output "${PHASE220_PARENT:?}"
```

此命令按顺序运行原分析、缓存检查、零缓存检查，任一步失败即停，并比较两份检查输出。它不运行语料二进制、不重编译 GMP、不修改原库。0 只表示分析和完整重派生检查成功。

## 4. 查看与反馈

```bash
python3 -m json.tool "${PHASE220_PARENT:?}/summary.json"
```

请提供 `summary.json` 和 `machine-analysis.json`；若评估开销，再提供三份 `*-profile.json`。无需再次上传库 Base64。

重点看 `redcify` 的 `candidateSubject` 是否与其函数记录一致、旧的名称歧义错误是否消失、`indirectControlTargets` 是否给出完整有限集合，以及各子函数真实的 `gaps`、控制失败节点和访问要求。`regionDiagnostics` 是消费前区域诊断，最终正常帧结论看 `contract`，完整程序结论仍须从原正式评估产生。保留的真实义务不是通过修改布尔值可解决的问题。
