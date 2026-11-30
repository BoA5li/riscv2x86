# Phase221：有限值语义补足、范围截断分类与原控制图复验

基线：Phase220 dbee5070023825c5889924653fee531ad4b04012。

## 已实施的修订

- 在原有限值分析中补充算术右移、PIECE/SUBPIECE、除法/余数、比较和布尔运算等。有限集中的任何零除数、未支持的有符号溢出或非法切片均使整个结果保持未知；不丢掉不方便的输入组合。对未知无符号被除数，仅在全部除数非零且结果集合处于预算内时使用余数范围。
- 原 CFG 仍保留全部条件路径，只有全部目标都在当前函数的合法指令起点才接入间接边。没有新增翻译路径，也没有读取未证明不变的跳转表或凭函数名称授予效果。
- 未知间接跳转自动携带有界的反向到达定义链，记录 LOAD、调用屏障、部分重叠写入及入口未知值。此链仅解释为何未决，不是内存、目标或覆盖证明。
- 源端范围末尾缺少 RV64GC 指令剩余字节时，明确报告 MACHINE_DECLARED_RANGE_TRUNCATES_INSTRUCTION 和所需/现有字节数。输出同一图像内声明范围之后最多 16 字节及下一函数入口等范围见证；这些字节不会被纳入解码范围，也不会使 functionExtentVerified 转为 true。
- 分离原 SLEIGH 调用、CFG、间接值分析和帧数据流计时。继续保留独立重派生、文件身份检查和零缓存对照。

## 尚未完成的部分

本轮不是完整 L0–L3 验收。源端矛盾范围仍需链接布局或其他可信范围依据；范围见证不能代替该依据。对象生命周期、边界、别名和控制存储隔离证明、动态槽实际绑定、外部函数效果、完整 ABI、自然运行映像及意图对应的 L3 后端尚未全部补齐。此前源条件排除的实例也不会获得机器执行覆盖。

本地执行环境不可用，本轮通过远端 CI 验证；CI 结果应查看本轮提交关联的检查，不能沿用 Phase220 的 577 项结果作为本轮结果。CI 不具备用户原始两端 GMP 库，真实库仍需以下复验。

## 1. 获取代码

在原 Python 虚拟环境中逐块执行，每块成功后再继续。保留原 PHASE216_PARENT。

```bash
export REPO=/root/src/poc_trans/path_b/riscv2x86
test -s "${PHASE216_PARENT:?请先恢复原实验目录}/proof-analysis-inputs/manifest.json"
```

```bash
git -C "${REPO:?}" fetch origin phase221-value-and-range
```

```bash
PHASE221_TOOLING=$(mktemp -d "${REPO:?}/experiment/results/tooling-phase221-XXXXXX") && export PHASE221_TOOLING
```

```bash
git -C "${REPO:?}" worktree add --detach "${PHASE221_TOOLING:?}" origin/phase221-value-and-range
```

```bash
export PYTHONPATH="${PHASE221_TOOLING:?}/pytools"
export PYTHONDONTWRITEBYTECODE=1
git -C "$PHASE221_TOOLING" rev-parse HEAD
```

## 2. 原回归与新增正反例

```bash
python3 - <<'PY'
import os
import re
import subprocess
import sys
from pathlib import Path
root = Path(os.environ['PHASE221_TOOLING']).resolve(strict=True)
paths = re.findall(r'^          (pytools/tests/\S+\.py)$', (root / '.github/workflows/phase221-value-and-range.yml').read_text(), re.M)
if len(paths) != 49 or len(set(paths)) != 49 or not all((root / p).is_file() for p in paths):
    raise SystemExit('Regression selection invalid')
raise SystemExit(subprocess.call([sys.executable, '-m', 'pytest', '-q', '-rs', *[str(root / p) for p in paths]]))
PY
```

若出现失败，先保留 traceback，不继续解释原库结果为成功。

## 3. 原库分析及两次独立检查

输出目录须不存在，已存在时改用 02 等后缀。

```bash
export PHASE221_PARENT="${PHASE216_PARENT:?}/phase221-value-and-range-01"
```

```bash
python3 "${PHASE221_TOOLING:?}/experiment/verify_program_machine.py" --manifest "${PHASE216_PARENT:?}/proof-analysis-inputs/manifest.json" --function __gmpn_sec_powm --output "${PHASE221_PARENT:?}"
```

原工具依次运行分析、缓存检查、零缓存检查；任一步失败即停，不覆盖旧记录，不执行语料程序，不重编译或修改原库。三个阶段成功仅表示分析与独立重派生成功。

## 4. 核对

```bash
python3 -m json.tool "${PHASE221_PARENT:?}/summary.json"
```

提供 summary.json、machine-analysis.json 及三份 *-profile.json 即可。无需再次上传库 Base64。重点核对：

1. 已解决的身份绑定、有限目标和帧事实是否保留。
2. 两处未知目标是否得到证明；仍未知时，valueDependencies 是否给出定义、加载、入口值或部分写入等具体原因。
3. 五处源端截断是否明确给出 requiredBytes、availableBytes 和 extentEvidence；不能把相邻字节自动当作合法函数范围。
4. 新分项计时中真正耗时的步骤，以及独立检查是否仍一致。

对没有证据的对象隔离和动态绑定，继续未决是预期结果，不能为获得通过而删除义务。
