# Phase218：静态调用身份与退出分类

基线：`phase217-proof-boundaries`，远端提交 `88abcd7542ec48085e1aac349139431b5d97f5fe`。

本轮修复 PLT 外部跳转被混入边界矛盾、末尾调用被混入普通区域落出、仅直接 RETURN 被视为退出、未知栈对齐被显示为 false 的问题。原翻译流水线、源排除事实和 L0–L3 验证门保持原语义。

## 实现与证据边界

- `program_machine_transfers.py` 使用原 ELF 解析器和 SLEIGH 解码，按受限直线数据流定位跳板加载的 GOT 槽，再连接唯一动态 JUMP_SLOT 重定位与确切符号表索引、符号版本。不按反汇编文本、PLT 顺序或函数名判断。RV64 JALR 的最低位掩码单独保留。
- 记录图像身份、实际跳板指令字节、槽地址、重定位、动态符号和版本。修改跳板或重定位必须改变/失去该静态关系。不会把槽当前内容解释为动态加载后的绑定。
- 原控制图输出 `tailTransferCandidates`、`terminalCallSites`、`exitSites`。已识别静态入口仍须完整调用/尾退出合同；未知外部出口也不会成为已证明尾调用。
- 末尾调用返回行为未证明时，报告 `MACHINE_CFG_TERMINAL_CALL_RETURN_CONTRACT_REQUIRED`，不能凭函数名自动判定不返回。真正非调用指令的区域落出仍报告原错误。
- 对原工程 AST 的直接 CallExpr，通过 callee 子树的声明 ID 获取结构化 NoReturn 属性，按编译器显式链接名提供关联观察。它不证明机器调用点归属或可插桩动态目标满足声明；不会删除可能返回边。
- `stackAlignmentSatisfied` 为 true / false / null；同时提供 `stackAlignmentStatus`：satisfied / violated / unknown。未知调用后保持保守状态丢弃。
- 原工程清单和原独立检查器自动消费这些事实；只读历史分析也使用同一实现。完整 ABI、内部访问、运行映像和语义验收仍为未证明。

## 1. 获取本轮代码

在原 `.venv-l2` Bash 终端逐块执行。先恢复变量；`PHASE216_PARENT` 必须指向原有 `phase216-V0bb7v`，不能是空值、根目录或新建目录。保留原实验工件。

```bash
export REPO=/root/src/poc_trans/path_b/riscv2x86
printf 'PHASE216_PARENT=%s\n' "$PHASE216_PARENT"
python3 - <<'PY'
import os
from pathlib import Path
root = Path(os.environ['REPO']).resolve(strict=True)
value = os.environ.get('PHASE216_PARENT')
if not value:
    raise SystemExit('请恢复已有 PHASE216_PARENT 后再继续')
parent = Path(value).resolve(strict=True)
if root not in parent.parents or not (parent / 'proof-analysis-inputs/manifest.json').is_file():
    raise SystemExit('PHASE216_PARENT 或 manifest.json 无效，停止')
print('输入存在：', parent / 'proof-analysis-inputs/manifest.json')
PY
```

只有上一步成功才继续。以下各行分开执行，上一行报错时停止。

```bash
git -C "$REPO" fetch origin phase218-machine-exit-contracts
```

```bash
PHASE218_TOOLING=$(mktemp -d "$REPO/experiment/results/tooling-phase218-XXXXXX") && export PHASE218_TOOLING
```

```bash
git -C "$REPO" worktree add --detach "$PHASE218_TOOLING" origin/phase218-machine-exit-contracts
```

```bash
export PYTHONPATH="$PHASE218_TOOLING/pytools"
export PYTHONDONTWRITEBYTECODE=1
git -C "$PHASE218_TOOLING" rev-parse HEAD
```

## 2. 原工作链与新增反例回归

```bash
python3 - <<'PY'
import os
from pathlib import Path
import re
import subprocess
import sys
root = Path(os.environ['PHASE218_TOOLING']).resolve(strict=True)
paths = re.findall(r'^          (pytools/tests/\S+\.py)$', (root / '.github/workflows/phase218-machine-exits.yml').read_text(), re.M)
if len(paths) != 46 or len(set(paths)) != 46 or not all((root / p).is_file() for p in paths):
    raise SystemExit('Regression selection invalid')
raise SystemExit(subprocess.call([sys.executable, '-m', 'pytest', '-q', '-rs', *[str(root / p) for p in paths]]))
PY
```

应全部通过。新增反例包括返回实现不能因名称/声明获得 noreturn、尾出口栈未恢复、PLT 字节改变、错误/重复重定位、无效声明 ID、参数中的函数引用误当 callee，以及真实栈未对齐与状态未知的区别。RV64 跳板测试使用真实指令编码的 ELF 测试夹具，不冒充实际 RV64 运行证据。

## 3. 只读分析现有真实库并独立检查

不必重跑已知源条件排除的 API 活动。先选择一个**尚不存在**的输出子目录；已存在时换名，不能覆盖。

```bash
export PHASE218_PARENT="${PHASE216_PARENT:?请先恢复 PHASE216_PARENT}/phase218-machine-exits-01"
```

```bash
python3 "$PHASE218_TOOLING/experiment/verify_program_machine.py" --manifest "$PHASE216_PARENT/proof-analysis-inputs/manifest.json" --function __gmpn_sec_powm --output "$PHASE218_PARENT"
```

此命令依次启动三个独立 Python 进程：原分析入口、原缓存检查、原零缓存检查。任一步失败立即停止，并给出日志路径。输入缺失时不创建输出目录，输出存在时拒绝覆盖。不会执行语料程序或编译器。

退出 0 表示三次操作成功且两份独立检查输出完全一致；不表示 L1、ABI 或完整工作链通过。退出 2 表示输入/身份/解析/检查/一致性失败，先提供所打印的失败日志。

## 4. 本次应核对的变化

```bash
python3 - <<'PY'
import json
import os
from pathlib import Path
root = Path(os.environ['PHASE218_PARENT'])
summary = json.loads((root / 'summary.json').read_text())
print(json.dumps(summary, indent=2, ensure_ascii=False))
PY
```

对于当前 GMP 工件，应重点检查：

1. 区域外跳转通过实际跳板和 JUMP_SLOT 连接到相应动态符号；末尾调用同样具有静态目标身份。
2. 经此识别的 PLT 跳转不再单凭“在当前符号外”报告函数边界矛盾。真正跳进指令中部等错误仍保留。
3. 输出尾调用候选、末尾调用返回合同缺失，不会因没有直接 RETURN 就断言机器代码错误。
4. 未知调用后的栈对齐为 unknown/null；不能自动恢复为 satisfied，也不能当作已发现运行时栈损坏。
5. `runtimeBindingVerified`、`machineAbiClosureVerified`、`semanticApproval` 仍不应因这些静态关系变为 true。

本机尚未取得原两份完整 GMP 库字节，不能预先保证真实工件将识别全部外部转移。若某个跳板形态不在当前受限语义范围，会明确保留 unresolved，不应修改结果使其通过。

本轮只读历史分析不重新运行编译器，因而不新增 compiler AST 声明证据。当前工程评估的原 AST 入口会附加声明观察，两者不能混为同一证明。

请提供：`summary.json`、`machine-analysis.json`、`machine-analysis-profile.json`、`machine-check-cached.log`、`machine-check-no-cache.log`；需要定位耗时才补充两份检查 profile。无需再次上传整份库的 Base64。

## 完整目标仍缺少的实现

静态调用身份和退出分类不是完整调用效果证明。完整 L1 仍需要机器调用/返回/异常与保存状态合同、内部访问合法性、三上下文精化、依赖效果、跨 ISA 输入关系、自然运行映像、完整输出与终止域。源排除实例不能产生真实规范指令执行覆盖；完整 L2 不能绕过其前置条件。L3 仍按每个种子的已有意图合同路由，缺失时明确报告。

本轮未实现上述所有程序级证明生产者，不能承诺下一次评估必然通过 L0–L3。下一步先使用新的静态身份定位具体调用合同与绑定来源，再接入原证明消费者；不能直接信任 PLT 名称、声明属性或有限输出一致性。
