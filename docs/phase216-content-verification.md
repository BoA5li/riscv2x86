# Phase216：新鲜字节核验、纯解析复用与原始证明输入采集

本分支基于 Phase215 a6bd0344e7bf2696beeac4d1a552117bb87ab3c6。

## 实际改动与边界

- 链接输入只读取一次，该次实际字节同时产生摘要和解析输入，消除先摘要后再次读文件的重复工作；解析路径保留读取前后符号链接解析检查。
- ELF 与 archive 元数据只按完整字节复用。每次文件核验仍读取当前文件；默认公共结果保持独立所有权，内部只读视图不能修改。关闭缓存时结论不变。
- ProjectEntry.verify 在一次调用内合并完全相同的引用，不合并不同别名、不合并冲突期待；下一次调用重新读取全部唯一文件。
- 原评估 acquire 共用一次新鲜的原 run/contract 入口结果，独立结果检查、外部操作后的检查和公开 inspect 均保留。
- 原始证明输入采集器按 assessment 的显式引用导出对象、库、程序、CPP 输入、链接输入及相关记录。Base64 文本可用于不能直接上传二进制的场景。它不接受历史验证器为当前验证器，不执行旧/新语义检查，不产生证明。

本轮没有实现七项完整 L1 证明生产者，也没有将原来只支持三类有限声明的消费者改成接受未经证明的声明。完整 ABI、内部对象访问、依赖效果、自然映像、输入与终止关系仍未闭合。旧包源码扫描等热点也未因此消失。不能宣称当前 GMP 已完整通过 L0–L3，或预先承诺具体加速比例。

## 1. 获取代码

在现有 .venv-l2 的同一 Bash 终端逐块执行。

```bash
set +e
git -C "$REPO" fetch origin phase216-content-bound-verification
```

```bash
export PHASE216_TOOLING="$(mktemp -d "$PREP_ROOT/tooling-phase216-XXXXXX")"
rmdir "$PHASE216_TOOLING"
git -C "$REPO" worktree add --detach "$PHASE216_TOOLING" origin/phase216-content-bound-verification
git -C "$PHASE216_TOOLING" rev-parse HEAD
export PHASE216_PARENT="$(mktemp -d "$PHASE215_PARENT/phase216-XXXXXX")"
export PYTHONPATH="$PHASE216_TOOLING/pytools"
export PYTHONDONTWRITEBYTECODE=1
export PHASE216_CLI="$PHASE216_TOOLING/experiment/automate_native_project.py"
printf 'PHASE216_PARENT=%s\n' "$PHASE216_PARENT"
```

## 2. 登记的全部回归

```bash
python3 - <<'PY' > "$PHASE216_PARENT/regression.log" 2>&1
import os
import re
import subprocess
import sys
from pathlib import Path
root = Path(os.environ["PHASE216_TOOLING"])
workflow = root / ".github/workflows/phase216-content-verification.yml"
paths = re.findall(r"^          (pytools/tests/\S+\.py)$", workflow.read_text(), re.M)
if len(paths) != 43 or len(set(paths)) != 43 or not all((root / p).is_file() for p in paths):
    raise SystemExit("Regression selection invalid")
raise SystemExit(subprocess.call([sys.executable, "-m", "pytest", "-q", "-rs", *[str(root / p) for p in paths]]))
PY
PHASE216_STATUS=$?
printf 'regression_status=%s\n' "$PHASE216_STATUS"
tail -n 30 "$PHASE216_PARENT/regression.log"
```

必须为 0。测试包括当前字节变更、相同大小/mtime、别名切换、缓存开关、只读结果和原评估回归。真实宿主 ELF 测试不等于 GMP/RV64 程序证明。

## 3. 先采集已有 Phase215 原始产物，不必再跑同一个排除案例

```bash
python3 "$PHASE216_TOOLING/experiment/collect_program_proof_inputs.py" --assessment "$PHASE215_PARENT/assessment/result.json" --output "$PHASE216_PARENT/proof-analysis-inputs" > "$PHASE216_PARENT/proof-inputs.log" 2>&1
PHASE216_STATUS=$?
printf 'proof_input_collection_status=%s\n' "$PHASE216_STATUS"
```

0 只表示原始字节已按记录引用收集；2 表示采集失败。输出目录必须是新的，不覆盖旧文件。
采集器不重新执行验证器，所以旧 Phase215 输入可作为分析材料，但绝不升级为 Phase216 的有效验证证据。

首先提供：

- proof-inputs.log
- proof-analysis-inputs/manifest.json

manifest 每项保留原路径、解析路径、原始摘要、用途、分片名和字节数。随后按需要上传对应的 *.b64.txt；可以直接上传文本文件，不需要复制二进制到聊天框。工具按显式引用选择产物，不按函数名字或源码文本寻找实现。

采集结果还不能代替运行映像事件、内存访问证据或合法输入范围合同。它为后续机器/对象/依赖生产者提供可重现的真实输入，避免只凭哈希开发和“验证”证明器。

## 4. 可选：衡量本轮完整评估性能

若只为补齐功能依据，优先完成第 3 步，避免重复已知排除案例。若需要比较性能，在新目录执行以下原路线：

```bash
python3 "$PHASE216_CLI" api-replay --previous-result "$PHASE208_PARENT/api-campaign/result.json" --output "$PHASE216_PARENT/task" --stop-after preflight --profile-output "$PHASE216_PARENT/preflight-profile.json" > "$PHASE216_PARENT/preflight.log" 2>&1
PHASE216_STATUS=$?
printf 'preflight_status=%s\n' "$PHASE216_STATUS"
test -s "$PHASE216_PARENT/task/preflight.json"
```

预检正常诊断返回 1，文件应存在。随后：

```bash
python3 "$PHASE216_CLI" api-assess --preflight "$PHASE216_PARENT/task/preflight.json" --complete-api --output "$PHASE216_PARENT/assessment" --profile-output "$PHASE216_PARENT/assessment-profile.json" > "$PHASE216_PARENT/assessment.log" 2>&1
PHASE216_STATUS=$?
printf 'assessment_status=%s\n' "$PHASE216_STATUS"
```

当前排除实例仍可能保持 L0 verified、L1 inconclusive、正式 L2 未执行、补充 L2 源排除。不得以不同时间或不同阶段的 profile 宣称加速。比较同机器、同病例及同工作量下的排他时间、墙钟时间及新增 pure.* 统计。
fileReads 的范围已标明 content-reads-not-all-IO；新入口纳入了部分此前未统计的直接内容读取，不能把新旧该字段当作完整磁盘 IO 的直接等价计数。

## 5. 独立只读检查

仅在第 4 步已产生新 assessment 结果时执行；不能用新验证器核验旧 Phase215 收据并要求通过。

```bash
python3 "$PHASE216_CLI" check --input "$PHASE216_PARENT/assessment/result.json" --profile-output "$PHASE216_PARENT/check-cached-profile.json" > "$PHASE216_PARENT/check-cached.log" 2>&1
PHASE216_STATUS=$?
printf 'check_cached_status=%s\n' "$PHASE216_STATUS"
```

```bash
python3 "$PHASE216_CLI" check --input "$PHASE216_PARENT/assessment/result.json" --verification-cache-mib 0 --profile-output "$PHASE216_PARENT/check-no-cache-profile.json" > "$PHASE216_PARENT/check-no-cache.log" 2>&1
PHASE216_STATUS=$?
printf 'check_no_cache_status=%s\n' "$PHASE216_STATUS"
cmp "$PHASE216_PARENT/check-cached.log" "$PHASE216_PARENT/check-no-cache.log"
PHASE216_STATUS=$?
printf 'check_comparison_status=%s\n' "$PHASE216_STATUS"
```

三项应为 0。缓存只影响纯元数据派生，不应改变层级状态、原因或证据结论。

## 后续功能修订的实际阻塞

目前仍需真实可达配置，以及当前实际程序、对象、依赖实现和明确的入口/输入/观察/信任合同。采集字节只是分析输入，后续必须建立真正的 CFG/帧/ABI、对象访问、实际调用效果、输入及运行映像证明生产者，并通过独立检查接入义务消费。本分支没有用补充字段、已观察匹配或对象字节不变代替这些能力。
