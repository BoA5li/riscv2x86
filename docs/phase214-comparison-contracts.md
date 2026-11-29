# Phase214：工程过程比较与原 L2 合同接入

本轮修复工程请求采用过程输出比较策略时，补充 L2 被提前误判为目录缺失的错误。
同时接通正式 L2：工程过程比较策略保持原值，经过当前工程、原报告和需求清单
检查的层级合同将 L2 调用绑定到原体系结构比较策略。正式与补充采集使用同一个
原 requirement-driven 聚合器和合同适配器，没有新翻译、替代比较器或批准捷径。

## 保留的严格边界

原正式层级门控保持不变。完整 ABI、内部访问、跨上下文语义精化、自然运行映像、
规范指令执行覆盖、程序级 L2、独立程序审计及 L3 证明生产者并未因此完成。
当前源排除实例应进入原提供者的适用性判定后保留拒绝，不能得到执行覆盖通过。
有限过程匹配、记录检查通过、合同适配成功都不能替代上述证明。

同时修复原程序级 L2 证据消费者的兼容接入：非工程的旧上下文没有工程运行时目录时，
仍必须走原 staged-requirements 检查，不授予工程报告豁免。新增该路线原有回归。

本轮不能通过只修改旧收据来复用结果。包源码改变验证器身份，需要新目录重跑原链。
旧 Phase208 结果仅用于恢复原输入选择。不要强制改变待测程序中的分支。

## 逐段执行

在原 .venv-l2 的同一 Bash 终端中执行。每块完成后检查状态，意外失败时保留日志，
不要覆盖原目录反复尝试。预检和未验证评估的状态 1 是 CLI 约定，需要结合结果判断。

### 1. 获取代码

```bash
set +e
git -C "$REPO" fetch origin phase214-layer-comparison-contracts
```

```bash
export PHASE214_TOOLING="$(mktemp -d "$PREP_ROOT/tooling-phase214-XXXXXX")"
rmdir "$PHASE214_TOOLING"
git -C "$REPO" worktree add --detach "$PHASE214_TOOLING" origin/phase214-layer-comparison-contracts
git -C "$PHASE214_TOOLING" rev-parse HEAD
```

```bash
export PHASE214_PARENT="$(mktemp -d "$PHASE213_PARENT/phase214-XXXXXX")"
export PYTHONPATH="$PHASE214_TOOLING/pytools"
export PYTHONDONTWRITEBYTECODE=1
export PHASE214_CLI="$PHASE214_TOOLING/experiment/automate_native_project.py"
printf 'PHASE214_PARENT=%s\n' "$PHASE214_PARENT"
```

### 2. 完整回归

从随分支登记的 CI 清单读取全部 34 个测试文件，不改变被测比较策略。

```bash
python3 - <<'PY' > "$PHASE214_PARENT/regression.log" 2>&1
import os
import re
import subprocess
import sys
from pathlib import Path
root = Path(os.environ["PHASE214_TOOLING"])
workflow = root / ".github/workflows/phase214-comparison-contracts.yml"
paths = re.findall(r"^          (pytools/tests/\S+\.py)$", workflow.read_text(), re.M)
if len(paths) != 34 or not all((root / p).is_file() for p in paths):
    raise SystemExit("Regression selection invalid")
raise SystemExit(subprocess.call([sys.executable, "-m", "pytest", "-q", "-rs", *[str(root / p) for p in paths]]))
PY
PHASE214_STATUS=$?
printf 'regression_status=%s\n' "$PHASE214_STATUS"
tail -n 30 "$PHASE214_PARENT/regression.log"
```

应为 0。若存在跳过或失败，先提供日志核查。

### 3. 重新执行原翻译及预检

```bash
python3 "$PHASE214_CLI" api-replay --previous-result "$PHASE208_PARENT/api-campaign/result.json" --output "$PHASE214_PARENT/task" --stop-after preflight --profile-output "$PHASE214_PARENT/preflight-profile.json" > "$PHASE214_PARENT/preflight.log" 2>&1
PHASE214_STATUS=$?
printf 'preflight_status=%s\n' "$PHASE214_STATUS"
```

预检完成的预期状态为 1，并且下面的文件检查应为 0。

```bash
test -s "$PHASE214_PARENT/task/preflight.json"
PHASE214_STATUS=$?
printf 'preflight_file_status=%s\n' "$PHASE214_STATUS"
```

### 4. 正式评估及原 L2 受控采集

```bash
python3 "$PHASE214_CLI" api-assess --preflight "$PHASE214_PARENT/task/preflight.json" --complete-api --output "$PHASE214_PARENT/assessment" --profile-output "$PHASE214_PARENT/assessment-profile.json" > "$PHASE214_PARENT/assessment.log" 2>&1
PHASE214_STATUS=$?
printf 'assessment_status=%s\n' "$PHASE214_STATUS"
```

当前实例预期仍可能返回 1，2 表示异常。检查实际结果：

```bash
python3 - <<'PY'
import json
import os
from pathlib import Path
root = Path(os.environ["PHASE214_PARENT"])
request = json.loads((root / "assessment/contracts/request.json").read_text())
result = json.loads((root / "assessment/result.json").read_text())
print("projectPolicy:", request["comparisonPolicy"])
print("L2Contract:", json.dumps(request["runtimeRegistryTemplate"]["validators"]["L2"]["config"]["comparisonContract"], indent=2))
print("evaluationStatus:", result["evaluationStatus"])
for attempt in result["attempts"]:
    print("layers:", attempt["layers"])
    print("unexecutedRequiredLevels:", attempt["unexecutedRequiredLevels"])
print("scopedL2Acquisition:", json.dumps(result["scopedL2Acquisition"], indent=2))
print("semanticApproval:", result["semanticApproval"])
print("productionAcceptanceComplete:", result["productionAcceptanceComplete"])
PY
```

重点核对：projectPolicy 保持 exit-code-stdout-stderr-exact-bytes.v1；
L2Contract 的 incomingPolicy 与它一致，providerPolicy 为
riscv2x86.comparison-policy.architectural.v1。当前配置若满足 L0 与有限过程
观察前提，应进入原提供者采集，不能再仅因这两个策略不同而报告目录缺失。
源排除实例仍应拒绝，其原因保留在实际维度/提供者结果中；不能将其当作 L2 通过。
正式 L1 全局义务和正式 L2 未执行状态不得被补充采集改写。

### 5. 两种缓存配置的只读检查

```bash
python3 "$PHASE214_CLI" check --input "$PHASE214_PARENT/assessment/result.json" --profile-output "$PHASE214_PARENT/check-cached-profile.json" > "$PHASE214_PARENT/check-cached.log" 2>&1
PHASE214_STATUS=$?
printf 'check_cached_status=%s\n' "$PHASE214_STATUS"
```

```bash
python3 "$PHASE214_CLI" check --input "$PHASE214_PARENT/assessment/result.json" --verification-cache-mib 0 --profile-output "$PHASE214_PARENT/check-no-cache-profile.json" > "$PHASE214_PARENT/check-no-cache.log" 2>&1
PHASE214_STATUS=$?
printf 'check_no_cache_status=%s\n' "$PHASE214_STATUS"
```

```bash
cmp "$PHASE214_PARENT/check-cached.log" "$PHASE214_PARENT/check-no-cache.log"
PHASE214_STATUS=$?
printf 'check_comparison_status=%s\n' "$PHASE214_STATUS"
```

三项应为 0。记录检查成功不代表程序级证明已闭合。

## 反馈文件

第一批：regression.log、preflight.log、assessment.log、assessment/result.json、
assessment/contracts/request.json、
assessment/evaluations/000000/request.json、
assessment/evaluations/000000/scoped-l2-acquisition.json、
assessment/evaluations/000000/evaluation-result.json。

第二批：assessment-profile.json、check-cached-profile.json、
check-no-cache-profile.json、check-cached.log、check-no-cache.log。
本轮增加了合同依赖核查和原提供者工作，比较性能时需要同时列出实际工作量。
