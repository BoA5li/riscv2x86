# GMP 表达式诊断定向复验

Phase241 的 10 个上下文、12 条候选因三类表达式警告被提升为错误而停在 `inspection-native-input`。本次新增可选的 `--retain-expression-warnings`。原生预处理产物按原始字节解析，三个已登记的诊断保留为告警并写入 stderr。其他警告仍按严格策略处理，未知类型、未知或被忽略的属性仍会阻断。采集、绑定导出及重放使用相同的诊断策略，证据包含命令、策略身份及诊断摘要。没有选择该策略的历史证据沿用原命令。

## 在原实验容器复验

在带有 Phase242 代码的工作树下执行。将 `TOOLING242` 设为该工作树的绝对路径。沿用 Phase241 的发现结果、构建环境及前端。

```bash
REPO=$(git rev-parse --show-toplevel)
PY="${PHASE235_PYTHON:-$(command -v python3)}"
DISCOVERY="$REPO/experiment/results/phase240-gmp-6NOJ7y/discovery"
PREVIOUS="$REPO/experiment/results/phase241-gmp-kMYaBA/full/qualification.json"
QUAL_PATH="${DISCOVERY_PATH:-${PHASE225_RECORDED_PATH:-$PATH}}"
FRONTEND="${RISCV2X86_TEST_FRONTEND:-$REPO/build/riscv2x86}"
RECHECK=$(mktemp -d "$REPO/experiment/results/phase242-gmp-warnings-XXXXXX")
```

下列代码从已有 JSON 和 Clang stderr 提取上下文身份。只有报错均属三类表达式诊断的上下文才入选。检查 10 个上下文、12 条候选的总数，以防选错结果目录或混入另外两个类型失败上下文。

```bash
"$PY" - "$PREVIOUS" > "$RECHECK/contexts.txt" <<'PY'
import json
import sys
from pathlib import Path

allowed = (
    "[-Werror,-Wbitwise-conditional-parentheses]",
    "[-Werror,-Wunused-value]",
    "[-Werror,-Wtautological-compare]",
)
report = json.loads(Path(sys.argv[1]).read_text())
selected = []
for row in report["contexts"]:
    if row["status"] != "exact_preprocessing_mismatch":
        continue
    folder = Path(row["nativeInput"]["log"]).parent
    stderr = folder / "native/native-analysis/inspection-native-input.stderr"
    if not stderr.is_file():
        continue
    errors = [line for line in stderr.read_text(errors="replace").splitlines()
              if "error:" in line.lower()]
    if errors and all(line.rstrip().endswith(allowed) for line in errors):
        selected.append(row)
if (len(selected) != 10
        or sum(row["occurrenceCount"] for row in selected) != 12):
    sys.exit("预期 10 个上下文、12 条候选，请核对原始 stderr 和结果目录")
for row in selected:
    print(row["contextIdentity"])
PY
```

选择成功后执行定向复验：

```bash
mapfile -t CONTEXTS < "$RECHECK/contexts.txt"
CONTEXT_ARGS=()
for context in "${CONTEXTS[@]}"; do
  CONTEXT_ARGS+=(--context-identity "$context")
done

RECHECK_STATUS=0
test "${#CONTEXTS[@]}" -eq 10 &&
  env PATH="$QUAL_PATH" "$PY" "${TOOLING242:?}/experiment/qualify_gmp_instances.py" \
    --discovery-dir "$DISCOVERY" --frontend "$FRONTEND" \
    --retain-expression-warnings "${CONTEXT_ARGS[@]}" \
    --output "$RECHECK/results" > "$RECHECK/qualification.log" 2>&1 ||
  RECHECK_STATUS=$?
printf 'status=%s result=%s\n' "$RECHECK_STATUS" "$RECHECK"
tail -n 15 "$RECHECK/qualification.log"
```

报告仍列出原始 106 个上下文和 344 条候选，未选择的范围标为 `not_run`，因此部分批次按约定返回 3。理想结果是 `native_derived_input_bound` 为 10 个上下文、12 条候选，`not_run` 为 96 个上下文、332 条候选。若出现其他状态，查看对应 `context-*/native.log`、`native/native-analysis/run-status.json` 和 `binding.log`。完成此轮的证据用于后续资格判断，正式翻译资格和 L0–L3 的结论仍由各自阶段给出。
