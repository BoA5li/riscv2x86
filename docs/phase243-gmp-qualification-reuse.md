# GMP 资格核验复用与备用检查前端

默认每批完整复核一次资格清单，并在发布汇总前复核所读发现证据的内容与文件解析路径。各上下文继续核对自身报告、源文件、编译器、依赖，并保留独立的原生输入重放。命令行提供独立逐阶段复核模式用于对照计时。

在实验容器的 riscv2x86 仓库根目录执行。保留原 Phase240、Phase241、Phase242 的捕获及工具路径。将 `TOOLING243` 设为新工作树路径。

```bash
REPO=$(git rev-parse --show-toplevel)
PY="${PHASE235_PYTHON:-$(command -v python3)}"
DISCOVERY="$REPO/experiment/results/phase240-gmp-6NOJ7y/discovery"
PREVIOUS="$REPO/experiment/results/phase241-gmp-kMYaBA/full/qualification.json"
WARNINGS="$REPO/experiment/results/phase242-gmp-warnings-qUzvex/contexts.txt"
QUAL_PATH="${DISCOVERY_PATH:-${PHASE225_RECORDED_PATH:-$PATH}}"
FRONTEND="${RISCV2X86_TEST_FRONTEND:-$REPO/build/riscv2x86}"
BENCH=$(mktemp -d "$REPO/experiment/results/phase243-gmp-XXXXXX")
CLI="${TOOLING243:?}/experiment/qualify_gmp_instances.py"
```

## 相同 10 个上下文的计时对照

```bash
mapfile -t WARNING_IDS < "$WARNINGS"
WARNING_ARGS=()
for context in "${WARNING_IDS[@]}"; do
  WARNING_ARGS+=(--context-identity "$context")
done

if test "${#WARNING_IDS[@]}" -eq 10 && test -x "$FRONTEND"; then
  for mode in shared independent; do
    FLAGS=()
    if test "$mode" = independent; then
      FLAGS+=(--independent-eligibility-per-stage)
    fi
    status=0
    env PATH="$QUAL_PATH" "$PY" "$CLI" \
      --discovery-dir "$DISCOVERY" --frontend "$FRONTEND" \
      --retain-expression-warnings "${WARNING_ARGS[@]}" "${FLAGS[@]}" \
      --output "$BENCH/$mode" > "$BENCH/$mode.log" 2>&1 || status=$?
    printf '%s status=%s\n' "$mode" "$status"
    tail -n 4 "$BENCH/$mode.log"
  done
else
  printf 'Check WARNINGS and FRONTEND before running the comparison.\n' >&2
fi
```

两组定向运行的退出码预期均为 3，总清单中的未选项均为 `not_run`。核对两组每个上下文的状态（包括绑定报告记录的原生实例数）和每条候选的状态，再比较 `totalWallSeconds`。

```bash
"$PY" - "$BENCH" <<'PY'
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
shared, independent = (
    json.loads((root / mode / "qualification.json").read_text())
    for mode in ("shared", "independent")
)
def projection(report):
    return (
        {r["contextIdentity"]: (r["status"], r.get("binding", {}).get("nativeOccurrenceCount"))
         for r in report["contexts"]},
        {r["occurrenceIdentity"]: r["contextEvidenceStatus"] for r in report["occurrences"]},
    )
if projection(shared) != projection(independent):
    sys.exit("Qualification outcomes differ")
for name, report in (("shared", shared), ("independent", independent)):
    if (report["contextStatusCounts"].get("native_derived_input_bound") != 10
            or report["occurrenceStatusCounts"].get("native_derived_input_bound") != 12):
        sys.exit("Expected 10 bound contexts and 12 associated occurrences")
    print(name, report["totalWallSeconds"], report["contextStatusCounts"],
          report["occurrenceStatusCounts"])
PY
```

## 两个浮点类型报错上下文

从原 Phase241 的完整日志记录选出出现未知 `_Float*` 类型报错的两个上下文。备用 Clang 只用于解析原生 GCC 生成的 CPP 字节，原发现编译器仍用于精确预处理对照。备用编译器路径和摘要进入证据，目标、整数数据模型检查以及 CPP 原始字节绑定继续生效。

```bash
"$PY" - "$PREVIOUS" > "$BENCH/float-contexts.txt" <<'PY'
import json
import sys
from pathlib import Path

result = json.loads(Path(sys.argv[1]).read_text())
selected = []
for row in result["contexts"]:
    if row["status"] != "exact_preprocessing_mismatch":
        continue
    folder = Path(row["nativeInput"]["log"]).parent
    stderr = folder / "native/native-analysis/inspection-native-input.stderr"
    if stderr.is_file() and "unknown type name '_Float" in stderr.read_text(errors="replace"):
        selected.append(row)
if len(selected) != 2 or sum(row["occurrenceCount"] for row in selected) != 2:
    sys.exit("Expected exactly two _Float* contexts and two occurrences")
for row in selected:
    print(row["contextIdentity"])
PY

mapfile -t FLOAT_IDS < "$BENCH/float-contexts.txt"
FLOAT_ARGS=()
for context in "${FLOAT_IDS[@]}"; do
  FLOAT_ARGS+=(--context-identity "$context")
done
read -r -p 'Alternate Clang executable (absolute path): ' ALT_CLANG
```

先只验证实际 RV64 CPP 输入能否被解析：

```bash
FLOAT_STATUS=0
test "${#FLOAT_IDS[@]}" -eq 2 && test -x "$ALT_CLANG" &&
  env PATH="$QUAL_PATH" "$PY" "$CLI" --discovery-dir "$DISCOVERY" \
  --inspection-compiler "$ALT_CLANG" "${FLOAT_ARGS[@]}" \
  --output "$BENCH/float-parse" > "$BENCH/float-parse.log" 2>&1 ||
  FLOAT_STATUS=$?
printf 'parse status=%s\n' "$FLOAT_STATUS"
tail -n 8 "$BENCH/float-parse.log"
```

若两个上下文均为 `native_preprocessed_input_checked`，再使用能解析同一份输入并导出编译器事实的 riscv2x86 前端做绑定。可先试现有前端。若其内部 Clang 同样缺少类型支持，再使用基于兼容 Clang/LLVM 构建的项目原有前端接口，将其路径设为 `FLOAT_FRONTEND`。

```bash
FLOAT_BIND_STATUS=0
env PATH="$QUAL_PATH" "$PY" "$CLI" --discovery-dir "$DISCOVERY" \
  --inspection-compiler "$ALT_CLANG" --frontend "${FLOAT_FRONTEND:-$FRONTEND}" \
  "${FLOAT_ARGS[@]}" --output "$BENCH/float-binding" \
  > "$BENCH/float-binding.log" 2>&1 || FLOAT_BIND_STATUS=$?
printf 'binding status=%s\n' "$FLOAT_BIND_STATUS"
tail -n 8 "$BENCH/float-binding.log"
```

目标是两个上下文、两条候选都达到 `native_derived_input_bound`。若备用前端仍无法解析或导出，请保留对应 `native.log`、`inspection-native-input.stderr` 或 `binding/frontend.stderr`。前端能力结果和正式翻译资格分别统计。
