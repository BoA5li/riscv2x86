# GMP 候选实例对账与测试入口核验

Phase244 复用 Phase240 的发现、Phase241 的全量核验和 Phase242 的定向恢复结果。它保留完整的 344 条记录，按照原始 occurrence 和 context 身份检查两轮清单闭合，对取得绑定证据的上下文重新检查绑定包摘要、编译器证据和原构建动作。历史测试计划可以作为可选输入。

对账使用两侧已有的独立证据。原始侧使用有文件和字节摘要的宏展开位置。派生侧使用 GCC CPP 行标记、绑定语句起点和编译器报告的所属函数。文件、行、所属函数都有对应且候选唯一时，标为 `unique_position_match`。同一行同一函数的多个展开保留为 `ambiguous_position_match`，缺少位置或对应时保留相应阻塞。位置唯一是候选对应证据。完整宏实参及标记来源、源语义和目标编辑仍需额外证明。

每个唯一的对应项保留派生语句的物理字节范围与摘要。该范围属于冻结的预处理翻译单元，原始头文件和宏的编辑授权数仍为 0。正式主链负责候选证明、物化和独立审计。

构建侧核对源编译动作及退出状态。只有历史计划的编译上下文和分析输入身份都对应时才关联该计划，并核对其中 RV64/x86-64 的捕获测试入口。入口复核通过仍需由正式工程评估验证链接闭包和测试用例是否执行到翻译片段。

## 复验

在实验容器的仓库根目录运行，并保留此前记录所引用的工具、GMP 源文件和实验目录。设置 `TOOLING244` 为 Phase244 工作树。若原 Phase225 的 `manifest.json` 已保存且可用，则自动纳入测试入口检查。

```bash
REPO=$(git rev-parse --show-toplevel)
PY="${PHASE235_PYTHON:-$(command -v python3)}"
DISCOVERY="$REPO/experiment/results/phase240-gmp-6NOJ7y/discovery"
FULL="$REPO/experiment/results/phase241-gmp-kMYaBA/full/qualification.json"
RECOVERY="$REPO/experiment/results/phase242-gmp-warnings-qUzvex/results/qualification.json"
QUAL_PATH="${DISCOVERY_PATH:-${PHASE225_RECORDED_PATH:-$PATH}}"
RUN244=$(mktemp -d "$REPO/experiment/results/phase244-gmp-XXXXXX")
CAMPAIGN_ARGS=()
if test -n "${PHASE225_PARENT:-}" && test -s "$PHASE225_PARENT/manifest.json"; then
  CAMPAIGN_ARGS+=(--campaign-manifest "$PHASE225_PARENT/manifest.json")
fi

STATUS244=0
env PATH="$QUAL_PATH" "$PY" "${TOOLING244:?}/experiment/reconcile_gmp_qualification.py" \
  --discovery-dir "$DISCOVERY" --qualification "$FULL" --qualification "$RECOVERY" \
  "${CAMPAIGN_ARGS[@]}" --output "$RUN244/reconciliation.json" \
  > "$RUN244/reconciliation.log" 2>&1 || STATUS244=$?
printf 'status=%s result=%s\n' "$STATUS244" "$RUN244"
tail -n 8 "$RUN244/reconciliation.log"
```

退出码 3 表示已有对账清单且正式资格仍待核验。退出码 2 时查看输入或证据错误。汇总应覆盖 106 个上下文、344 条候选。其中 104 个上下文具有已登记绑定包，两条前端兼容性阻塞仍保留。实际唯一位置匹配和入口核验数量由报告决定。

查看 `mappingStatusCounts`、`buildAndTestStatusCounts` 和 `campaignConfigurationErrors`。先选具有唯一位置对应和完整派生操作数合同的上下文做正式主链试跑。有对应工程入口的案例优先用于 L0–L2 及适用的 L3 验证。已有有限项目测试仍需片段执行证据支持 L1 的片段覆盖。
