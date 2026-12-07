# GMP 同行宏展开的标记来源复验

Phase245 在 Phase244 的位置对账之后，针对仍有歧义的上下文使用原记录的 Clang 命令采集展开后标记。采集前后复核源文件、依赖、原报告与编译器。原始宏展开的文件、行、列与宏定义中的拼写位置都对上时，才取该处完整 asm 标记序列。随后与 GCC 冻结预处理产物中已绑定的候选语句逐标记比较。只有原始记录和派生语句都唯一对应时，才标为 `unique_token_provenance_match`。同一来源位置出现多次、标记序列相同、证据不足或编译器环境不一致时保留歧义。该证据用于对应关系核验，源码编辑和正式翻译仍由后续流程授权。

在实验容器内，将 `TOOLING245` 设置为 Phase245 工作树，并沿用原发现和产生编译器 AST 报告时的环境。下面命令复用已有清单与绑定产物，仅对识别为歧义的上下文调用编译器采集标记。

```bash
REPO=$(git rev-parse --show-toplevel)
PY="${PHASE235_PYTHON:-$(command -v python3)}"
DISCOVERY="$REPO/experiment/results/phase240-gmp-6NOJ7y/discovery"
FULL="$REPO/experiment/results/phase241-gmp-kMYaBA/full/qualification.json"
RECOVERY="$REPO/experiment/results/phase242-gmp-warnings-qUzvex/results/qualification.json"
QUAL_PATH="${DISCOVERY_PATH:-${PHASE225_RECORDED_PATH:-$PATH}}"
RUN245=$(mktemp -d "$REPO/experiment/results/phase245-gmp-XXXXXX")
CAMPAIGN_ARGS=()
if test -n "${PHASE225_PARENT:-}" && test -s "$PHASE225_PARENT/manifest.json"; then
  CAMPAIGN_ARGS+=(--campaign-manifest "$PHASE225_PARENT/manifest.json")
fi

STATUS245=0
env PATH="$QUAL_PATH" "$PY" "${TOOLING245:?}/experiment/reconcile_gmp_qualification.py" \
  --discovery-dir "$DISCOVERY" --qualification "$FULL" --qualification "$RECOVERY" \
  "${CAMPAIGN_ARGS[@]}" --output "$RUN245/reconciliation.json" \
  --token-evidence-dir "$RUN245/token-evidence" \
  > "$RUN245/reconciliation.log" 2>&1 || STATUS245=$?
printf 'status=%s result=%s\n' "$STATUS245" "$RUN245"
tail -n 10 "$RUN245/reconciliation.log"
```

退出码 3 表示已保存对账报告，正式翻译资格仍待核验。退出码 2 表示整体输入或流程错误。核对 `mappingStatusCounts`，现有 256 条位置唯一记录及 2 条缺少绑定的记录应保持各自状态。原 86 条歧义记录中，只有标记证据闭合的条目才会转为 `unique_token_provenance_match`。每个采集上下文的原始标记日志保存在 `token-evidence/context-*/tokens.stderr`，报告的 `contexts[].tokenEvidence` 提供命令、摘要或阻塞原因。
