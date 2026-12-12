#pragma once

#include <map>
#include <optional>
#include <string>
#include <vector>

namespace riscv2x86 {

// 单个操作数的约束与绑定
struct AsmOperand {
    struct CompilerType {
        std::string canonicalType, pointeeType, qualifiers, pointeeQualifiers;
        unsigned widthBits = 0, alignmentBytes = 0;
        unsigned pointeeWidthBits = 0, pointeeAlignmentBytes = 0;
        bool isInteger = false, isPointer = false, isSigned = false;
        bool pointeeIsInteger = false, sideEffectFree = false, modifiableLvalue = false;
        bool expressionRepeatable = false;
        bool isFloating = false;
        std::string floatingFormat;
    };
    std::string constraint;       // 例如 "r", "=r", "+m", "I"
    std::string exprText;         // 对应的 C 表达式原始文本
    std::string symbolicName;     // [name] 形式的符号名（可空）
    bool isOutput = false;
    bool isTied = false;
    bool isEarlyClobber = false;
    CompilerType compilerType;
    CompilerType compilerAddressType;
    std::string compilerFixedRegister;
    struct FixedRegisterDeclaration {
        std::string scope, spellingFile, declarationText;
        int declarationBegin = -1, declarationEnd = -1;
        int labelBegin = -1, labelEnd = -1;
        unsigned functionAsmCount = 0;
        unsigned currentAsmReferences = 0, otherAsmReferences = 0;
        bool asmUseInventoryComplete = false;
    } fixedRegisterDeclaration;
};

// asm 片段类型
enum class AsmKind {
    InlineBasic,      // 基本 asm("...")
    InlineExtended,   // asm(... : ... : ... : ...)
    InlineGoto,       // asm goto
    FileScope,        // 顶层 asm
    DotSFile          // .S 文件（独立处理）
};

// Authoritative source-shell mapping for one GNU asm-goto target.  This is
// emitted by the Clang frontend; later Python phases never recover it by
// parsing the asm template or renderer output.
struct AsmGotoEdge {
    std::string asmTarget;
    std::string cLabel;
    // Index in Clang's resolved goto-label array.  This is deliberately
    // distinct from GNU's numeric %lN operand number, which is offset by all
    // output and input operands.
    unsigned exitCode = 0;
    // Stable host-C continuation identity.  This is created by the frontend
    // from its resolved asm-goto label list; it is not a lifted machine-code
    // address and must never be reconstructed from synthetic assembler labels.
    std::string targetContinuationId;
};

struct AsmFragment {
    AsmKind kind;
    std::string rawAsmText;                 // 模板原文
    std::vector<AsmOperand> outputs;
    std::vector<AsmOperand> inputs;
    std::vector<std::string> clobbers;      // 包含 "memory", "cc" 等
    std::vector<std::string> gotoLabels;
    std::vector<AsmGotoEdge> gotoEdges;
    // Authoritative host-C control-flow surface for GNU asm goto.  The
    // successor set contains exactly fallthrough + every goto edge target.
    std::string asmGotoFallthroughContinuationId;
    std::vector<std::string> asmGotoSuccessorContinuationIds;
    bool asmGotoControlFlowComplete = false;
    // Deprecated compatibility fields. New frontends leave these empty:
    // predicate authority is produced by the Phase-6A AST/CFG/decoder join,
    // never by parsing rawAsmText.
    std::string asmGotoConditionKind;
    int asmGotoConditionOperandIndex = -1;
    bool isVolatile = false;

    // GNU inline asm operand index -> host C/C++ expression width in bits.
    //
    // GNU operand 编号规则：
    //   outputs: 0 .. getNumOutputs() - 1
    //   inputs:  getNumOutputs() .. getNumOutputs() + getNumInputs() - 1
    //
    // 例如：
    //   : "=r"(result)
    //   : "r"(a), "r"(b)
    //
    // 则：
    //   operandWidthBits[0] == width(result)
    //   operandWidthBits[1] == width(a)
    //   operandWidthBits[2] == width(b)
    //
    // 这是来自 Clang AST type analysis 的源级事实，而不是寄存器宽度。
    std::map<unsigned, unsigned> operandWidthBits;

    // 源码位置
    std::string fileName;
    unsigned line = 0;
    unsigned column = 0;
    unsigned beginOffset = 0;     // 在源文件中的字节偏移
    unsigned endOffset = 0;
    // Compiler AST token range, distinct from the replacement statement range.
    int astBeginOffset = -1;
    int astEndOffset = -1;

    // 所属函数
    std::string enclosingFunction;

    // 唯一 id（用于后续阶段索引）
    std::string id;
};

} // namespace riscv2x86
