//
// Created by jin on 24-8-27.
//

#include "MyInstrumentationPass.h"

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/UniqueVector.h"
#include "llvm/Analysis/CallGraph.h"
#include "llvm/Analysis/PostDominators.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/IR/DebugInfoMetadata.h"
#if LLVM_VERSION_MAJOR >= 20
#include "llvm/IR/DebugProgramInstruction.h"
#endif
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Operator.h"
#include "llvm/BinaryFormat/Dwarf.h"
#include "llvm/Bitcode/BitcodeWriter.h"
#include "llvm/Demangle/Demangle.h"
#include "llvm/IR/Dominators.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/MD5.h"
#include "llvm/Support/Path.h"
#include "llvm/Passes/PassPlugin.h"
#include "llvm/Transforms/Utils/BasicBlockUtils.h"

#include <sstream>
#include "llvm/ADT/SmallString.h"
#include <variant>

using namespace llvm;

// Keep implementation symbols private: the installed LLVM also contains an
// older Instrumentor and MyInstrumentation pass. ELF interposition must not
// replace this plugin with those implementations.
namespace {

// define some types
const std::string FuzzEntryFuncName = "LLVMFuzzerTestOneInput";

using ConditionalJumpInst = std::variant<BranchInst *, SwitchInst *>;

// for branch instruction, the second element is 1 for true, 0 for false
// For switches, the second element is the successor/arm index (default = 0).
using ConditionalInstAndDirection = std::pair<ConditionalJumpInst, int>;
using ConditionalJumpPath = std::vector<ConditionalInstAndDirection>;

// signature, function name, return type, parameter types
using FunctionDeclaration =
std::tuple<std::string, std::string, std::string, std::vector<std::string>>;

static bool EnableMyInstrumentationFlag = false;
static bool EnableDebugInfoFlag = false;

bool isIntrinsicFuncName(StringRef FuncName) {
  return FuncName.starts_with("llvm.") || FuncName.starts_with("sancov.") ||
         FuncName.starts_with("asan.") || FuncName.starts_with("msan.") ||
         FuncName.starts_with("tsan.") || FuncName.starts_with("ubsan.") ||
         FuncName.starts_with("dfsan.") || FuncName.starts_with("scudo.") ||
         FuncName.starts_with("__sanitizer_") ||
         FuncName.contains(".module_ctor") ||
         FuncName.starts_with("__local_stdio_") ||
         FuncName.starts_with("__my_instr_") ||
         FuncName.starts_with("__cxx_global");
}

void writeModuleToBitcodeFile(Module &M, const std::string &FileName) {
  std::error_code EC;
  raw_fd_ostream File(FileName, EC, sys::fs::OF_None);

  if (EC) {
    outs() << "[MyPass] "
        << "Error opening file: " << EC.message() << "\n";
    return;
  }

  WriteBitcodeToFile(M, File);
  File.close();
}

std::string getDITypeName(DIType *Ty) {
  if (!Ty)
    return "void";

  if (auto *BT = dyn_cast<DIBasicType>(Ty)) {
    return BT->getName().str();
  }
  if (auto *DT = dyn_cast<DIDerivedType>(Ty)) {
    std::string BaseName = getDITypeName(DT->getBaseType());
    switch (DT->getTag()) {
    case dwarf::DW_TAG_pointer_type:
      return BaseName + "*";
    case dwarf::DW_TAG_reference_type:
      return BaseName + "&";
    case dwarf::DW_TAG_const_type:
      return "const " + BaseName;
    case dwarf::DW_TAG_volatile_type:
      return "volatile " + BaseName;
    case dwarf::DW_TAG_typedef:
      return DT->getName().str().empty() ? BaseName : DT->getName().str();
    default:
      return BaseName;
    }
  } else if (auto *CT = dyn_cast<DICompositeType>(Ty)) {
    // struct, class, union
    std::string Tag;
    switch (CT->getTag()) {
    case dwarf::DW_TAG_structure_type:
      Tag = "struct ";
      break;
    case dwarf::DW_TAG_class_type:
      Tag = "class ";
      break;
    case dwarf::DW_TAG_union_type:
      Tag = "union ";
      break;
    default:
      Tag = "";
      break;
    }
    return Tag + CT->getName().str();
  }

  return Ty->getName().str().empty() ? "unknown" : Ty->getName().str();
}

FunctionDeclaration getFunctionInfo(Function &F) {
  std::string Signature, Name, ReturnType;
  std::vector<std::string> ParamTypes;

  DISubprogram *SP = F.getSubprogram();
  assert(SP && "Function does not have debug info");

  auto *FuncType = dyn_cast_or_null<DISubroutineType>(SP->getType());
  if (!FuncType) {
    Name = SP->getName().str();
    ReturnType = "<unknown>";
    Signature = ReturnType + " " + Name + "<no_type_info>";
    return {Signature, Name, ReturnType, ParamTypes};
  }

  auto Args = FuncType->getTypeArray();
  if (Args.size() == 0) {
    Name = SP->getName().str();
    ReturnType = "<unknown>";
    Signature = ReturnType + " " + Name + "(<no_arg_array>)";
    return {Signature, Name, ReturnType, ParamTypes};
  }

  // 返回类型
  // Void returns and variadic argument sentinels have null debug types.
  DIType *RetTy = dyn_cast_or_null<DIType>(Args[0]);
  ReturnType = getDITypeName(RetTy);

  // 函数名
  Name = SP->getName().str();

  // 参数类型
  for (size_t I = 1; I < Args.size(); ++I) {
    DIType *ArgTy = dyn_cast_or_null<DIType>(Args[I]);
    ParamTypes.push_back(getDITypeName(ArgTy));
  }

  // 构造签名字符串
  std::ostringstream Sig;
  Sig << ReturnType << " " << Name << "(";
  for (size_t I = 0; I < ParamTypes.size(); ++I) {
    if (I > 0)
      Sig << ", ";
    Sig << ParamTypes[I];
  }
  Sig << ")";
  Signature = Sig.str();

  return {Signature, Name, ReturnType, ParamTypes};
}

bool isInstrumentedFunc(Function *F) {
  return F && !F->empty() && F->getSubprogram() &&
         F->getSubprogram()->getName() != "" &&
         !F->isIntrinsic() && // not intrinsic
         !isIntrinsicFuncName(F->getName()) &&
         !F->getName().empty() && // not empty name
         F->getLinkage() !=
         GlobalValue::AvailableExternallyLinkage; // declare but not define
}

// 把Instruction转换为字符串
std::string instructionToString(const Instruction *const Inst) {
  std::string Str;
  raw_string_ostream RSO(Str);
  Inst->print(RSO);
  return RSO.str();
}

bool canReachHelper(CallGraph &CG, Function *Src, Function *Dst,
                    std::set<Function *> &Visited) {
  if (Src == Dst)
    return true;

  if (!Visited.insert(Src).second)
    return false;

  CallGraphNode *Node = CG[Src];
  for (auto &CallRecord : *Node) {
    if (!CallRecord.first.has_value()) {
      // reference edge, ignore it for now
      continue;
    }
    Function *Callee = CallRecord.second->getFunction();
    if (Callee && canReachHelper(CG, Callee, Dst, Visited))
      return true;
  }

  return false;
}

// find if there is a path from Src to Dst in the call graph
bool canReach(CallGraph &CG, Function *Src, Function *Dst) {
  std::set<Function *> Visited;
  return canReachHelper(CG, Src, Dst, Visited);
}

// get maximum line number of the function
std::string debugFilePath(const DIFile *File) {
  if (!File) return "";
  SmallString<256> Path(File->getFilename());
  if (!sys::path::is_absolute(Path)) {
    Path = File->getDirectory();
    sys::path::append(Path, File->getFilename());
  }
  sys::path::remove_dots(Path, true);
  return Path.str().str();
}

unsigned getMaximumLine(Function &F) {
  unsigned EndLine = 0;

  for (BasicBlock &BB : F) {
    for (Instruction &I : BB) {
      if (DILocation *Loc = I.getDebugLoc()) {
        if (debugFilePath(Loc->getFile()) != debugFilePath(F.getSubprogram()->getFile()))
          continue;
        unsigned Line = Loc->getLine();
        // update
        if (Line > EndLine) {
          EndLine = Line;
        }
      }
    }
  }

  return EndLine;
}

// get the actual path of the function's source file
std::string getFunctionFileAbsolutePath(Function &F) {
  if (DISubprogram *SP = F.getSubprogram()) {
    if (DIFile *File = SP->getFile()) {
      std::string FilePath = File->getFilename().str();
      std::string Directory = File->getDirectory().str();

      // if the file path is not absolute, then append the directory
      if (!Directory.empty() && !llvm::sys::path::is_absolute(FilePath)) {
        return Directory + "/" + FilePath;
      }
      return FilePath;
    }
  }
  return "";
}

std::string getTypeString(llvm::Type *Ty) {
  std::string Str;
  raw_string_ostream RSO(Str);
  Ty->print(RSO, false, false);
  return RSO.str();
}

void tracePaths(
    BasicBlock *BB, ConditionalJumpPath JumpStack,
    std::map<Function *, std::vector<ConditionalJumpPath>> &CallToJumps,
    std::set<BasicBlock *> &Visited, DominatorTree &DT) {
  if (!BB || Visited.count(BB))
    return;
  Visited.insert(BB);

  // Check for function calls
  for (Instruction &I : *BB) {
    if (auto *CI = dyn_cast<CallBase>(&I)) {
      Function *CalledFunc = dyn_cast<Function>(CI->getCalledOperand()->stripPointerCasts());
      if (CalledFunc && isInstrumentedFunc(CalledFunc)) {
        ConditionalJumpPath NewJumpStack;

        // remove the jumps that do not dominate the current block
        // e.g., F {
        // if(X) {..} else {..}
        // CalledFunc();
        // }
        // The jump X is not related to the call site of CalledFunc.
        // Although jump X is in the stack, we should not record it.
        for (const auto &Pair : JumpStack) {
          ConditionalJumpInst TheJumpInst = Pair.first;
          int Direction = Pair.second;
          Instruction *TheActualJumpInst = nullptr;
          BasicBlock *SuccessorOfTheJumpInst = nullptr;
          if (std::holds_alternative<BranchInst *>(TheJumpInst)) {
            BranchInst *Tmp = std::get<BranchInst *>(TheJumpInst);
            if (Direction == 1) {
              // true
              SuccessorOfTheJumpInst =
                  Tmp->getSuccessor(0); // the first successor
            } else {
              // false
              SuccessorOfTheJumpInst =
                  Tmp->getSuccessor(1); // the second successor
            }
            TheActualJumpInst = Tmp;
          } else if (std::holds_alternative<SwitchInst *>(TheJumpInst)) {
            SwitchInst *Tmp = std::get<SwitchInst *>(TheJumpInst);
            SuccessorOfTheJumpInst = Tmp->getSuccessor(Direction);

            TheActualJumpInst = Tmp;
          } else {
            llvm_unreachable("Unknown jump instruction type");
          }
          // only record the jumps that dominate the current block
          if (DT.dominates(BasicBlockEdge(TheActualJumpInst->getParent(),
                                          SuccessorOfTheJumpInst), BB)) {
            NewJumpStack.push_back(Pair);
          }
        }

        CallToJumps[CalledFunc].push_back(NewJumpStack);
      }
    }
  }
  // Check for conditional branches and switches
  for (Instruction &I : *BB) {
    if (auto *BI = dyn_cast<BranchInst>(&I)) {
      if (BI->isConditional() && BI->getDebugLoc()) {
        assert(BI->getNumSuccessors() == 2 &&
            "Conditional branch should have exactly two successors");

        BasicBlock *TrueSucc =
            BI->getSuccessor(0); // The first successor is the true successor
        BasicBlock *FalseSucc =
            BI->getSuccessor(1); // The second successor is the false successor

        ConditionalJumpPath TruePath = JumpStack; // a copy of JumpStack
        ConditionalJumpPath FalsePath = JumpStack; // a copy of JumpStack

        if (BI->getDebugLoc().getLine() != 0) {
          TruePath.emplace_back(std::make_pair(BI, 1));
          FalsePath.emplace_back(std::make_pair(BI, 0));
          tracePaths(TrueSucc, TruePath, CallToJumps, Visited, DT);
          tracePaths(FalseSucc, FalsePath, CallToJumps, Visited, DT);
        } else {
          tracePaths(TrueSucc, TruePath, CallToJumps, Visited, DT);
          tracePaths(FalseSucc, FalsePath, CallToJumps, Visited, DT);
        }
        return; // Avoid normal successor traversal
      }
    } else if (auto *SI = dyn_cast<SwitchInst>(&I)) {
      if (SI->getDebugLoc()) {
        BasicBlock *DefaultBB = SI->getDefaultDest();

        unsigned ArmID = 0;
        for (auto Case : SI->cases()) {
          ++ArmID;
          BasicBlock *CaseBB = Case.getCaseSuccessor();
          int CaseValue = ArmID;

          ConditionalJumpPath CasePath = JumpStack;
          if (SI->getDebugLoc().getLine() != 0) {
            CasePath.emplace_back(std::make_pair(SI, CaseValue));
            tracePaths(CaseBB, CasePath, CallToJumps, Visited, DT);
          } else {
            tracePaths(CaseBB, CasePath, CallToJumps, Visited, DT);
          }
        }

        // Handle default case
        ConditionalJumpPath DefaultPath = JumpStack;
        if (SI->getDebugLoc().getLine() != 0) {
          DefaultPath.emplace_back(
              std::make_pair(SI, 0)); // arm 0 is default
          tracePaths(DefaultBB, DefaultPath, CallToJumps, Visited, DT);
        } else {
          tracePaths(DefaultBB, DefaultPath, CallToJumps, Visited, DT);
        }

        return; // Avoid normal successor traversal
      }
    }
  }

  // If no branch or switch, continue normal successor traversal
  for (auto *Succ : successors(BB)) {
    tracePaths(Succ, JumpStack, CallToJumps, Visited, DT);
  }
}

/// find all the branch paths of the callee functions
/// e.g., if the function F calls G, this approach will find all the paths from
/// the entry block of F to the call site of G, and record the branch conditions
/// along the path. One path is a ConditionalJumpPath. There may be multiple
/// ConditionalJumpPath for a callee function.
std::map<Function *, std::vector<ConditionalJumpPath>>
findCalleeConditionalJumpPath(Function &F) {
  std::map<Function *, std::vector<ConditionalJumpPath>> CallToJumps;
  std::set<BasicBlock *> Visited;

  DominatorTree DT = DominatorTree(F);

  tracePaths(&F.getEntryBlock(), {}, CallToJumps, Visited, DT);

  return CallToJumps;
}

class Instrumentor {
public:
  Instrumentor(Module &Mod, ModuleAnalysisManager &ModAnalysis) {
    M = &Mod;
    MA = &ModAnalysis;
    C = &M->getContext();
    EnableDebugInfo = EnableDebugInfoFlag;
    IRBuilder<> IRB(*C);

    // void __my_instr_api_enter(i64 api_id)
    APIInvocationEnterCallBack = M->getOrInsertFunction(
        "__my_instr_api_enter", IRB.getVoidTy(), IRB.getInt64Ty());

    // void __my_instr_api_exit(i64 api_id)
    APIInvocationExitCallBack = M->getOrInsertFunction(
        "__my_instr_api_exit", IRB.getVoidTy(), IRB.getInt64Ty());

    // void __my_instr_icmp_operand(i64 branch_id, i64 opcode, i64 predicate,
    // i64 op1_value, i64 op2_value, i64 op1_type, i64 op2_type,
    // i8 true_or_false);
    ICmpCallBack = M->getOrInsertFunction(
        "__my_instr_icmp_operand", IRB.getVoidTy(), IRB.getInt64Ty(),
        IRB.getInt64Ty(), IRB.getInt64Ty(), IRB.getInt64Ty(), IRB.getInt64Ty(),
        IRB.getInt64Ty(), IRB.getInt64Ty(), IRB.getInt8Ty());

    // void __my_instr_fcmp_operand(i64 branch_id, i64 opcode, i64 predicate,
    // f64 op1_value, f64 op2_value, i64 op1_type, i64 op2_type,
    // i8 true_or_false);
    FCmpCallBack = M->getOrInsertFunction(
        "__my_instr_fcmp_operand", IRB.getVoidTy(), IRB.getInt64Ty(),
        IRB.getInt64Ty(), IRB.getInt64Ty(), IRB.getDoubleTy(),
        IRB.getDoubleTy(), IRB.getInt64Ty(), IRB.getInt64Ty(), IRB.getInt8Ty());

    // void __my_instr_switch_operand(i64 switch_id, i64 value);
    SwitchCallBack =
        M->getOrInsertFunction("__my_instr_switch_arm_v1", IRB.getVoidTy(),
                               IRB.getInt64Ty(), IRB.getInt32Ty(),
                               IRB.getInt32Ty(), IRB.getInt64Ty());

    // void __my_instr_unknown_condition(i64 branch_id, i8 true_or_false);
    UnknownConditionCallBack =
        M->getOrInsertFunction("__my_instr_unknown_condition", IRB.getVoidTy(),
                               IRB.getInt64Ty(), IRB.getInt8Ty());

    // void __my_instr_function_enter(i64 func_id)
    FunctionEnterCallBack = M->getOrInsertFunction(
        "__my_instr_function_enter", IRB.getVoidTy(), IRB.getInt64Ty());

    char *Tmp = getenv("MY_OUTPUT_FILE_NAME");
    ClangOutputFileName = Tmp != NULL ? Tmp : M->getName().str();

    setSortedFunctionsOfTheModule();
  }

  // Snapshot all facts before API invoke splitting or any callbacks modify CFG.
  void prepareOriginalCFG() {
    for (Function *F : SortedFunctionsOfTheModule)
      if (isInstrumentedFunc(F)) RecordedFunctions.insert(F);
    for (Function *F : SortedFunctionsOfTheModule) {
      if (!isInstrumentedFunc(F) || isDriverFunction(F)) continue;
      DominatorTree DT(*F);
      DenseMap<BasicBlock *, unsigned> BlockIDs;
      unsigned Next = 0;
      for (BasicBlock &BB : *F) BlockIDs[&BB] = Next++;
      for (BasicBlock &BB : *F) {
        Instruction *Term = BB.getTerminator();
        auto *BI = dyn_cast<BranchInst>(Term);
        auto *SI = dyn_cast<SwitchInst>(Term);
        if (!SI && (!BI || !BI->isConditional())) continue;
        RecordedConditionalJumps.insert(Term);
        Value *Cond = SI ? SI->getCondition() : BI->getCondition();
        json::Object Info;
        std::string Kind = "other";
        if (SI) Kind = "switch";
        else if (isa<ICmpInst>(Cond)) Kind = "icmp";
        else if (isa<FCmpInst>(Cond)) Kind = "fcmp";
        else if (isa<PHINode>(Cond)) Kind = "phi";
        else if (auto *BO = dyn_cast<BinaryOperator>(Cond)) {
          if (BO->getOpcode() == Instruction::And || BO->getOpcode() == Instruction::Or ||
              BO->getOpcode() == Instruction::Xor) Kind = BO->getOpcodeName();
        }
        std::string ConditionText;
        raw_string_ostream ConditionOS(ConditionText);
        Cond->print(ConditionOS);
        Info["ir_condition"] = ConditionOS.str();
        Info["direction_confidence"] = "ir_raw";
        Info["condition_kind"] = Kind;
        Info["predicate"] = isa<CmpInst>(Cond)
            ? CmpInst::getPredicateName(cast<CmpInst>(Cond)->getPredicate()).str() : "";
        Info["condition_bitwidth"] = Cond->getType()->getScalarSizeInBits();
        Info["ir_confidence"] = "ir_exact";
        Info["source_mapping"] = "source_unknown";
        Info["block_id"] = BlockIDs[&BB];
        std::string JumpShape = Kind + valueShape(Cond);
        if (SI) for (auto Case : SI->cases()) JumpShape += "case:" + bitPattern(Case.getCaseValue()->getValue());
        for (auto *Succ : successors(&BB)) JumpShape += "[" + blockShape(Succ) + "]";
        std::string Fingerprint = structuralHash(JumpShape);
        Info["jump_fingerprint"] = Fingerprint;
        json::Array Origins;
        json::Array Operands;
        if (!SI && isa<Instruction>(Cond)) {
          for (Value *Op : cast<Instruction>(Cond)->operands())
            if (!isa<BasicBlock>(Op)) { Operands.push_back(operandSummary(Op)); Origins.push_back(traceCondition(Op)); }
        } else { Operands.push_back(operandSummary(Cond)); Origins.push_back(traceCondition(Cond)); }
        Info["operand_origins"] = std::move(Origins);
        Info["operands"] = std::move(Operands);
        json::Array Arms;
        for (unsigned S = 0; S < Term->getNumSuccessors(); ++S) {
          BasicBlock *Succ = Term->getSuccessor(S);
          unsigned ArmID = SI ? S : (S == 0 ? 1 : 0);
          json::Object Arm{{"arm_id", ArmID},
              {"arm_kind", SI ? (S == 0 ? "default" : "case") : (S == 0 ? "true" : "false")},
              {"raw_direction", ArmID}, {"target_block_id", BlockIDs[Succ]}};
          if (SI && S) {
            auto Case = SI->case_begin() + (S - 1);
            Arm["case_bitwidth"] = Case->getCaseValue()->getBitWidth();
            Arm["case_value"] = bitPattern(Case->getCaseValue()->getValue());
          }
          json::Array Callees;
          bool HasLocation = false;
          for (Instruction &I : *Succ) {
            if (!HasLocation && I.getDebugLoc() && I.getDebugLoc().getLine()) {
              Arm["target_source"] = json::Object{
                  {"file", debugFilePath(I.getDebugLoc()->getFile())},
                  {"line", I.getDebugLoc().getLine()}, {"col", I.getDebugLoc().getCol()}};
              HasLocation = true;
            }
            if (auto *CB = dyn_cast<CallBase>(&I))
              if (auto *Callee = dyn_cast<Function>(CB->getCalledOperand()->stripPointerCasts()))
                if (!isIntrinsicFuncName(Callee->getName())) Callees.push_back(Callee->getName().str());
          }
          Arm["arm_fingerprint"] = structuralHash(Fingerprint + ":" + std::to_string(ArmID) + blockShape(Succ));
          Arm["direct_callees"] = std::move(Callees);
          std::set<BasicBlock *> Reachable;
          SmallVector<BasicBlock *, 16> Work{Succ};
          while (!Work.empty()) {
            BasicBlock *Current = Work.pop_back_val();
            if (!Reachable.insert(Current).second) continue;
            for (auto *Dest : successors(Current)) Work.push_back(Dest);
          }
          Arm["reachable_blocks"] = (int64_t)Reachable.size();
          unsigned Dominated = 0;
          std::set<std::pair<std::string, unsigned>> Lines;
          BasicBlockEdge Edge(&BB, Succ);
          for (BasicBlock &Candidate : *F) {
            if (!DT.dominates(Edge, &Candidate)) continue;
            ++Dominated;
            for (Instruction &I : Candidate) {
              auto Loc = I.getDebugLoc();
              if (!Loc || !Loc.getLine()) continue;
              std::string File = debugFilePath(Loc->getFile());
              // External inline instructions do not inflate this function's gain.
              if (File == debugFilePath(F->getSubprogram()->getFile()))
                Lines.insert({File, Loc.getLine()});
            }
          }
          Arm["edge_dominated_blocks"] = Dominated;
          json::Array SourceLines;
          for (const auto &L : Lines)
            SourceLines.push_back(json::Object{{"file", L.first}, {"line", L.second}});
          Arm["exclusive_source_lines"] = std::move(SourceLines);
          Arms.push_back(std::move(Arm));
        }
        Info["arms"] = std::move(Arms);
        OriginalBranchMetadata[Term] = std::move(Info);
      }
    }
    std::unique_ptr<json::Object> Graph(getCallGraphWithConditionalJump());
    OriginalCallGraph = std::move(*Graph);
    prepareCallSites();
  }

  void performAPIInvocationInstrumentation() {
    outs() << "[MyPass] "
        << "performing API invocation instrumentation\n";

    clock_t Start = clock();
    instrumentApiInvocations();
    outs() << "[MyPass] "
        << "finish API invocation instrumentation, elapsed time: "
        << (double)(clock() - Start) / CLOCKS_PER_SEC << "s\n";
  }

  void performConditionalJumpInstrumentation() {
    outs() << "[MyPass] "
        << "performing conditional jump instrumentation\n";
    clock_t Start = clock();
    instrumentConditionalJumps();
    outs() << "[MyPass] "
        << "finish conditional jump instrumentation, elapsed time: "
        << (double)(clock() - Start) / CLOCKS_PER_SEC << "s\n";
  }

  void performFunctionInstrumentation() {
    outs() << "[MyPass] "
        << "performing function instrumentation\n";
    clock_t Start = clock();
    instrumentFunctions();
    outs() << "[MyPass] "
        << "finish function instrumentation, elapsed time: "
        << (double)(clock() - Start) / CLOCKS_PER_SEC << "s\n";
  }

  void dumpResult() {
    json::Object Res;
    Res["schema_version"] = 1;
    Res["runtime_abi_version"] = 1;
    Res["pass_version"] = "1.2.0";
    Res["llvm_version"] = LLVM_VERSION_STRING;
    const char *BuildID = getenv("AGENTGEN_INSTRUMENTATION_BUILD_ID");
    // Standalone opt users get a content identity; Executor supplies a unique
    // link identity to detect stale files even when the module is unchanged.
    SmallVector<char, 0> Bytes;
    raw_svector_ostream Bitcode(Bytes);
    WriteBitcodeToFile(*M, Bitcode);
    MD5 Hash;
    Hash.update(StringRef(Bytes.data(), Bytes.size()));
    MD5::MD5Result Digest;
    Hash.final(Digest);
    SmallString<32> Hex;
    MD5::stringifyResult(Digest, Hex);
    Res["build_id"] = BuildID && *BuildID ? std::string(BuildID) : Hex.str().str();
    Res["capabilities"] = json::Array{
        "function_hits", "branch_directions", "api_slots", "invoke_apis",
        "ir_condition", "call_graph", "switch_static", "structured_branches",
        "switch_arms_v1", "edge_exclusive_lines", "operand_origins", "indirect_calls", "call_sites", "jump_fingerprints"};
    json::Array APIArray;

    std::string Path = ClangOutputFileName + ".staticinfo.json";

    // Create the intermediate directories
    std::error_code DirEC =
        sys::fs::create_directories(sys::path::parent_path(Path));
    if (DirEC) {
      outs() << "[MyPass] "
          << "Can't create directories: " << DirEC.message() << "\n";
      return;
    }

    for (Function *F : InvokedAPIFunctions) {
      unsigned FunctionIndex = RecordedFunctions.insert(F);
      APIArray.push_back(FunctionIndex);
    }

    Res["APIs"] = std::move(APIArray);
    json::Array *JumpDebugInfo = getRecordedConditionalJumpsDebugInfo();
    Res["Jumps"] = std::move(*JumpDebugInfo);
    json::Array *FuncInfo = getRecordedFuncInfo();
    Res["Funcs"] = std::move(*FuncInfo);

    outs() << "[MyPass] "
        << "start generating call graph with conditional jump\n";
    clock_t Start = clock();
    json::Object *CallGraphWithConditionalJump =
        new json::Object(std::move(OriginalCallGraph));
    outs()
        << "[MyPass] "
        << "finish generating call graph with conditional jump, elapsed time: "
        << (double)(clock() - Start) / CLOCKS_PER_SEC << "s\n";
    Res["CallGraph"] = std::move(*CallGraphWithConditionalJump);
    for (auto &Site : OriginalCallSites) (*Site.getAsObject())["build_id"] = Res.getString("build_id")->str();
    for (auto &Site : OriginalIndirectCalls) (*Site.getAsObject())["build_id"] = Res.getString("build_id")->str();
    Res["CallSites"] = std::move(OriginalCallSites);
    Res["IndirectCalls"] = std::move(OriginalIndirectCalls);

    outs() << "[MyPass] "
        << "start dumping result to: " << Path << "\n";
    std::error_code EC = std::error_code();
    raw_fd_ostream File(Path, EC);
    if (File.has_error()) {
      outs() << "[MyPass] "
          << "Can't open file\n";
      return;
    }
    File << json::Value(std::move(Res));
    outs() << "[MyPass] "
        << "finish dumping result to: " << Path << "\n";
  }

  void dumpIR(std::string IdStr) {
    std::string FileName = ClangOutputFileName + "." + IdStr + ".bc";
    writeModuleToBitcodeFile(*M, FileName);
  }

private:
  Module *M;
  ModuleAnalysisManager *MA;
  LLVMContext *C;
  bool EnableDebugInfo;

  std::string ClangOutputFileName;

  FunctionCallee APIInvocationEnterCallBack;
  FunctionCallee APIInvocationExitCallBack;

  FunctionCallee FunctionEnterCallBack;

  FunctionCallee ICmpCallBack; // record for ICmp instruction's operands
  FunctionCallee FCmpCallBack; // record for FCmp instruction's operands
  FunctionCallee UnknownConditionCallBack; // record for unknown condition
  FunctionCallee SwitchCallBack; // record for switch instruction's operands

  std::map<Instruction *, json::Object> OriginalBranchMetadata;
  json::Object OriginalCallGraph;
  json::Array OriginalCallSites;
  json::Array OriginalIndirectCalls;

  UniqueVector<Function *> InvokedAPIFunctions;
  UniqueVector<Instruction *> RecordedConditionalJumps;
  UniqueVector<Function *> RecordedFunctions;

  UniqueVector<Function *> SortedFunctionsOfTheModule; // sorted functions of
  // the module, used for
  // deterministic output

  static std::string bitPattern(const APInt &Bits) {
    SmallString<64> Hex;
    Bits.toString(Hex, 16, false);
    // Fixed width hex, including leading zeros and non-byte-sized integers.
    return "0x" + std::string((Bits.getBitWidth() + 3) / 4 - Hex.size(), '0') + Hex.str().str();
  }

  json::Object operandSummary(Value *V) {
    Type *Ty = V->getType();
    json::Object Op{{"type", getTypeString(Ty)},
                    {"bitwidth", Ty->getScalarSizeInBits()}};
    if (V->hasName()) Op["debug_name"] = V->getName().str();
    if (auto *Arg = dyn_cast<Argument>(V)) Op["argument_index"] = Arg->getArgNo();
    if (auto *CI = dyn_cast<ConstantInt>(V)) {
      Op["constant_kind"] = "integer";
      Op["constant_bits"] = bitPattern(CI->getValue());
    } else if (auto *CF = dyn_cast<ConstantFP>(V)) {
      Op["constant_kind"] = "float";
      Op["constant_bits"] = bitPattern(CF->getValueAPF().bitcastToAPInt());
    }
    return Op;
  }

  // check if the demangled function name starts with LLVMFuzzerTestOneInput
  bool isDriverFunction(Function *F) {
    std::string FuncDemangleName = demangle(F->getName().str());
    return FuncDemangleName.find(FuzzEntryFuncName) == 0;
  }

  // instrumentation for fuzz driver
  void instrumentApiInvocations() {
    for (Function *F : SortedFunctionsOfTheModule) {
      SmallVector<CallBase *, 16> Calls;

      if (isDriverFunction(F)) {
        // find all the API invocations in the fuzz entry function
        for (BasicBlock &BB : *F) {
          for (Instruction &I : BB) {
            if (auto *CI = dyn_cast<CallBase>(&I)) {
              if (!isa<CallInst>(CI) && !isa<InvokeInst>(CI))
                continue;
              Function *Callee = dyn_cast<Function>(CI->getCalledOperand()->stripPointerCasts());
              // we assume the API we instrumented is not LLVM intrinsic and has
              // debug info
              if (isInstrumentedFunc(Callee)) {
                Calls.push_back(CI);
              }
            }
          }
        }

        for (CallBase *CI : Calls) {
          Function *Callee = dyn_cast<Function>(CI->getCalledOperand()->stripPointerCasts());
          if (!isInstrumentedFunc(Callee)) {
            continue;
          }
          // ABI: one-based API slot, NOT RecordedFunctions' function ID.
          // APIs[slot - 1] in staticinfo.json resolves it to a function ID.
          unsigned CalleeID = InvokedAPIFunctions.insert(Callee);
          if (EnableDebugInfo) {
            outs() << "[MyPass] "
                << "instrumented API name: " << Callee->getName() << "\n";
          }

          // Insert call before CI
          SmallVector<OperandBundleDef, 1> FuncletBundles;
          if (auto Bundle = CI->getOperandBundle(LLVMContext::OB_funclet))
            FuncletBundles.emplace_back(*Bundle);
          IRBuilder<> IRB(CI);
          IRB.CreateCall(APIInvocationEnterCallBack, {IRB.getInt64(CalleeID)},
                         FuncletBundles);

          if (auto *Invoke = dyn_cast<InvokeInst>(CI)) {
            // Exit only on this invoke's edges. Inserting in a shared successor
            // would pop another API's context (or an unrelated throwing call).
            // SplitEdge also updates normal-destination PHIs using invoke results.
            BasicBlock *Normal = SplitEdge(Invoke->getParent(), Invoke->getNormalDest());
            IRBuilder<> NormalBuilder(&*Normal->getFirstInsertionPt());
            NormalBuilder.CreateCall(APIInvocationExitCallBack,
                                     {NormalBuilder.getInt64(CalleeID)}, FuncletBundles);

            BasicBlock *Unwind = Invoke->getUnwindDest();
            if (Unwind->isLandingPad()) {
              if (!Unwind->getSinglePredecessor()) {
                SmallVector<BasicBlock *, 2> NewBlocks;
                SplitLandingPadPredecessors(Unwind, {Invoke->getParent()},
                                            ".api_exit", ".other", NewBlocks);
                Unwind = Invoke->getUnwindDest();
              }
              // A landingpad must remain the first non-PHI instruction.
              IRBuilder<> UnwindBuilder(Unwind->getLandingPadInst()->getNextNode());
              UnwindBuilder.CreateCall(APIInvocationExitCallBack,
                                       UnwindBuilder.getInt64(CalleeID));
            } else {
              // Windows EH uses funclets rather than Itanium landingpads.
              BasicBlock *Cleanup = ehAwareSplitEdge(Invoke->getParent(), Unwind);
#if LLVM_VERSION_MAJOR >= 20
              auto *Pad = cast<CleanupPadInst>(&*Cleanup->getFirstNonPHIIt());
#else
              auto *Pad = cast<CleanupPadInst>(Cleanup->getFirstNonPHI());
#endif
              IRBuilder<> UnwindBuilder(Pad->getNextNode());
              UnwindBuilder.CreateCall(APIInvocationExitCallBack,
                  {UnwindBuilder.getInt64(CalleeID)},
                  {OperandBundleDef("funclet", Pad)});
            }
          } else {
            // A trailing callback prevents this from being a tail call.
            cast<CallInst>(CI)->setTailCallKind(CallInst::TCK_None);
            IRBuilder<> IRB2(CI->getNextNode());
            IRB2.CreateCall(APIInvocationExitCallBack, {IRB2.getInt64(CalleeID)},
                           FuncletBundles);
          }
        }
      }
    }
  }

  static std::string structuralHash(StringRef Text) {
    MD5 Hash;
    Hash.update(Text);
    MD5::MD5Result Result;
    Hash.final(Result);
    SmallString<32> Hex;
    MD5::stringifyResult(Result, Hex);
    return Hex.str().str();
  }

  // No SSA names or block numbers: these change with the linked driver.
  std::string valueShape(Value *V, unsigned Depth = 0) {
    std::string S = getTypeString(V->getType());
    if (auto *C = dyn_cast<ConstantInt>(V)) return S + bitPattern(C->getValue());
    if (auto *C = dyn_cast<ConstantFP>(V)) return S + bitPattern(C->getValueAPF().bitcastToAPInt());
    if (isa<ConstantPointerNull>(V)) return S + "null";
    if (auto *A = dyn_cast<Argument>(V)) return S + "arg" + std::to_string(A->getArgNo());
    if (auto *F = dyn_cast<Function>(V)) return S + F->getName().str();
    if (auto *I = dyn_cast<Instruction>(V)) {
      S += I->getOpcodeName();
      if (auto *Cmp = dyn_cast<CmpInst>(I)) S += CmpInst::getPredicateName(Cmp->getPredicate()).str();
      if (Depth < 3)
        for (Value *Op : I->operands())
          if (!isa<BasicBlock>(Op)) S += "[" + valueShape(Op, Depth + 1) + "]";
    }
    return S;
  }

  std::string blockShape(BasicBlock *BB, unsigned Depth = 0) {
    std::string S;
    for (Instruction &I : *BB) {
      if (isa<DbgInfoIntrinsic>(I)) continue;
      S += std::string(I.getOpcodeName()) + ":" + getTypeString(I.getType()) + ";";
      if (auto *CB = dyn_cast<CallBase>(&I))
        if (auto *F = dyn_cast<Function>(CB->getCalledOperand()->stripPointerCasts())) S += F->getName().str();
    }
    auto *Term = BB->getTerminator();
    S += std::to_string(Term->getNumSuccessors());
    if (Depth < 2)
      for (auto *Succ : successors(BB)) S += "[" + blockShape(Succ, Depth + 1) + "]";
    return S;
  }

  DILocalVariable *argumentDebug(Argument *A) {
    for (BasicBlock &BB : *A->getParent())
      for (Instruction &I : BB) {
        if (auto *D = dyn_cast<DbgVariableIntrinsic>(&I))
          if (D->getVariable()->getArg() == A->getArgNo() + 1) return D->getVariable();
#if LLVM_VERSION_MAJOR >= 20
        for (DbgRecord &Record : I.getDbgRecordRange()) {
          auto *VariableRecord = dyn_cast<DbgVariableRecord>(&Record);
          if (VariableRecord &&
              VariableRecord->getVariable()->getArg() == A->getArgNo() + 1)
            return VariableRecord->getVariable();
        }
#endif
      }
    return nullptr;
  }

  DIType *argumentType(Argument *A) {
    if (auto *D = argumentDebug(A)) return D->getType();
    if (auto *SP = A->getParent()->getSubprogram())
      if (auto *Ty = SP->getType()) {
        auto Types = Ty->getTypeArray();
        if (Types.size() > A->getArgNo() + 1) return dyn_cast_or_null<DIType>(Types[A->getArgNo() + 1]);
      }
    return nullptr;
  }

  std::string fieldAt(DIType *Ty, uint64_t Bits, unsigned Depth = 0) {
    if (!Ty || Depth > 12) return "";
    if (auto *D = dyn_cast<DIDerivedType>(Ty)) return fieldAt(D->getBaseType(), Bits, Depth + 1);
    auto *C = dyn_cast<DICompositeType>(Ty);
    if (!C || C->getTag() != dwarf::DW_TAG_structure_type) return "";
    for (DINode *N : C->getElements()) {
      auto *D = dyn_cast<DIDerivedType>(N);
      if (!D || D->getTag() != dwarf::DW_TAG_member || D->isBitField()) continue;
      if (Bits < D->getOffsetInBits() || Bits >= D->getOffsetInBits() + D->getSizeInBits()) continue;
      std::string Nested = fieldAt(D->getBaseType(), Bits - D->getOffsetInBits(), Depth + 1);
      if (!Nested.empty()) return D->getName().str() + "." + Nested;
      if (Bits == D->getOffsetInBits()) return D->getName().str();
    }
    return "";
  }

  json::Object unknownOrigin(StringRef Reason) {
    return json::Object{{"kind", "Unknown"}, {"confidence", "unknown"}, {"uncertainty_reason", Reason.str()}};
  }

  // Bounded local provenance, never a whole-program alias or taint claim.
  json::Object traceCondition(Value *V, std::set<Value *> &Active, unsigned Depth,
                              unsigned &Remaining) {
    if (Depth >= 24 || Remaining == 0) return unknownOrigin("origin analysis limit");
    --Remaining;
    if (!Active.insert(V).second) return unknownOrigin("cyclic SSA dependency");
    struct Pop { std::set<Value *> &Set; Value *V; ~Pop() { Set.erase(V); } } Guard{Active, V};
    if (auto *A = dyn_cast<Argument>(V)) {
      auto *D = argumentDebug(A);
      return json::Object{{"kind", "Argument"}, {"arg_index", A->getArgNo()},
          {"arg_name", D ? D->getName().str() : A->getName().str()}, {"confidence", "local_exact"}};
    }
    if (auto *L = dyn_cast<LoadInst>(V)) {
      Value *Ptr = L->getPointerOperand()->stripPointerCasts();
      if (auto *Alloc = dyn_cast<AllocaInst>(Ptr)) {
        // Only the single, dominating, non-escaping local spill is exact.
        StoreInst *Store = nullptr;
        for (User *U : Alloc->users()) {
          if (auto *S = dyn_cast<StoreInst>(U)) {
            if (S->getPointerOperand() != Alloc || Store) return unknownOrigin("multiple or escaping local stores");
            Store = S;
          } else if (!isa<LoadInst>(U) && !isa<DbgInfoIntrinsic>(U)) return unknownOrigin("escaping local storage");
        }
        DominatorTree DT(*L->getFunction());
        if (Store && DT.dominates(Store, L)) return traceCondition(Store->getValueOperand(), Active, Depth + 1, Remaining);
        return unknownOrigin("local load without a unique dominating store");
      }
      if (auto *G = dyn_cast<GlobalVariable>(Ptr)) {
        if (!G->isConstant()) return unknownOrigin("mutable global memory");
      }
      auto O = traceCondition(Ptr, Active, Depth + 1, Remaining);
      O["confidence"] = "local_hint";
      O["uncertainty_reason"] = "memory aliasing and intervening writes are not analyzed";
      return O;
    }
    if (auto *GEP = dyn_cast<GEPOperator>(V)) {
      auto O = traceCondition(GEP->getPointerOperand(), Active, Depth + 1, Remaining);
      const DataLayout &DL = M->getDataLayout();
      APInt Offset(DL.getIndexTypeSizeInBits(GEP->getType()), 0);
      if (GEP->accumulateConstantOffset(DL, Offset) && Offset.isSignedIntN(64)) {
        int64_t Bytes = Offset.getSExtValue() + O.getInteger("offset").value_or(0);
        O["offset"] = Bytes;
        if (auto Arg = O.getInteger("arg_index")) {
          Function *F = dyn_cast<Instruction>(V) ? cast<Instruction>(V)->getFunction() : nullptr;
          std::string Field = F && Bytes >= 0 ? fieldAt(argumentType(F->getArg(*Arg)), Bytes * 8) : "";
          O["kind"] = "ArgumentField";
          if (!Field.empty()) O["field_name"] = Field;
          else { O["confidence"] = "local_hint"; O["uncertainty_reason"] = "field debug layout unavailable or ambiguous"; }
        }
      } else {
        O["confidence"] = "partial";
        O["uncertainty_reason"] = "nonconstant GEP offset";
      }
      return O;
    }
    if (auto *C = dyn_cast<CastInst>(V)) return traceCondition(C->getOperand(0), Active, Depth + 1, Remaining);
    if (auto *G = dyn_cast<GlobalVariable>(V)) {
      if (!G->isConstant()) return unknownOrigin("mutable global memory");
    }
    if (isa<Constant>(V)) return json::Object{{"kind", "GlobalConstant"}, {"confidence", "local_exact"}};
    if (isa<CallBase>(V)) return json::Object{{"kind", "CallResult"}, {"confidence", "local_exact"}};
    if (auto *I = dyn_cast<Instruction>(V)) {
      if (isa<AllocaInst>(I)) return json::Object{{"kind", "LocalValue"}, {"confidence", "local_exact"}};
      json::Array Origins;
      std::set<std::string> Unique;
      for (Value *Op : I->operands()) {
        if (isa<BasicBlock>(Op)) continue;
        auto O = traceCondition(Op, Active, Depth + 1, Remaining);
        std::string Key; raw_string_ostream OS(Key); OS << json::Value(std::move(O));
        if (Unique.insert(OS.str()).second) Origins.push_back(*json::parse(Key));
      }
      if (Origins.size() == 1) return std::move(*Origins[0].getAsObject());
      if (!Origins.empty()) return json::Object{{"kind", "Merged"}, {"confidence", "partial"},
          {"uncertainty_reason", "multiple local dependencies"}, {"origins", std::move(Origins)}};
      return json::Object{{"kind", "LocalValue"}, {"confidence", "local_exact"}};
    }
    return unknownOrigin("unsupported value");
  }

  json::Object traceCondition(Value *V) {
    std::set<Value *> Active;
    unsigned Remaining = 256;
    auto Origin = traceCondition(V, Active, 0, Remaining);
    Origin["type"] = getTypeString(V->getType());
    return Origin;
  }

  // Match callback fields by IR aggregate layout, never by arbitrary signature.
  std::string callbackField(Value *V) {
    auto *G = dyn_cast<GEPOperator>(V->stripPointerCasts());
    if (!G || !G->getSourceElementType()->isStructTy()) return "";
    std::string Key = getTypeString(G->getSourceElementType());
    unsigned Index = 0;
    for (Value *I : G->indices()) {
      if (Index++ == 0) continue;
      auto *C = dyn_cast<ConstantInt>(I);
      if (!C) return "";
      Key += ":" + bitPattern(C->getValue());
    }
    return Index > 1 ? Key : "";
  }

  void constantFunctions(Constant *C, std::set<Function *> &Functions,
                         std::set<Constant *> &Visited, unsigned Depth = 0) {
    if (!C || Depth > 16 || Visited.size() >= 4096 || !Visited.insert(C).second) return;
    if (auto *F = dyn_cast<Function>(C->stripPointerCasts())) { Functions.insert(F); return; }
    for (Value *V : C->operands())
      if (auto *Op = dyn_cast<Constant>(V)) constantFunctions(Op, Functions, Visited, Depth + 1);
  }

  // A bounded assignment summary also handles constructors such as
  // _cmsStageAllocPlaceholder(..., EvalPtr, ...) { stage->EvalPtr = EvalPtr; }.
  // These remain candidates: callers outside this module and aliases are unknown.
  void assignmentFunctions(Value *V,
      const std::map<Argument *, std::vector<Value *>> &Actuals,
      std::set<Function *> &Functions, std::set<Value *> &Active,
      unsigned Depth, unsigned &Remaining) {
    if (Depth >= 16 || !Remaining || !Active.insert(V).second) return;
    --Remaining;
    struct Pop { std::set<Value *> &Set; Value *V; ~Pop() { Set.erase(V); } } Guard{Active, V};
    Value *Stripped = V->stripPointerCasts();
    if (Stripped != V) { assignmentFunctions(Stripped, Actuals, Functions, Active, Depth + 1, Remaining); return; }
    if (auto *F = dyn_cast<Function>(V)) { Functions.insert(F); return; }
    if (auto *A = dyn_cast<Argument>(V)) {
      auto It = Actuals.find(A);
      if (It != Actuals.end()) for (Value *Actual : It->second)
        assignmentFunctions(Actual, Actuals, Functions, Active, Depth + 1, Remaining);
      return;
    }
    if (auto *L = dyn_cast<LoadInst>(V)) {
      if (auto *Alloc = dyn_cast<AllocaInst>(L->getPointerOperand()->stripPointerCasts()))
        for (User *U : Alloc->users()) if (auto *Store = dyn_cast<StoreInst>(U))
          if (Store->getPointerOperand() == Alloc)
            assignmentFunctions(Store->getValueOperand(), Actuals, Functions, Active, Depth + 1, Remaining);
      return;
    }
    if (auto *Phi = dyn_cast<PHINode>(V))
      for (Value *Incoming : Phi->incoming_values())
        assignmentFunctions(Incoming, Actuals, Functions, Active, Depth + 1, Remaining);
    if (auto *Select = dyn_cast<SelectInst>(V)) {
      assignmentFunctions(Select->getTrueValue(), Actuals, Functions, Active, Depth + 1, Remaining);
      assignmentFunctions(Select->getFalseValue(), Actuals, Functions, Active, Depth + 1, Remaining);
    }
  }

  void prepareCallSites() {
    std::map<Argument *, std::vector<Value *>> Actuals;
    std::set<std::string> CalledFields;
    for (Function &F : *M) for (BasicBlock &BB : F) for (Instruction &I : BB) {
      auto *CB = dyn_cast<CallBase>(&I);
      if (!CB) continue;
      if (auto *Callee = dyn_cast<Function>(CB->getCalledOperand()->stripPointerCasts())) {
        if (Callee->isDeclaration()) continue;
        unsigned Index = 0;
        for (Argument &Arg : Callee->args()) {
          if (Index < CB->arg_size() && Arg.getType()->isPointerTy()) Actuals[&Arg].push_back(CB->getArgOperand(Index));
          ++Index;
        }
      } else if (auto *L = dyn_cast<LoadInst>(CB->getCalledOperand()->stripPointerCasts())) {
        auto Key = callbackField(L->getPointerOperand());
        if (!Key.empty()) CalledFields.insert(Key);
      }
    }
    std::map<std::string, std::set<Function *>> Assignments;
    for (Function &F : *M) for (BasicBlock &BB : F) for (Instruction &I : BB)
      if (auto *S = dyn_cast<StoreInst>(&I)) {
        if (!S->getValueOperand()->getType()->isPointerTy()) continue;
        auto Key = callbackField(S->getPointerOperand());
        if (!CalledFields.count(Key)) continue;
        std::set<Value *> Active;
        unsigned Remaining = 256;
        assignmentFunctions(S->getValueOperand(), Actuals, Assignments[Key], Active, 0, Remaining);
      }
    for (Function *F : SortedFunctionsOfTheModule) {
      if (!isInstrumentedFunc(F)) continue;
      DenseMap<BasicBlock *, unsigned> IDs;
      unsigned Next = 0;
      for (BasicBlock &BB : *F) IDs[&BB] = Next++;
      PostDominatorTree PDT(*F);
      std::map<BasicBlock *, std::vector<std::pair<Instruction *, unsigned>>> Dependencies;
      for (BasicBlock &BB : *F) {
        auto *T = BB.getTerminator();
        if (T->getNumSuccessors() < 2) continue;
        auto *Node = PDT.getNode(&BB);
        auto *Stop = Node && Node->getIDom() ? Node->getIDom()->getBlock() : nullptr;
        for (unsigned S = 0; S < T->getNumSuccessors(); ++S) {
          BasicBlock *Runner = T->getSuccessor(S);
          if (PDT.dominates(Runner, &BB)) continue;
          std::set<BasicBlock *> Seen;
          while (Runner && Runner != Stop && Seen.insert(Runner).second) {
            Dependencies[Runner].push_back({T, S});
            auto *N = PDT.getNode(Runner);
            Runner = N && N->getIDom() ? N->getIDom()->getBlock() : nullptr;
          }
        }
      }
      for (BasicBlock &BB : *F) for (Instruction &I : BB) {
        auto *CB = dyn_cast<CallBase>(&I);
        if (!CB || isa<DbgInfoIntrinsic>(CB) || isa<IntrinsicInst>(CB)) continue;
        auto *Direct = dyn_cast<Function>(CB->getCalledOperand()->stripPointerCasts());
        unsigned ID = OriginalCallSites.size() + 1;
        json::Object Site{{"callsite_id", ID}, {"caller_func_index", RecordedFunctions.idFor(F)},
            {"block_id", IDs[&BB]}, {"edge_kind", Direct ? "Direct" : "Unresolved"},
            {"build_id", ""}};
        if (auto Loc = I.getDebugLoc()) Site["source_location"] = json::Object{
            {"file", debugFilePath(Loc->getFile())}, {"line", Loc.getLine()}, {"col", Loc.getCol()}};
        json::Array Deps;
        for (auto Dep : Dependencies[&BB]) {
          unsigned Arm = isa<BranchInst>(Dep.first) ? (Dep.second == 0 ? 1 : 0) : Dep.second;
          json::Object Dependency{{"arm_id", Arm}, {"control_block_id", IDs[Dep.first->getParent()]},
              {"control_kind", Dep.first->getOpcodeName()}};
          if (auto Jump = RecordedConditionalJumps.idFor(Dep.first)) Dependency["jump_id"] = Jump;
          Deps.push_back(std::move(Dependency));
        }
        Site["control_dependencies"] = std::move(Deps);
        if (Direct) {
          Site["callee_name"] = Direct->getName().str();
          if (auto Index = RecordedFunctions.idFor(Direct)) Site["callee_func_index"] = Index;
        } else {
          Site["indirect_callsite_id"] = ID;
          std::map<Function *, std::string> Candidates;
          Value *Called = CB->getCalledOperand()->stripPointerCasts();
          if (auto *L = dyn_cast<LoadInst>(Called)) {
            Value *Ptr = L->getPointerOperand()->stripPointerCasts();
            Value *Root = Ptr;
            std::set<Value *> Seen;
            while (auto *G = dyn_cast<GEPOperator>(Root)) {
              if (!Seen.insert(Root).second) break;
              Root = G->getPointerOperand()->stripPointerCasts();
            }
            if (auto *G = dyn_cast<GlobalVariable>(Root)) if (G->isConstant() && G->hasInitializer()) {
              std::set<Function *> Functions; std::set<Constant *> Visited;
              constantFunctions(G->getInitializer(), Functions, Visited);
              for (auto *C : Functions) Candidates[C] = "ConstantTableCandidate";
            }
            auto Key = callbackField(Ptr);
            if (!Key.empty()) for (auto *C : Assignments[Key]) Candidates.emplace(C, "CallbackAssignmentCandidate");
          }
          json::Array Entries;
          std::vector<std::pair<Function *, std::string>> Ordered(Candidates.begin(), Candidates.end());
          llvm::sort(Ordered, [](const auto &A, const auto &B) { return A.first->getName() < B.first->getName(); });
          for (auto Pair : Ordered) {
            json::Object Entry{{"function_name", Pair.first->getName().str()}, {"edge_kind", Pair.second}};
            if (auto Index = RecordedFunctions.idFor(Pair.first)) Entry["func_index"] = Index;
            Entries.push_back(std::move(Entry));
          }
          OriginalIndirectCalls.push_back(json::Object{{"callsite_id", ID},
              {"caller_func_index", RecordedFunctions.idFor(F)}, {"edge_kind", "Unresolved"},
              {"has_unknown_candidates", true}, {"candidates", std::move(Entries)}});
        }
        OriginalCallSites.push_back(std::move(Site));
      }
    }
  }

  // ABI 1 uses fixed operand tags derived from LLVM 17's type IDs. The
  // numeric values in LLVM's internal TypeID enum can change across releases.
  static uint64_t encodeICmpOperandType(Type *Ty) {
    constexpr uint64_t IntegerTag = 13;
    constexpr uint64_t PointerTag = 15;
    if (Ty->isIntegerTy())
      return IntegerTag | (uint64_t(Ty->getIntegerBitWidth()) << 32);
    if (Ty->isPointerTy())
      return PointerTag;
    return 0; // Unsupported type. The runtime skips the operand summary.
  }

  void instrumentBranchCondition(IRBuilder<> &IRB, Value *Condition,
                                 unsigned BranchID) {
    // Cast the condition to i8
    Value *TrueOrFalse = IRB.CreateZExtOrBitCast(Condition, IRB.getInt8Ty());
    if (auto *BO = dyn_cast<BinaryOperator>(Condition); BO &&
        (BO->getOpcode() == Instruction::And || BO->getOpcode() == Instruction::Or ||
         BO->getOpcode() == Instruction::Xor)) {
      // by recording the opcode, we can know recursively recording the whole
      // operation tree of the condition

      // assert the instruction is one of and or xor
      assert(BO->getOpcode() == Instruction::BinaryOps::And ||
          BO->getOpcode() == Instruction::BinaryOps::Or ||
          BO->getOpcode() == Instruction::BinaryOps::Xor);

      assert(BO->getNumOperands() == 2);
      Value *Op1 = BO->getOperand(0);
      Value *Op2 = BO->getOperand(1);

      Value *Op1Value = IRB.CreateZExtOrTrunc(Op1, IRB.getInt64Ty());
      Value *Op2Value = IRB.CreateZExtOrTrunc(Op2, IRB.getInt64Ty());

      // get operand types
      Type *Op1Type = Op1->getType();
      Type *Op2Type = Op2->getType();

      // perhaps we do not need to recursively record the whole operation tree.
      // someday we might need it again.
      // instrumentBranchCondition(IRB, Op1, BranchID);
      IRB.CreateCall(ICmpCallBack,
                     {IRB.getInt64(BranchID), IRB.getInt64(BO->getOpcode()),
                      IRB.getInt64(-1), Op1Value, Op2Value,
                      IRB.getInt64(encodeICmpOperandType(Op1Type)),
                      IRB.getInt64(encodeICmpOperandType(Op2Type)), TrueOrFalse});
      // instrumentBranchCondition(IRB, Op2, BranchID);
    } else if (CmpInst *Cond = dyn_cast<CmpInst>(Condition)) {
      unsigned Predicate = Cond->getPredicate();

      if (ICmpInst *ICI = dyn_cast<ICmpInst>(Condition)) {
        // get operands
        Value *Op1 = ICI->getOperand(0);
        Value *Op2 = ICI->getOperand(1);

        // get operand types
        Type *Op1Type = Op1->getType();
        Type *Op2Type = Op2->getType();

        Value *Op1Value = nullptr;
        Value *Op2Value = nullptr;
        if (Op1Type->getTypeID() == Type::TypeID::PointerTyID ||
            Op2Type->getTypeID() == Type::TypeID::PointerTyID) {
          // convert operands to i64 with PtrToInt
          Op1Value = IRB.CreatePtrToInt(Op1, IRB.getInt64Ty());
          Op2Value = IRB.CreatePtrToInt(Op2, IRB.getInt64Ty());
        } else {
          // convert operands to i64 with ZExtOrBitCast
          Op1Value = IRB.CreateZExtOrTrunc(Op1, IRB.getInt64Ty());
          Op2Value = IRB.CreateZExtOrTrunc(Op2, IRB.getInt64Ty());
        }

        // insert callback
        IRB.CreateCall(ICmpCallBack,
                       {IRB.getInt64(BranchID), IRB.getInt64(ICI->getOpcode()),
                        IRB.getInt64(Predicate), Op1Value, Op2Value,
                        IRB.getInt64(encodeICmpOperandType(Op1Type)),
                        IRB.getInt64(encodeICmpOperandType(Op2Type)), TrueOrFalse});
      } else if (FCmpInst *FCI = dyn_cast<FCmpInst>(Condition)) {
        // get operands
        Value *Op1 = FCI->getOperand(0);
        Value *Op2 = FCI->getOperand(1);

        // convert operands to f64
        Value *Op1Value = IRB.CreateFPCast(Op1, IRB.getDoubleTy());
        Value *Op2Value = IRB.CreateFPCast(Op2, IRB.getDoubleTy());

        // get operand types
        Type *Op1Type = Op1->getType();
        Type *Op2Type = Op2->getType();

        // insert callback
        IRB.CreateCall(FCmpCallBack,
                       {IRB.getInt64(BranchID), IRB.getInt64(FCI->getOpcode()),
                        IRB.getInt64(Predicate), Op1Value, Op2Value,
                        IRB.getInt64(Op1Type->getTypeID()),
                        IRB.getInt64(Op2Type->getTypeID()), TrueOrFalse});

      } else {
        outs() << "[MyPass] "
            << "Unsupported condition: " << Condition << "\n";
        outs() << "[MyPass] "
            << "Unsupported condition content: " << *Condition << "\n";
        outs() << "[MyPass] "
            << "Condition type: " << *Condition->getType() << "\n";
        llvm_unreachable("Unsupported condition type");
      }
    } else {
      // we have phinode, extractvalue, etc. just ignore it temporarily

      // assert it is an i1 type
      assert(Condition->getType()->isIntegerTy(1));

      // insert callback
      IRB.CreateCall(UnknownConditionCallBack,
                     {IRB.getInt64(BranchID), TrueOrFalse});
    }
  }

  void instrumentConditionalJumps() {
    for (Function *F : SortedFunctionsOfTheModule) {
      if (isDriverFunction(F)) {
        continue;
      }
      if (!isInstrumentedFunc(F)) {
        continue;
      }
      if (!F->getSubprogram()) {
        // Function has debug info
        outs() << "[MyPass] "
            << "function has no debug info: " << F->getName() << "\n";
        continue;
      }
      for (BasicBlock &BB : *F) {
        for (Instruction &I : BB) {
          if (BranchInst *BI = dyn_cast<BranchInst>(&I)) {
            // is a conditional branch and has debug info
            if (BI->isConditional()) {
              unsigned ID = RecordedConditionalJumps.insert(BI);
              IRBuilder<> IRB(BI);
              instrumentBranchCondition(IRB, BI->getCondition(), ID);
            }
          } else if (SwitchInst *SI = dyn_cast<SwitchInst>(&I)) {
            // is a switch instruction and has debug info
            if (SI) {
              unsigned ID = RecordedConditionalJumps.insert(SI);
              IRBuilder<> IRB(SI);
              Value *Condition = SI->getCondition(); // get the value of switch
              // Compare at the original condition width; the callback records an
              // unambiguous arm even for i128 switches. Value is diagnostic low bits.
              Value *Arm = IRB.getInt32(0);
              unsigned ArmID = 0;
              for (auto Case : SI->cases()) {
                ++ArmID;
                Arm = IRB.CreateSelect(IRB.CreateICmpEQ(Condition, Case.getCaseValue()),
                                       IRB.getInt32(ArmID), Arm);
              }
              Value *Bits = IRB.CreateZExtOrTrunc(Condition, IRB.getInt64Ty());
              IRB.CreateCall(SwitchCallBack, {IRB.getInt64(ID), Arm,
                  IRB.getInt32(Condition->getType()->getIntegerBitWidth()), Bits});
            }
          }
        }
      }
    }
  }

  void instrumentFunctions() {
    for (Function *F : SortedFunctionsOfTheModule) {
      if (isDriverFunction(F)) {
        if (!F->empty() && F->getSubprogram()) RecordedFunctions.insert(F);
        continue;
      }
      if (!isInstrumentedFunc(F)) {
        continue;
      }
      if (!F->getSubprogram()) {
        // Function has debug info
        outs() << "[MyPass] "
            << "function has no debug info: " << F->getName() << "\n";
        continue;
      }
      IRBuilder<> IRB(&F->getEntryBlock().front());
      unsigned FuncID = RecordedFunctions.insert(F);
      IRB.CreateCall(FunctionEnterCallBack, IRB.getInt64(FuncID));
    }
  }

  json::Array *getRecordedConditionalJumpsDebugInfo() {
    json::Array *JumpArray = new json::Array();
    JumpArray->push_back(json::Object());

    unsigned JumpArrayIndex = 1;
    for (Instruction *JumpI : RecordedConditionalJumps) {
      assert((isa<BranchInst>(JumpI) || isa<SwitchInst>(JumpI)) &&
          "Recorded conditional jump is not a branch or switch instruction");

      json::Object JumpInfo = std::move(OriginalBranchMetadata.at(JumpI));

      unsigned Line = JumpI->getDebugLoc() ? JumpI->getDebugLoc().getLine() : 0;
      unsigned Col = JumpI->getDebugLoc() ? JumpI->getDebugLoc().getCol() : 0;

      Function *ParentFunc = JumpI->getFunction();
      JumpInfo["line"] = Line;
      JumpInfo["col"] = Col;
      unsigned Index = RecordedFunctions.insert(ParentFunc);
      JumpInfo["func_index"] = Index;

      if (isa<BranchInst>(JumpI)) {
        JumpInfo["type"] = "br";
        // IR polarity is explicit; debug locations alone cannot calibrate it to
        // a C predicate (negation, short circuiting and optimizations differ).
        auto *BI = cast<BranchInst>(JumpI);
        std::string Condition;
        raw_string_ostream OS(Condition);
        BI->getCondition()->print(OS);
        JumpInfo["ir_condition"] = OS.str();
        JumpInfo["direction_confidence"] = "ir_raw";
      } else if (SwitchInst *SI = dyn_cast<SwitchInst>(JumpI)) {
        JumpInfo["type"] = "switch";

        // record the cases of this switch
        json::Array Cases;
        for (auto Case : SI->cases()) {
          if (Case.getCaseValue()->getBitWidth() <= 64)
            Cases.push_back(Case.getCaseValue()->getSExtValue());
        }
        JumpInfo["cases"] = std::move(Cases);
      }

      JumpInfo["jump_id"] = JumpArrayIndex;
      JumpArrayIndex += 1;

      JumpArray->push_back(std::move(JumpInfo));
    }
    return JumpArray;
  }

  json::Array *getRecordedFuncInfo() {
    json::Array *Res = new json::Array();
    Res->push_back(json::Object());

    unsigned Index = 1;
    for (Function *F : RecordedFunctions) {
      json::Object FuncDebugInfo;

      std::string Signature, Name, ReturnType;
      std::vector<std::string> ParamTypes;
      std::tie(Signature, Name, ReturnType, ParamTypes) = getFunctionInfo(*F);
      FuncDebugInfo["name"] = Name;
      FuncDebugInfo["signature"] = Signature;
      FuncDebugInfo["returnType"] = ReturnType;
      FuncDebugInfo["parameters"] = ParamTypes;

      FuncDebugInfo["start_line"] = F->getSubprogram()->getLine();
      FuncDebugInfo["start_scope_line"] = F->getSubprogram()->getScopeLine();
      FuncDebugInfo["end_line"] = getMaximumLine(*F);
      FuncDebugInfo["file_path"] = getFunctionFileAbsolutePath(*F);
      FuncDebugInfo["func_index"] = Index;
      Index += 1;

      //      FuncDebugInfo["return_type"] = getTypeString(F->getReturnType());

      //      json::Array Params = json::Array();
      //      for (auto &Arg : F->args()) {
      //        Params.push_back(getTypeString(Arg.getType()));
      //      }
      //      FuncDebugInfo["parameters"] = std::move(Params);

      Res->push_back(std::move(FuncDebugInfo));
    }

    return Res;
  }

  // sorted by the function name; make everything is **deterministic**
  void setSortedFunctionsOfTheModule() {
    outs() << "[MyPass] "
        << "sorting functions\n";

    for (Function &F : *M) {
      SortedFunctionsOfTheModule.insert(&F);
    }

    std::sort(SortedFunctionsOfTheModule.begin(),
              SortedFunctionsOfTheModule.end(), [](Function *F1, Function *F2) {
                return F1->getName() < F2->getName();
              });
  }

  // get the call graph with conditional jump
  // i.e., caller_id -> callee_id ->
  // [[{"jump_id": , "jump_direction": }, ...], ...]
  json::Object *getCallGraphWithConditionalJump() {
    assert(!RecordedFunctions.empty() && "Recorded functions is empty");

    json::Object *Res = new json::Object();
    for (Function *F : RecordedFunctions) {
      unsigned CallerIndex = RecordedFunctions.idFor(F);
      json::Object CalleePathsMap;
      if (isDriverFunction(F)) {
        // Driver branches are not instrumented. Preserve its direct call edges
        // without referring to nonexistent jump IDs.
        for (BasicBlock &BB : *F) {
          for (Instruction &I : BB) {
            if (auto *CB = dyn_cast<CallBase>(&I)) {
              Function *Callee = dyn_cast<Function>(CB->getCalledOperand()->stripPointerCasts());
              unsigned CalleeIndex = Callee ? RecordedFunctions.idFor(Callee) : 0;
              if (CalleeIndex) {
                json::Array Paths;
                Paths.push_back(json::Array());
                CalleePathsMap[std::to_string(CalleeIndex)] = std::move(Paths);
              }
            }
          }
        }
        (*Res)[std::to_string(CallerIndex)] = std::move(CalleePathsMap);
        continue;
      }
      auto CalleeJumpPathMap = findCalleeConditionalJumpPath(*F);
      for (auto &Pair : CalleeJumpPathMap) {
        Function *Callee = Pair.first;
        unsigned CalleeIndex = RecordedFunctions.idFor(Callee);
        assert(CalleeIndex != 0 && "Callee function not recorded");

        json::Array CalleePathArray;
        for (ConditionalJumpPath &BP : Pair.second) {
          json::Array OnePathArray;
          for (auto &JumpInstAndDirection : BP) {
            ConditionalJumpInst JumpInst = JumpInstAndDirection.first;
            int Direction = JumpInstAndDirection.second;
            if (BranchInst **BI = std::get_if<BranchInst *>(&JumpInst)) {
              assert(BI != nullptr && "Branch instruction is nullptr");

              unsigned ID = RecordedConditionalJumps.idFor(*BI);
              assert(ID != 0 && "Branch instruction not recorded");

              json::Object BranchInfo;
              BranchInfo["jump_id"] = ID;
              BranchInfo["jump_type"] = "br";
              BranchInfo["jump_direction"] = Direction;
              OnePathArray.push_back(std::move(BranchInfo));
            } else if (SwitchInst **SI = std::get_if<SwitchInst *>(&JumpInst)) {
              assert(SI != nullptr && "Switch instruction is nullptr");

              unsigned ID = RecordedConditionalJumps.idFor(*SI);
              assert(ID != 0 && "Switch instruction not recorded");

              json::Object SwitchInfo;
              SwitchInfo["jump_id"] = ID;
              SwitchInfo["jump_type"] = "switch";
              SwitchInfo["jump_direction"] = Direction;
              SwitchInfo["arm_id"] = Direction;
              OnePathArray.push_back(std::move(SwitchInfo));
            }
          }
          CalleePathArray.push_back(std::move(OnePathArray));
        }
        CalleePathsMap[std::to_string(CalleeIndex)] =
            std::move(CalleePathArray);
      }
      (*Res)[std::to_string(CallerIndex)] = std::move(CalleePathsMap);
    }

    return Res;
  }
};

void setGlobalSettingsFromEnv() {
  const char *PluginEnable = getenv("AGENTGEN_PLUGIN_ENABLE");
  EnableMyInstrumentationFlag = PluginEnable
      ? (strcmp(PluginEnable, "1") == 0 || strcmp(PluginEnable, "true") == 0)
      : (getenv("ENABLE_MY_INSTRUMENTATION") != nullptr &&
         strcmp(getenv("ENABLE_MY_INSTRUMENTATION"), "true") == 0);
  EnableDebugInfoFlag = getenv("ENABLE_DEBUG_INFO") != NULL &&
                        strcmp(getenv("ENABLE_DEBUG_INFO"), "true") == 0;

  outs() << "[MyPass] "
      << "EnableMyInstrumentationFlag: " << EnableMyInstrumentationFlag
      << "\n";
  outs() << "[MyPass] "
      << "EnableDebugInfoFlag: " << EnableDebugInfoFlag << "\n";
}

} // namespace

PreservedAnalyses AgentGenInstrumentation::run(Module &M, ModuleAnalysisManager &MA) {
  outs().changeColor(raw_ostream::GREEN, true);

  setGlobalSettingsFromEnv();
  auto ReturnedPA = PreservedAnalyses::all();

  if (EnableMyInstrumentationFlag) {
    // A second pipeline invocation (or bitcode built with the legacy pass)
    // must never acquire a second set of IDs/callbacks. Ignore declarations and
    // user markers in the middle of functions, which are used by ABI fixtures.
    bool AlreadyInstrumented = M.getNamedMetadata("agentgen.instrumented") != nullptr;
    for (const Function &F : M) {
      if (F.empty()) continue;
      for (const Instruction &I : F.getEntryBlock()) {
        if (isa<AllocaInst>(I) || isa<DbgInfoIntrinsic>(I)) continue;
        if (const auto *CB = dyn_cast<CallBase>(&I)) {
          const Function *Callee = CB->getCalledFunction();
          if (Callee && Callee->getName() == "__my_instr_function_enter")
            AlreadyInstrumented = true;
        }
        break;
      }
    }
    if (AlreadyInstrumented) {
      errs() << "[AgentGen] module already instrumented; skipping duplicate pass\n";
      outs().resetColor();
      return ReturnedPA;
    }
    M.getOrInsertNamedMetadata("agentgen.instrumented")->addOperand(
        MDNode::get(M.getContext(), MDString::get(M.getContext(), "1")));
    Instrumentor FullI(M, MA);

    FullI.prepareOriginalCFG();
    FullI.dumpIR("before_instr");
    FullI.performAPIInvocationInstrumentation();
    FullI.performFunctionInstrumentation();
    FullI.performConditionalJumpInstrumentation();
    FullI.dumpResult();
    FullI.dumpIR("after_instr");
    ReturnedPA = PreservedAnalyses::none();
  }

  outs().resetColor();
  return ReturnedPA;
}

extern "C" LLVM_ATTRIBUTE_WEAK PassPluginLibraryInfo llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "AgentGenInstrumentation", LLVM_VERSION_STRING,
          [](PassBuilder &PB) {
            PB.registerPipelineParsingCallback(
                [](StringRef Name, ModulePassManager &MPM,
                   ArrayRef<PassBuilder::PipelineElement>) {
                  if (Name != "agentgen-instrumentation") return false;
                  MPM.addPass(AgentGenInstrumentation());
                  return true;
                });
            PB.registerFullLinkTimeOptimizationEarlyEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel) {
                  MPM.addPass(AgentGenInstrumentation());
                });
          }};
}
