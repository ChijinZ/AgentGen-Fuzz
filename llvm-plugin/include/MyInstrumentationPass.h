//
// Created by jin on 24-8-27.
//

#ifndef LLVM_MYINSTRUMENTATIONPASS_H
#define LLVM_MYINSTRUMENTATIONPASS_H

#include "llvm/Passes/PassBuilder.h"

namespace llvm {

class MyInstrumentation : public PassInfoMixin<MyInstrumentation> {
public:
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &MA);
};
} // namespace llvm

#endif // LLVM_MYINSTRUMENTATIONPASS_H
