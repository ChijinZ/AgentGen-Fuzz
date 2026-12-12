//
// Created by jin on 24-8-27.
//

#ifndef AGENTGEN_MYINSTRUMENTATIONPASS_H
#define AGENTGEN_MYINSTRUMENTATIONPASS_H

#include "llvm/Passes/PassBuilder.h"

namespace llvm {

class AgentGenInstrumentation : public PassInfoMixin<AgentGenInstrumentation> {
public:
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &MA);
};
} // namespace llvm

#endif // AGENTGEN_MYINSTRUMENTATIONPASS_H
