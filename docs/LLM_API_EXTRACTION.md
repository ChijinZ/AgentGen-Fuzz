# How AgentGen reads library headers

AgentGen reads C and C++ header files to learn which functions a library
offers and what arguments each function takes.

The code in [gadget.rs](../src/program/gadget.rs) uses Clang to read
declarations. The implementation can also ask a language model about
function-like macros in those headers. A macro can look like a function at
the call site even though it expands to other code before compilation.

The program stores the resulting descriptions in `FuncGadget` records. Each
record describes a function or macro and its arguments. For a macro, the
record can also store the name of the function it expands to.
