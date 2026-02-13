# 🔥 Static Assembly Performance & Optimization Analyzer

A microarchitecture-aware static analysis tool written in C that analyzes x86-64 assembly files to estimate performance characteristics and detect optimization opportunities.

Built as a low-level systems project focusing on compiler output analysis, instruction profiling, control-flow heuristics, and static optimization suggestions.

---

## 🚀 Features

### 📊 Performance Analysis
- Instruction frequency counting (ADD, SUB, MOV, MUL, DIV, LEA, PUSH, POP, JMP, JCC, CALL, RET)
- Estimated cycle modeling (configurable timing table)
- Instruction mix breakdown:
  - Arithmetic
  - Memory
  - Control
  - Stack
  - Other
- Branch penalty estimation
- Total cycle estimation

---

### 🧠 Control Flow & Structural Insights
- Label detection
- Basic block estimation
- Branch counting
- Loop detection (via backward jump heuristic)
- Call/return tracking

---

### ⚡ Optimization Suggestions (Static Analysis)
- Redundant MOV chains
- Push/Pop no-op stack patterns
- Simple register dependency hazard detection
- Loop detection suggestions

---

## 🛠 Tech Stack

- **Language:** C (C11)
- **Compiler:** GCC / Clang
- **Build System:** Make
- **Platform:** Linux / macOS
- **Tools Used:** Valgrind, GDB
- **Architecture Model:** x86-64 (AT&T syntax)


