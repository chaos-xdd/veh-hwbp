# VEH + HWBP Execution Redirection Lab (x64 Windows)

[![Platform: Windows](https://img.shields.io/badge/Platform-Windows-0078d7.svg?style=flat-square&logo=windows)](https://microsoft.com)
[![Language: C++](https://img.shields.io/badge/Language-C%2B%2B-00599c.svg?style=flat-square&logo=cplusplus)](https://isocpp.org)
[![Architecture: x64](https://img.shields.io/badge/Architecture-x64-red.svg?style=flat-square)](#)
[![Technique: Hijack](https://img.shields.io/badge/Technique-VEH%20%2F%20HWBP-orange.svg?style=flat-square)](#)

A Windows x64 lab tool demonstrating hardware breakpoint-driven control-flow hijacking using **Vectored Exception Handling (VEH)** and CPU debug registers (`DR0`–`DR7`).

---

## 📖 Overview

This program demonstrates how to hijack the execution flow of a target thread by placing a hardware execution breakpoint on a legitimate target function's entry point. When the thread triggers the breakpoint, a registered VEH handler intercepts the `#DB` exception, inspects/clears the debug registers, modifies the context's instruction pointer (`RIP`), and transparently redirects execution to a payload—all without the legitimate function executing a single instruction.

### What This Program Does
1. Creates a worker thread targeting a legitimate function (`LegitimateWork`) in a `CREATE_SUSPENDED` state.
2. Configures a hardware execution breakpoint (`DR0` pointing to `LegitimateWork`, `DR7` set to execute).
3. Registers a custom Vectored Exception Handler (`VehHandler`).
4. Resumes the thread, causing the CPU to trigger a `#DB` (Single Step) exception immediately when fetching the first instruction of `LegitimateWork`.
5. The VEH handler catches the exception, validates that it was caused by `DR0`, redirects `RIP` to the payload, clears the debug registers (to prevent infinite loops), and resumes execution.

---

## ⚡ Execution Flow Diagram

```text
main()
 ├─ Phase 1: VirtualAlloc RWX page ──> Write x64 shellcode payload
 ├─ Phase 2: AddVectoredExceptionHandler(1, VehHandler)
 ├─ Phase 3: CreateThread(LegitimateWork, CREATE_SUSPENDED)
 │   ├─ SetThreadContext ──> DR0 = &LegitimateWork, DR7 = local-enable execute BP
 │   └─ ResumeThread (decrement suspend count to 0)
 ├─ Phase 4: Thread starts running
 │   └─ CPU fetches first instruction at LegitimateWork
 │       └─ Address matches DR0 ──> #DB exception (before execution)
 │           └─ Windows delivers EXCEPTION_SINGLE_STEP to VEH
 │               ├─ Handler reads DR6 ──> Confirms B0 (DR0 triggered)
 │               ├─ Saves original RIP for reporting
 │               ├─ Redirects ctx->Rip = g_payload_address
 │               ├─ Clears all debug registers (DR0-DR7) to disable BP
 │               └─ Returns EXCEPTION_CONTINUE_EXECUTION
 │                   └─ CPU resumes execution at payload address
 └─ Phase 5: Verification
     └─ Confirm payload ran, and LegitimateWork did NOT execute
```

---

## 🛠️ Program Components

### Global State

| Variable | Type | Purpose |
| :--- | :--- | :--- |
| `g_breakpoint_hit` | `volatile bool` | Marked `true` when the VEH handler successfully catches the HWBP. |
| `g_payload_executed` | `volatile bool` | Marked `true` when the payload runs (shellcode or C function). |
| `g_legit_executed` | `volatile bool` | Marked `true` if `LegitimateWork` executes (signaling a mitigation failure). |
| `g_original_rip` | `volatile DWORD64` | The original instruction pointer (`RIP`) at the moment of exception. |
| `g_redirected_rip` | `volatile DWORD64` | The modified `RIP` to which the thread was redirected. |
| `g_captured_dr6` | `volatile DWORD64` | Snapshot of the `DR6` status register at exception time. |
| `g_payload_address` | `DWORD64` | The target destination address (RWX shellcode page or C function). |
| `g_hBreakpointHit` | `HANDLE` | Synchronization event signaled by the VEH handler to notify `main()`. |

### Function Summary

| Function | Signature | Purpose |
| :--- | :--- | :--- |
| `ConfigureDR7_Execute` | `DWORD64 ConfigureDR7_Execute(DWORD64 dr7, int drIndex)` | Configures control bits in `DR7` for an execute breakpoint on a given register index. |
| `PrintDR7_Decoded` | `void PrintDR7_Decoded(DWORD64 dr7, int drIndex)` | Pretty-prints the field breakdown of a `DR7` value. |
| `LegitimateWork` | `DWORD WINAPI LegitimateWork(LPVOID lpParam)` | The target function that should be intercepted before executing any code. |
| `PayloadFunction` | `DWORD WINAPI PayloadFunction(LPVOID lpParam)` | Alternative payload (used in C function redirection mode). |
| `StageShellcodePayload` | `DWORD64 StageShellcodePayload()` | Allocates an RWX page, writes standard x64 shellcode, and returns the pointer. |
| `VehHandler` | `LONG WINAPI VehHandler(PEXCEPTION_POINTERS pInfo)` | Intercepts `#DB` exceptions, confirms source via `DR6`, redirects `RIP`, and clears registers. |
| `EnumerateProcessThreads` | `std::vector<DWORD> EnumerateProcessThreads()` | Obtains thread IDs in the current process using Toolhelp32 snapshots. |
| `SetupHardwareBreakpoint` | `BOOL SetupHardwareBreakpoint(...)` | Configures `DR0`–`DR3` and `DR7` registers on a suspended thread's context. |
| `VerifyDebugRegisters` | `void VerifyDebugRegisters(HANDLE hThread)` | Reads back thread context to verify debug registers were successfully written. |

---

## 🔍 Intel x64 Debug Register Architecture

### DR0–DR3: Breakpoint Address Registers
Each holds a 64-bit linear address. The CPU continuously compares these addresses to the instruction pointer (for execution breakpoints) or memory access addresses (for read/write breakpoints).

### DR6: Debug Status Register
Indicates which condition triggered the debug exception.

| Bit | Name | Description |
| :--- | :--- | :--- |
| **0** | `B0` | DR0 breakpoint condition detected |
| **1** | `B1` | DR1 breakpoint condition detected |
| **2** | `B2` | DR2 breakpoint condition detected |
| **3** | `B3` | DR3 breakpoint condition detected |
| **13** | `BD` | Debug register access detected (when `DR7.GD` is set) |
| **14** | `BS` | Single-step exception (triggered by the `TF` flag in `RFLAGS`) |
| **15** | `BT` | Task switch trap (Intel IA-32 legacy) |

### DR7: Debug Control Register
Controls the activation, size, and type of breakpoints.

```text
Bit layout (lower 32 bits):

 31 30 29 28 27 26 25 24 23 22 21 20 19 18 17 16 ...  7  6  5  4  3  2  1  0
├──┤──├──┤──├──┤──├──┤──├──┤──├──┤──├──┤──├──┤──┤   ├──┤──├──┤──├──┤──├──┤──┤
LEN3 RW3  LEN2 RW2  LEN1 RW1  LEN0 RW0         ...  G3 L3 G2 L2 G1 L1 G0 L0
```

| Field | Bits | Description / Values |
| :--- | :--- | :--- |
| **L0–L3** | `0, 2, 4, 6` | Local Enable (per-thread) for DR0–DR3. |
| **G0–G3** | `1, 3, 5, 7` | Global Enable (system-wide, not typically used in user-mode). |
| **R/W0** | `16–17` | Read/Write condition for DR0: `00` = Execute, `01` = Write, `11` = Read/Write. |
| **LEN0** | `18–19` | Breakpoint length for DR0: `00` = 1-byte, `01` = 2-byte, `10` = 8-byte (x64), `11` = 4-byte. |
| **R/W1–R/W3** | — | Condition definitions for DR1, DR2, and DR3. |
| **LEN1–LEN3** | — | Length definitions for DR1, DR2, and DR3. |

> [!IMPORTANT]
> Execution breakpoints **must** have R/W set to `00` (Execute) and LEN set to `00` (1-byte length).

---

## 💻 Shellcode Payload (x64)

When `USE_SHELLCODE_PAYLOAD` is set to `1`, the payload consists of the following 14-byte raw assembly sequence:

```nasm
mov rax, <absolute_address_of_g_payload_executed>    ; 48 B8 [8-byte address]
mov byte [rax], 1                                    ; C6 00 01
xor eax, eax                                         ; 31 C0
ret                                                  ; C3
```

### Instruction Breakdown

* **`mov rax, imm64` (`48 B8 ...`)**: Moves the 64-bit absolute memory address of the global boolean flag into `rax`.
* **`mov byte [rax], 1` (`C6 00 01`)**: Flips the flag to indicate execution succeeded.
* **`xor eax, eax` (`31 C0`)**: Returns a clean status of `0` in `rax`.
* **`ret` (`C3`)**: Pops the return address off the stack and returns control back to the operating system's thread controller.

### Why `ret` Returns Cleanly
When a hardware breakpoint triggers at the first instruction of `LegitimateWork`, the function prologue hasn't run yet. Therefore, `RSP` still points directly to the return address pushed by Windows thread initialization (`BaseThreadInitThunk`). The shellcode's `ret` instruction pops this address and returns straight to the Windows API, allowing the thread to exit cleanly without corrupting the stack.

---

## ⚙️ Compilation

You can compile the lab using MSVC (native/cross-compilation) or MinGW:

### Microsoft Visual C++ (MSVC)
Run from an **x64 Native Tools Command Prompt for VS**:

```batch
:: Release Build
cl /EHsc /W4 /O2 hwbpc2.cpp /Fe:hwbpc2.exe

:: Debug Build (Full Symbols, No Inlining)
cl /EHsc /W4 /Od /Ob0 /Zi hwbpc2.cpp /Fe:hwbpc2.exe
```

### MinGW (GCC on Linux / Windows)
```bash
x86_64-w64-mingw32-g++ -O2 -o hwbpc2.exe hwbpc2.cpp -lkernel32 -static
```

### Critical Compiler Flags
* `/Ob0` or `-fno-inline`: Disables function inlining. If `LegitimateWork` gets inlined, its address becomes invalid, and the breakpoint will fail to fire.
* `/Od` or `-O0`: Disables compiler optimization, preventing function folding (ICF) and variable optimizations.
* `/Zi` or `-g`: Generates debug symbols for easier debugging in tools like x64dbg or WinDbg.

---

## 📺 Expected Output

Upon successful execution, the output will look like this:

```text
  ╔══════════════════════════════════════════════════╗
  ║  VEH + HWBP Execution Redirection Lab (x64)     ║
  ╠══════════════════════════════════════════════════╣
  ║  Hardware Breakpoint → VEH Intercept → RIP Mod  ║
  ╚══════════════════════════════════════════════════╝

[*] Mode: SHELLCODE payload (raw x64 in RWX memory)

──── Phase 1: Payload Staging ────────────────────

[+] RWX page allocated at: 0x000001CC4D1C0000
[+] Shellcode staged (14 bytes):
    48 b8 e8 a0 db 7f f6 7f 00 00 c6 00 01 31 c0 c3

──── Phase 4: Execution & Interception ────────────

    ╔══════════════════════════════════════════╗
    ║  VEH: EXCEPTION_SINGLE_STEP INTERCEPTED ║
    ╚══════════════════════════════════════════╝
    DR6 decode:
      B0 (DR0): TRIGGERED

    >>> REDIRECTING EXECUTION <<<
    RIP: 0x00007FF67FDB24D0 -> 0x000001CC4D1C0000

──── Phase 5: Results ──────────────────────────────

  ╔══════════════════════════════════════════╗
  ║  RESULT: REDIRECTION SUCCESSFUL         ║
  ╠══════════════════════════════════════════╣
  ║  Payload executed:     YES               ║
  ║  LegitimateWork ran:   NO                ║
  ║  Control flow hijacked via VEH+HWBP     ║
  ╚══════════════════════════════════════════╝
```

---

## ⚠️ Troubleshooting Reference

| Symptom | Common Cause | Fix |
| :--- | :--- | :--- |
| **Timeout (No Breakpoint)** | Thread was suspended multiple times. | Avoid calling `SuspendThread` manually on threads started with `CREATE_SUSPENDED`. |
| **Breakpoint Not Firing** | Target function was inlined by the compiler. | Recompile with `/Ob0` (MSVC) or `-fno-inline` (GCC). |
| **Breakpoint Not Firing** | Identical functions were merged (ICF). | Compile with `/OPT:NOICF` or disable optimization. |
| **Wrong Breakpoint Address** | Address was truncated through a 32-bit cast. | Ensure all addresses are held in `DWORD64` types. |
| **Crash Post-Redirection** | Shellcode corrupted stack pointer (`RSP`). | Ensure shellcode executes `ret` without modifying stack frame pointer offsets. |
| **SetThreadContext Fails** | Attempted write on an active/running thread. | Suspend target thread before updating `CONTEXT`. |
| **VEH Ignored** | Handler was registered too late. | Run `AddVectoredExceptionHandler` before resuming target threads. |

---

## 📂 Project Directory Structure

```text
exploit development/
├── hwbps.cpp       # Original C++ source with verbose line-by-line comments
├── hwbpc2.cpp      # Comment-free, production-ready C++ source
└── README.md       # Project documentation (this file)
```
