#include <windows.h>
#include <tlhelp32.h>
#include <vector>
#include <iostream>
#include <cstring>

#define USE_SHELLCODE_PAYLOAD 1

volatile bool     g_breakpoint_hit   = false;
volatile bool     g_payload_executed = false;
volatile bool     g_legit_executed   = false;
volatile DWORD64  g_original_rip     = 0;
volatile DWORD64  g_redirected_rip   = 0;
volatile DWORD64  g_captured_dr6     = 0;

HANDLE   g_hBreakpointHit = NULL;
DWORD64  g_payload_address = 0;

DWORD64 ConfigureDR7_Execute(DWORD64 dr7, int drIndex)
{
    if (drIndex < 0 || drIndex > 3)
    {
        std::cout << "[-] Invalid DR index: " << drIndex << "\n";
        return dr7;
    }

    dr7 |= (1ULL << (drIndex * 2));

    int rwShift = 16 + (drIndex * 4);
    dr7 &= ~(0x3ULL << rwShift);

    int lenShift = 18 + (drIndex * 4);
    dr7 &= ~(0x3ULL << lenShift);

    return dr7;
}

void PrintDR7_Decoded(DWORD64 dr7, int drIndex)
{
    int localBit = drIndex * 2;
    int rwShift  = 16 + (drIndex * 4);
    int lenShift = 18 + (drIndex * 4);

    bool localEnabled = (dr7 >> localBit) & 0x1;
    int  rwVal        = (dr7 >> rwShift) & 0x3;
    int  lenVal       = (dr7 >> lenShift) & 0x3;

    const char* rwStr[]  = { "Execute", "Write", "I/O (ring0)", "Read/Write" };
    const char* lenStr[] = { "1 byte", "2 bytes", "8 bytes (x64)", "4 bytes" };

    std::cout << "    DR" << drIndex << " config:\n";
    std::cout << "      L" << drIndex << " (local enable): " << (localEnabled ? "YES" : "NO") << "\n";
    std::cout << "      R/W" << drIndex << ": " << rwVal << " (" << rwStr[rwVal] << ")\n";
    std::cout << "      LEN" << drIndex << ": " << lenVal << " (" << lenStr[lenVal] << ")\n";
}

DWORD WINAPI LegitimateWork(LPVOID lpParam)
{
    g_legit_executed = true;

    std::cout << "    [LEGIT] LegitimateWork() executed normally\n";
    std::cout << "    [LEGIT] >>> If you see this, redirection FAILED <<<\n";
    return 0;
}

DWORD WINAPI PayloadFunction(LPVOID lpParam)
{
    g_payload_executed = true;

    std::cout << "    [PAYLOAD] >>> Redirected execution landed here! <<<\n";
    std::cout << "    [PAYLOAD] Control flow was hijacked via VEH + HWBP\n";
    return 42;
}

DWORD64 StageShellcodePayload()
{
    LPVOID rwxPage = VirtualAlloc(
        NULL,
        4096,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE
    );

    if (!rwxPage)
    {
        std::cout << "[-] VirtualAlloc(RWX) failed: " << GetLastError() << "\n";
        return 0;
    }

    std::cout << "[+] RWX page allocated at: 0x"
              << std::hex << (DWORD64)rwxPage << std::dec << "\n";

    memset(rwxPage, 0xCC, 4096);

    BYTE shellcode[64];
    int off = 0;

    shellcode[off++] = 0x48;
    shellcode[off++] = 0xB8;
    DWORD64 flagAddr = (DWORD64)(uintptr_t)&g_payload_executed;
    memcpy(&shellcode[off], &flagAddr, 8);
    off += 8;

    shellcode[off++] = 0xC6;
    shellcode[off++] = 0x00;
    shellcode[off++] = 0x01;

    shellcode[off++] = 0x31;
    shellcode[off++] = 0xC0;

    shellcode[off++] = 0xC3;

    memcpy(rwxPage, shellcode, off);

    std::cout << "[+] Shellcode staged (" << off << " bytes):\n";
    std::cout << "    ";
    for (int i = 0; i < off; i++)
    {
        if (shellcode[i] < 0x10) std::cout << "0";
        std::cout << std::hex << (unsigned)shellcode[i] << " ";
    }
    std::cout << std::dec << "\n";

    std::cout << "    Disassembly:\n";
    std::cout << "      mov rax, 0x" << std::hex << flagAddr << std::dec << "\n";
    std::cout << "      mov byte [rax], 1\n";
    std::cout << "      xor eax, eax\n";
    std::cout << "      ret\n";

    return (DWORD64)(uintptr_t)rwxPage;
}

LONG WINAPI VehHandler(PEXCEPTION_POINTERS pInfo)
{
    if (pInfo->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP)
        return EXCEPTION_CONTINUE_SEARCH;

    CONTEXT* ctx = pInfo->ContextRecord;

    std::cout << "\n";
    std::cout << "    ╔══════════════════════════════════════════╗\n";
    std::cout << "    ║  VEH: EXCEPTION_SINGLE_STEP INTERCEPTED ║\n";
    std::cout << "    ╚══════════════════════════════════════════╝\n";
    std::cout << "    Register snapshot:\n";
    std::cout << "      RIP = 0x" << std::hex << ctx->Rip << "\n";
    std::cout << "      RSP = 0x" << ctx->Rsp << "\n";
    std::cout << "      DR0 = 0x" << ctx->Dr0 << "\n";
    std::cout << "      DR6 = 0x" << ctx->Dr6 << "\n";
    std::cout << "      DR7 = 0x" << ctx->Dr7 << std::dec << "\n";

    bool b0 = (ctx->Dr6 & 0x1) != 0;
    bool b1 = (ctx->Dr6 & 0x2) != 0;
    bool b2 = (ctx->Dr6 & 0x4) != 0;
    bool b3 = (ctx->Dr6 & 0x8) != 0;
    bool bs = (ctx->Dr6 & (1ULL << 14)) != 0;

    std::cout << "    DR6 decode:\n";
    std::cout << "      B0 (DR0): " << (b0 ? "TRIGGERED" : "-") << "\n";
    std::cout << "      B1 (DR1): " << (b1 ? "TRIGGERED" : "-") << "\n";
    std::cout << "      B2 (DR2): " << (b2 ? "TRIGGERED" : "-") << "\n";
    std::cout << "      B3 (DR3): " << (b3 ? "TRIGGERED" : "-") << "\n";
    std::cout << "      BS (TF):  " << (bs ? "SET" : "-") << "\n";

    if (b0)
    {
        g_breakpoint_hit = true;
        g_original_rip   = ctx->Rip;
        g_captured_dr6   = ctx->Dr6;

        if (g_payload_address != 0)
        {
            std::cout << "\n    >>> REDIRECTING EXECUTION <<<\n";
            std::cout << "    RIP: 0x" << std::hex << ctx->Rip
                      << " -> 0x" << g_payload_address << std::dec << "\n";

            ctx->Rip = g_payload_address;
            g_redirected_rip = g_payload_address;
        }
        else
        {
            std::cout << "    [!] No payload address configured, no redirect\n";
        }

        ctx->Dr0 = 0;
        ctx->Dr1 = 0;
        ctx->Dr2 = 0;
        ctx->Dr3 = 0;
        ctx->Dr6 = 0;
        ctx->Dr7 = 0;

        if (g_hBreakpointHit)
            SetEvent(g_hBreakpointHit);

        return EXCEPTION_CONTINUE_EXECUTION;
    }

    return EXCEPTION_CONTINUE_SEARCH;
}

std::vector<DWORD> EnumerateProcessThreads()
{
    std::vector<DWORD> tids;
    DWORD pid = GetCurrentProcessId();

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnap == INVALID_HANDLE_VALUE)
    {
        std::cout << "[-] CreateToolhelp32Snapshot failed: " << GetLastError() << "\n";
        return tids;
    }

    THREADENTRY32 te = {};
    te.dwSize = sizeof(THREADENTRY32);

    if (Thread32First(hSnap, &te))
    {
        do
        {
            if (te.th32OwnerProcessID == pid)
                tids.push_back(te.th32ThreadID);
        } while (Thread32Next(hSnap, &te));
    }

    CloseHandle(hSnap);
    return tids;
}

BOOL SetupHardwareBreakpoint(HANDLE hThread, DWORD64 targetAddr, int drIndex)
{
    CONTEXT ctx = {};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;

    if (!GetThreadContext(hThread, &ctx))
    {
        std::cout << "[-] GetThreadContext failed: " << GetLastError() << "\n";
        return FALSE;
    }

    switch (drIndex)
    {
        case 0: ctx.Dr0 = targetAddr; break;
        case 1: ctx.Dr1 = targetAddr; break;
        case 2: ctx.Dr2 = targetAddr; break;
        case 3: ctx.Dr3 = targetAddr; break;
        default:
            std::cout << "[-] Invalid DR index: " << drIndex << "\n";
            return FALSE;
    }

    ctx.Dr6 = 0;
    ctx.Dr7 = ConfigureDR7_Execute(ctx.Dr7, drIndex);

    std::cout << "[*] HWBP configured:\n";
    std::cout << "    DR" << drIndex << " = 0x" << std::hex << targetAddr << "\n";
    std::cout << "    DR7 = 0x" << ctx.Dr7 << std::dec << "\n";
    PrintDR7_Decoded(ctx.Dr7, drIndex);

    if (!SetThreadContext(hThread, &ctx))
    {
        std::cout << "[-] SetThreadContext failed: " << GetLastError() << "\n";
        return FALSE;
    }

    std::cout << "[+] Debug registers written to thread context\n";
    return TRUE;
}

void VerifyDebugRegisters(HANDLE hThread)
{
    CONTEXT ctx = {};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;

    if (!GetThreadContext(hThread, &ctx))
    {
        std::cout << "[-] Verify: GetThreadContext failed\n";
        return;
    }

    std::cout << "[*] Verify readback:\n";
    std::cout << "    DR0 = 0x" << std::hex << ctx.Dr0 << "\n";
    std::cout << "    DR1 = 0x" << ctx.Dr1 << "\n";
    std::cout << "    DR2 = 0x" << ctx.Dr2 << "\n";
    std::cout << "    DR3 = 0x" << ctx.Dr3 << "\n";
    std::cout << "    DR6 = 0x" << ctx.Dr6 << "\n";
    std::cout << "    DR7 = 0x" << ctx.Dr7 << std::dec << "\n";
}

int main()
{
    std::cout << "\n";
    std::cout << "  ╔══════════════════════════════════════════════════╗\n";
    std::cout << "  ║  VEH + HWBP Execution Redirection Lab (x64)     ║\n";
    std::cout << "  ╠══════════════════════════════════════════════════╣\n";
    std::cout << "  ║  Hardware Breakpoint → VEH Intercept → RIP Mod  ║\n";
    std::cout << "  ╚══════════════════════════════════════════════════╝\n\n";

#if USE_SHELLCODE_PAYLOAD
    std::cout << "[*] Mode: SHELLCODE payload (raw x64 in RWX memory)\n\n";
#else
    std::cout << "[*] Mode: C FUNCTION payload (PayloadFunction)\n\n";
#endif

    std::cout << "──── Phase 1: Payload Staging ────────────────────\n\n";

#if USE_SHELLCODE_PAYLOAD
    g_payload_address = StageShellcodePayload();
    if (g_payload_address == 0)
    {
        std::cout << "[-] FATAL: Failed to stage shellcode payload\n";
        return 1;
    }
#else
    g_payload_address = (DWORD64)(uintptr_t)&PayloadFunction;
    std::cout << "[+] Using PayloadFunction at: 0x"
              << std::hex << g_payload_address << std::dec << "\n";
#endif

    std::cout << "\n──── Phase 2: VEH Installation ────────────────────\n\n";

    g_hBreakpointHit = CreateEvent(NULL, FALSE, FALSE, NULL);
    if (!g_hBreakpointHit)
    {
        std::cout << "[-] FATAL: CreateEvent failed: " << GetLastError() << "\n";
        return 1;
    }

    PVOID vehHandle = AddVectoredExceptionHandler(1, VehHandler);
    if (!vehHandle)
    {
        std::cout << "[-] FATAL: AddVectoredExceptionHandler failed\n";
        CloseHandle(g_hBreakpointHit);
        return 1;
    }
    std::cout << "[+] VEH handler installed (first in chain)\n";

    std::cout << "\n──── Phase 3: Thread & Breakpoint Setup ───────────\n\n";

    DWORD64 targetAddr = (DWORD64)(uintptr_t)&LegitimateWork;
    std::cout << "[*] Target: LegitimateWork @ 0x"
              << std::hex << targetAddr << std::dec << "\n";
    std::cout << "[*] Payload: 0x"
              << std::hex << g_payload_address << std::dec << "\n\n";

    std::cout << "[*] Process threads before worker creation:\n";
    auto existingThreads = EnumerateProcessThreads();
    for (DWORD tid : existingThreads)
        std::cout << "    TID " << tid << "\n";
    std::cout << "\n";

    DWORD workerTid = 0;
    HANDLE hWorker = CreateThread(
        NULL,
        0,
        LegitimateWork,
        NULL,
        CREATE_SUSPENDED,
        &workerTid
    );

    if (!hWorker)
    {
        std::cout << "[-] FATAL: CreateThread failed: " << GetLastError() << "\n";
        RemoveVectoredExceptionHandler(vehHandle);
        CloseHandle(g_hBreakpointHit);
        return 1;
    }
    std::cout << "[+] Worker thread created: TID " << workerTid << " (SUSPENDED)\n";

    if (!SetupHardwareBreakpoint(hWorker, targetAddr, 0))
    {
        std::cout << "[-] FATAL: Failed to configure hardware breakpoint\n";
        TerminateThread(hWorker, 1);
        CloseHandle(hWorker);
        RemoveVectoredExceptionHandler(vehHandle);
        CloseHandle(g_hBreakpointHit);
        return 1;
    }

    VerifyDebugRegisters(hWorker);

    std::cout << "\n──── Phase 4: Execution & Interception ────────────\n\n";

    DWORD prevSuspend = ResumeThread(hWorker);
    if (prevSuspend == (DWORD)-1)
    {
        std::cout << "[-] FATAL: ResumeThread failed: " << GetLastError() << "\n";
        TerminateThread(hWorker, 1);
        CloseHandle(hWorker);
        RemoveVectoredExceptionHandler(vehHandle);
        CloseHandle(g_hBreakpointHit);
        return 1;
    }

    std::cout << "[+] Thread resumed (prev suspend count: " << prevSuspend << ")\n";
    std::cout << "[*] Waiting for HWBP interception (timeout: 5s)...\n";

    DWORD waitBP = WaitForSingleObject(g_hBreakpointHit, 5000);

    WaitForSingleObject(hWorker, 3000);

    DWORD exitCode = 0;
    GetExitCodeThread(hWorker, &exitCode);

    std::cout << "\n──── Phase 5: Results ──────────────────────────────\n\n";

    if (waitBP == WAIT_OBJECT_0 && g_breakpoint_hit)
    {
        std::cout << "  [+] HWBP TRIGGERED\n";
        std::cout << "      Original RIP:   0x" << std::hex << g_original_rip << "\n";
        std::cout << "      Redirected to:  0x" << g_redirected_rip << "\n";
        std::cout << "      Captured DR6:   0x" << g_captured_dr6 << std::dec << "\n";
        std::cout << "      Thread exit:    " << exitCode << "\n\n";

        if (g_payload_executed && !g_legit_executed)
        {
            std::cout << "  ╔══════════════════════════════════════════╗\n";
            std::cout << "  ║  RESULT: REDIRECTION SUCCESSFUL         ║\n";
            std::cout << "  ╠══════════════════════════════════════════╣\n";
            std::cout << "  ║  Payload executed:     YES               ║\n";
            std::cout << "  ║  LegitimateWork ran:   NO                ║\n";
            std::cout << "  ║  Control flow hijacked via VEH+HWBP     ║\n";
            std::cout << "  ╚══════════════════════════════════════════╝\n";
        }
        else if (g_payload_executed && g_legit_executed)
        {
            std::cout << "  [~] PARTIAL: Both payload AND legitimate code ran\n";
            std::cout << "      This indicates a timing issue or handler didn't\n";
            std::cout << "      fully suppress the original execution path.\n";
        }
        else if (!g_payload_executed && g_legit_executed)
        {
            std::cout << "  [-] FAILED: LegitimateWork ran, redirection did not work\n";
            std::cout << "      Check payload address validity and shellcode correctness.\n";
        }
        else
        {
            std::cout << "  [?] INCONCLUSIVE: Neither flag was set\n";
            std::cout << "      Shellcode may have executed but flag write failed.\n";
            std::cout << "      Verify g_payload_executed address in shellcode bytes.\n";
        }
    }
    else
    {
        std::cout << "  [-] HWBP DID NOT TRIGGER (timeout)\n";
        std::cout << "      g_legit_executed:   " << (g_legit_executed ? "YES" : "NO") << "\n";
        std::cout << "      g_payload_executed: " << (g_payload_executed ? "YES" : "NO") << "\n\n";
        std::cout << "      Possible causes:\n";
        std::cout << "      - Thread was never actually resumed\n";
        std::cout << "      - Debug registers not properly written\n";
        std::cout << "      - Function was inlined (compile with /Ob0 or -fno-inline)\n";
        std::cout << "      - VEH handler not in chain for worker thread\n";
    }

    std::cout << "\n──── Cleanup ──────────────────────────────────────\n\n";

    CloseHandle(hWorker);
    RemoveVectoredExceptionHandler(vehHandle);
    std::cout << "[+] VEH handler removed\n";

    CloseHandle(g_hBreakpointHit);

    if (g_payload_address != 0)
    {
#if USE_SHELLCODE_PAYLOAD
        VirtualFree((LPVOID)(uintptr_t)g_payload_address, 0, MEM_RELEASE);
        std::cout << "[+] RWX memory freed\n";
#endif
    }

    std::cout << "[+] All resources released\n";

    std::cout << "\n──── How This Works ────────────────────────────────\n\n";
    std::cout << "  1. DR0 is set to LegitimateWork's entry address\n";
    std::cout << "  2. DR7 is configured: local enable, exec BP, 1 byte\n";
    std::cout << "  3. When the thread starts, the CPU fetches the first\n";
    std::cout << "     instruction at LegitimateWork's address\n";
    std::cout << "  4. Before executing it, the CPU checks DR0-DR3\n";
    std::cout << "  5. Address matches DR0 → #DB exception raised\n";
    std::cout << "  6. Windows delivers EXCEPTION_SINGLE_STEP to VEH\n";
    std::cout << "  7. Our handler modifies ctx->Rip to payload address\n";
    std::cout << "  8. EXCEPTION_CONTINUE_EXECUTION restores the modified\n";
    std::cout << "     CONTEXT → CPU resumes at payload, never runs\n";
    std::cout << "     LegitimateWork\n\n";

    std::cout << "  Cross-process extension (not demonstrated here):\n";
    std::cout << "  - OpenProcess(PROCESS_ALL_ACCESS) on target PID\n";
    std::cout << "  - VirtualAllocEx to allocate RWX in remote process\n";
    std::cout << "  - WriteProcessMemory to stage payload remotely\n";
    std::cout << "  - OpenThread + SuspendThread on target thread\n";
    std::cout << "  - GetThreadContext / SetThreadContext for DR regs\n";
    std::cout << "  - Inject a VEH via DLL injection or APC queue\n";
    std::cout << "  - ResumeThread to trigger\n\n";

    std::cout << "  ══════════════════════════════════════════════════\n\n";

    return 0;
}