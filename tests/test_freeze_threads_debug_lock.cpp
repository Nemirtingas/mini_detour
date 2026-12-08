#include "catch.hpp"
#include "test_utils.h"

// MSVC Debug: most STL container operations take the process wide std::_Lockit(_LOCK_DEBUG).
#if defined(MINIDETOUR_OS_WINDOWS) && (defined(MINIDETOUR_ARCH_X86) || defined(MINIDETOUR_ARCH_X64)) && defined(_MSVC_STL_VERSION) && _ITERATOR_DEBUG_LEVEL == 2

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <stdio.h>
#include <yvals.h>

using DebugLockFunc_t = int (*)();

static int DebugLockDetour()
{
    return 100;
}

static volatile LONG g_DebugLockStop;
static volatile LONG g_DebugLockHeld;
static CodeBuffer_t *g_DebugLockCode;
static volatile LONG g_DebugLockHooked;
static volatile LONG g_DebugLockRestored;

// Holds the lock most of the time, so that hooks suspend it while it holds it.
static DWORD WINAPI DebugLockHolder(LPVOID)
{
    while (g_DebugLockStop == 0)
    {
        {
            std::_Lockit lock(_LOCK_DEBUG);
            InterlockedExchange(&g_DebugLockHeld, 1);
            for (volatile int i = 0; i < 20000; ++i)
            {
            }
        }
        SwitchToThread();
    }

    return 0;
}

static DWORD WINAPI DebugLockHooker(LPVOID)
{
    for (int i = 0; i < 100; ++i)
    {
        MiniDetour::Hook_t hook;
        if (TestHookFunction(hook, g_DebugLockCode->Data(), reinterpret_cast<void *>(&DebugLockDetour)) == nullptr)
            continue;

        InterlockedIncrement(&g_DebugLockHooked);
        if (hook.RestoreFunction() != nullptr)
            InterlockedIncrement(&g_DebugLockRestored);
    }

    return 0;
}

// Hidden, run in a child process: a deadlock leaves every thread of the process suspended.
TEST_CASE("Hooks while a thread holds the debug iterator lock", "[.debug_lock_child]")
{
    CodeBuffer_t code;
    REQUIRE(code.IsValid());
    code.Write(0, {0xB8, 1, 0, 0, 0, 0xC3}); // mov eax, 1 ; ret
    g_DebugLockCode = &code;

    g_DebugLockStop     = 0;
    g_DebugLockHeld     = 0;
    g_DebugLockHooked   = 0;
    g_DebugLockRestored = 0;
    HANDLE holder       = CreateThread(nullptr, 0, &DebugLockHolder, nullptr, 0, nullptr);
    REQUIRE(holder != nullptr);
    while (g_DebugLockHeld == 0)
        Sleep(1);

    HANDLE hooker = CreateThread(nullptr, 0, &DebugLockHooker, nullptr, 0, nullptr);
    REQUIRE(hooker != nullptr);
    WaitForSingleObject(hooker, INFINITE);
    CloseHandle(hooker);

    g_DebugLockStop = 1;
    WaitForSingleObject(holder, INFINITE);
    CloseHandle(holder);

    CHECK(g_DebugLockHooked == 100);
    CHECK(g_DebugLockRestored == 100);
    CHECK(code.As<DebugLockFunc_t>()() == 1);
}

// The freezer's std::vector waited for the lock held by a suspended thread.
TEST_CASE("A hook doesn't wait for a lock a suspended thread holds", "[freeze_threads]")
{
    char path[MAX_PATH];
    REQUIRE(GetModuleFileNameA(nullptr, path, MAX_PATH) != 0);

    char commandLine[MAX_PATH + 128];
    snprintf(commandLine, sizeof(commandLine), "\"%s\" \"Hooks while a thread holds the debug iterator lock\"", path);

    STARTUPINFOA startup = {};
    startup.cb           = sizeof(startup);
    PROCESS_INFORMATION process;
    REQUIRE(CreateProcessA(path, commandLine, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &startup, &process));
    CloseHandle(process.hThread);

    const bool finished = WaitForSingleObject(process.hProcess, 60000) == WAIT_OBJECT_0;
    if (!finished)
    {
        TerminateProcess(process.hProcess, 3);
        WaitForSingleObject(process.hProcess, INFINITE);
    }

    DWORD exitCode = 1;
    GetExitCodeProcess(process.hProcess, &exitCode);
    CloseHandle(process.hProcess);

    INFO("The child process hung: the hook waits for a lock held by a suspended thread.");
    CHECK(finished);
    CHECK(exitCode == 0);
}

#endif
