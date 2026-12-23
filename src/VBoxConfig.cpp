#include "VirtualBoxApi.h"
#include <cstdio>
#include <cwchar>
#include <cerrno>

int wmain(int argc, wchar_t** argv) {
    if (argc != 3) {
        std::fwprintf(stderr, L"Usage: VBoxConfig.exe <VM name or UUID> <GDB port>\n");
        return 2;
    }
    if (!argv[1] || !*argv[1]) {
        std::fwprintf(stderr, L"A VirtualBox VM name or UUID is required.\n");
        return 2;
    }

    wchar_t* end = nullptr;
    errno = 0;
    const unsigned long port = wcstoul(argv[2], &end, 10);
    if (errno || !end || *end || port == 0 || port > 65535) {
        std::fwprintf(stderr, L"Invalid TCP port: %ls\n", argv[2]);
        return 2;
    }

    vboxapi::ConfigError error;
    const HRESULT hr = vboxapi::configureMachine(argv[1], static_cast<ULONG>(port), &error);
    if (FAILED(hr)) {
        std::fwprintf(stderr,
            L"VirtualBox COM configuration failed for VM '%ls' (HRESULT 0x%08lX).\n",
            argv[1], static_cast<unsigned long>(hr));
        std::fwprintf(stderr, L"Operation: %ls\n", error.operation);
        if (error.key) std::fwprintf(stderr, L"Key: %ls\n", error.key);
        if (FAILED(error.code))
            std::fwprintf(stderr, L"VirtualBox error: 0x%08lX\n", static_cast<unsigned long>(error.code));
        if (error.description) std::fwprintf(stderr, L"%ls\n", error.description);
        return 1;
    }

    std::wprintf(L"Configured VirtualBox VM '%ls' through the Main COM API:\n", argv[1]);
    std::wprintf(L"  GDB provider: TCP\n");
    std::wprintf(L"  GDB stub: Gdb\n");
    std::wprintf(L"  GDB port: %lu\n", port);
    std::wprintf(L"  GUI debugger command line: enabled\n");
    std::wprintf(L"These settings take effect when the VM is next started.\n");
    return 0;
}
