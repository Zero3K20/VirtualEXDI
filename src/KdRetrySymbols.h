#pragma once
#include "KdRetry.h"
#include <windows.h>
#include <dbghelp.h>
#include <mutex>
#include <string>
#pragma comment(lib,"dbghelp.lib")

namespace exdi {
// Runs in the EXDI surrogate, never in WinDbg's DbgHelp session. Only
// consider flat, local build directories on the debugger's symbol path.
inline uint32_t retrySymbol(const RetryImage& image,uint32_t version,const std::string& paths){
    static std::mutex symbolLock;
    std::lock_guard<std::mutex> lock(symbolLock);
    for(size_t start=0,end=0;start<paths.size();start=end+1){
        end=paths.find(';',start);
        if(end==std::string::npos)end=paths.size();
        const auto dir=paths.substr(start,end-start);
        if(dir.size()<3 || dir[1]!=':' || (dir[2]!='\\' && dir[2]!='/') ||
           dir.find_first_of("*?")!=std::string::npos ||
           GetDriveTypeA((dir.substr(0,2)+"\\").c_str())!=DRIVE_FIXED)continue;
        const auto path=dir+"\\ntoskrnl.pdb";
        // Keep the file open without write/delete sharing through resolution.
        struct File {
            HANDLE h;
            ~File(){if(h!=INVALID_HANDLE_VALUE)CloseHandle(h);}
        } file{CreateFileA(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,0,nullptr)};
        if(file.h==INVALID_HANDLE_VALUE)continue;
        SYMSRV_INDEX_INFO info{};
        info.sizeofstruct=sizeof(info);
        if(!SymSrvGetFileIndexInfo(path.c_str(),&info,0) ||
           std::memcmp(&info.guid,image.id.data(),16) ||
           std::memcmp(&info.age,image.id.data()+16,4))continue;
        HANDLE key=&file;
        if(!SymInitialize(key,dir.c_str(),FALSE))continue;
        struct Cleanup { HANDLE key; ~Cleanup(){SymCleanup(key);} } cleanup{key};
        // Use a nonzero synthetic base and translate each RVA to the guest.
        constexpr DWORD64 base=0x10000000;
        if(SymLoadModuleEx(key,file.h,path.c_str(),"nt",base,image.size,nullptr,0)!=base)continue;
        auto symbol=[&](const char* name)->uint32_t{
            alignas(SYMBOL_INFO) unsigned char buffer[sizeof(SYMBOL_INFO)+256]{};
            auto sym=reinterpret_cast<SYMBOL_INFO*>(buffer);
            sym->SizeOfStruct=sizeof(SYMBOL_INFO);
            sym->MaxNameLen=256;
            if(!SymFromName(key,name,sym) || sym->ModBase!=base ||
               sym->Address<base || sym->Address-base>=image.size)return 0;
            return image.base+static_cast<uint32_t>(sym->Address-base);
        };
        if(symbol("nt!KdVersionBlock")==version && (symbol("nt!KeRosProcessorName") ||
           symbol("nt!KeRosDumpStackFrames")))
            return symbol("nt!KdpContext");
    }
    return 0;
}
}
