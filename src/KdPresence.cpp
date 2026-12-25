// Optional DbgEng extension. No COM registration, event hooks or guest writes.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <dbgeng.h>
#include "ExdiAddress.h"
#include "KdPresence.h"
#include <string>

namespace {
using namespace exdi::presence;
template<class T> struct Interface {
    T* p=nullptr;
    ~Interface(){if(p)p->Release();}
    bool acquire(IDebugClient* client){
        return client->QueryInterface(__uuidof(T),reinterpret_cast<void**>(&p))==S_OK && p;
    }
    T* operator->()const{return p;}
};

HRESULT diagnose(IDebugClient* client,const char* args){
    Interface<IDebugControl> ctl;
    Interface<IDebugSymbols> symbols;
    Interface<IDebugDataSpaces> mem;
    if(!ctl.acquire(client) || !symbols.acquire(client) || !mem.acquire(client))return E_NOINTERFACE;
    ULONG kind=0,qualifier=0,status=0,machine=0;
    if(ctl->GetDebuggeeType(&kind,&qualifier)!=S_OK || kind!=DEBUG_CLASS_KERNEL ||
       ctl->GetActualProcessorType(&machine)!=S_OK || machine!=IMAGE_FILE_MACHINE_I386 ||
       ctl->GetExecutionStatus(&status)!=S_OK || status!=DEBUG_STATUS_BREAK){
        ctl->Output(DEBUG_OUTPUT_ERROR,"Break into an x86 kernel target first.\n");
        return E_FAIL;
    }
    std::string filter=args?args:"";
    const auto start=filter.find_first_not_of(" \t");
    filter=start==std::string::npos?"":filter.substr(start,filter.find_last_not_of(" \t")-start+1);
    if(filter.size()>4 && !_stricmp(filter.c_str()+filter.size()-4,".sys"))filter.resize(filter.size()-4);
    auto read=[&](uint32_t a,void* dst,ULONG count){
        ULONG done=0;
        return mem->ReadVirtualUncached(0xffffffff00000000ULL|a,dst,count,&done)==S_OK && done==count;
    };
    Addresses targets{};
    unsigned resolved=0;
    for(unsigned i=0;i<Count;++i){
        ULONG64 va=0;
        uint32_t addr=0;
        if(symbols->GetOffsetByName((std::string("nt!")+names[i]).c_str(),&va)!=S_OK ||
           !exdi::normalizeX86Address(va,addr) || addr<0x80000000u){
            ctl->Output(DEBUG_OUTPUT_WARNING,"Unresolved nt!%s\n",names[i]);
            continue;
        }
        targets[i]=addr;
        ++resolved;
        if(i==Enabled || i==Absent){
            unsigned char value=0;
            if(read(addr,&value,1))ctl->Output(DEBUG_OUTPUT_NORMAL,"nt!%s = %02x\n",names[i],unsigned(value));
            else ctl->Output(DEBUG_OUTPUT_WARNING,"nt!%s unreadable\n",names[i]);
        }
    }
    if(!resolved)return E_FAIL;
    ULONG loaded=0,unloaded=0;
    if(symbols->GetNumberModules(&loaded,&unloaded)!=S_OK || !loaded || loaded>65536){
        ctl->Output(DEBUG_OUTPUT_ERROR,"Module list unavailable. Try .reload first.\n");
        return E_FAIL;
    }
    unsigned scanned=0,hits=0,incomplete=0,unknown=0;
    for(ULONG i=0;i<loaded;++i){
        if(ctl->GetInterrupt()==S_OK)return E_ABORT;
        DEBUG_MODULE_PARAMETERS mod{};
        uint32_t base=0;
        if(symbols->GetModuleParameters(1,nullptr,i,&mod)!=S_OK ||
           !exdi::normalizeX86Address(mod.Base,base)){++unknown;continue;}
        if(base<0x80000000u)continue;
        char name[256]{};
        if(symbols->GetModuleNames(i,0,nullptr,0,nullptr,name,sizeof(name),nullptr,nullptr,0,nullptr)!=S_OK ||
           !name[0]){++unknown;continue;}
        if(!filter.empty() && _stricmp(filter.c_str(),name))continue;
        ++scanned;
        const auto result=inspect(base,mod.Size,targets,read);
        if(result.issue)++incomplete;
        if(!result.matched() && filter.empty())continue;
        if(result.matched())++hits;
        ctl->Output(DEBUG_OUTPUT_NORMAL,"%s [%08x]\n",name,base);
        if(result.issue)ctl->Output(DEBUG_OUTPUT_WARNING,"  %s\n",result.issue);
        for(unsigned j=0;j<Count;++j)if(result.slots[j])
            ctl->Output(DEBUG_OUTPUT_NORMAL,"  %08x  nt!%s\n",result.slots[j],names[j]);
    }
    ctl->Output(DEBUG_OUTPUT_NORMAL,
        "%u modules scanned, %u with matches, %u incomplete, %u unidentified.\n"
        "Addresses are import slots. A match does not prove execution or suppression.\n",
        scanned,hits,incomplete,unknown);
    if(!scanned)ctl->Output(DEBUG_OUTPUT_WARNING,"Check the module name with lm.\n");
    return S_OK;
}
}

extern "C" __declspec(dllexport) HRESULT CALLBACK DebugExtensionInitialize(PULONG version,PULONG flags){
    *version=DEBUG_EXTENSION_VERSION(1,0);
    *flags=0;
    return S_OK;
}
extern "C" __declspec(dllexport) HRESULT CALLBACK kdpresence(IDebugClient* client,PCSTR args){
    try{return diagnose(client,args);}
    catch(...){return E_FAIL;}
}
