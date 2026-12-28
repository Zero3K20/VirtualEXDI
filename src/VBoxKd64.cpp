#include "TcpStream.h"
#include "VirtualBoxApi.h"
#include "KdAmd64.h"
#include <cstdio>
#include <cwchar>

namespace {
using kd64::Bytes;
struct Handle {
    HANDLE value;
    ~Handle(){if(value && value!=INVALID_HANDLE_VALUE)CloseHandle(value);}
};

bool runUntilStop(rsp::Client& client,rsp::TcpStream& stream,HANDLE pipe){
    client.clearStopNotification();
    if(!client.resume("c"))return false;
    bool interrupted=false;
    while(client.lastStopNotification().empty()){
        const int ready=stream.pollRun(25);
        if(ready<0)return false;
        if(ready)break;
        DWORD available=0;
        if(!PeekNamedPipe(pipe,nullptr,0,nullptr,&available,nullptr))return false;
        while(available--){
            BYTE byte=0;
            DWORD received=0;
            if(!ReadFile(pipe,&byte,1,&received,nullptr) || !received)return false;
            if(byte==0x62 && !interrupted){
                if(!client.interrupt())return false;
                interrupted=true;
            }
        }
    }
    std::string stop;
    return client.waitStop(stop);
}

bool serve(HANDLE pipe,rsp::TcpStream& stream,rsp::Client& client,
           const std::vector<rsp::RegisterInfo>& layout,uint64_t hint){
    auto read=[&](uint64_t address,size_t n,Bytes& data){return client.read(address,n,data);};
    auto receive=[&](uint8_t* dest,DWORD n){
        while(n){
            DWORD got=0;
            if(!ReadFile(pipe,dest,n,&got,nullptr) || !got)return false;
            n-=got;
            dest+=got;
        }
        return true;
    };
    auto send=[&](const Bytes& data){
        DWORD sent=0;
        return WriteFile(pipe,data.data(),DWORD(data.size()),&sent,nullptr) && sent==data.size();
    };
    kd64::Link link;
    kd64::Snapshot state;
    bool stepped=false;
    for(;;){
        rsp::Registers regs;
        const auto status=client.stoppedRegisters(layout,true,true,regs);
        if(status==rsp::Client::StopRead::Disconnected || status==rsp::Client::StopRead::Invalid)
            return false;
        rsp::MonitorRegisters extra;
        vboxapi::withDebugger(L"",stream.peerPid(),[&](IDispatch* debugger){
            return vboxapi::getRegisters(debugger,0,extra);
        });
        for(const auto& item:extra){
            if(item.second.size()<=16)regs.emplace(item.first,std::stoull(item.second,nullptr,16));
        }
        for(const auto& item:layout){
            if(regs.count(item.name) || item.bitsize>64)continue;
            if(item.name!="cs" && item.name!="ss" && item.name!="ds" &&
               item.name!="es" && item.name!="gs" && item.name!="fs")continue;
            uint64_t selector=0;
            if(client.readRegister(item.regnum,item.bitsize,selector))regs[item.name]=selector;
        }
        if(!state.capture(regs)){
            std::fprintf(stderr,"Incomplete AMD64 register set. Check guest mode and target.xml.\n");
            return false;
        }
        bool found=state.discover(hint,read);
        for(auto key:{"gs_base","gsbase","kernel_gs_base","kernelgsbase","msr_kernel_gs_base"}){
            if(found)break;
            if(regs.count(key))found=state.discover(regs.at(key),read);
        }
        if(!found){
            std::fprintf(stderr,"No validated AMD64 KdVersionBlock. Check CPU 0 KPCR or set EXDIVBOX_KPCR64.\n");
            return false;
        }
        hint=state.pcr;
        Bytes code;
        if(!read(state.pc,16,code))code.clear();
        const auto event=state.event(stepped,code);
        if(!link.send(kd64::change,event,send))return false;
        for(;;){
            Bytes request,response;
            if(!link.next(request,receive,send))return GetLastError()==ERROR_BROKEN_PIPE;
            if(request.empty()){
                if(!link.send(kd64::change,event,send))return false;
                continue;
            }
            auto action=kd64::handle(state,request,response,read);
            if(action==kd64::Action::Invalid)return false;
            if(action==kd64::Action::Reply){
                if(!link.send(kd64::manipulate,response,send))return false;
                continue;
            }
            stepped=action==kd64::Action::Step;
            if(stepped){
                std::string stop;
                if(client.singleStep(layout,true,true,regs,stop)!=rsp::Client::StepResult::Stopped)
                    return false;
            }else if(!runUntilStop(client,stream,pipe))return false;
            break;
        }
    }
}

int launch(const wchar_t* debugger,unsigned port,uint64_t hint){
    const std::wstring name=L"\\\\.\\pipe\\VirtualEXDI-"+std::to_wstring(GetCurrentProcessId());
    Handle pipe{CreateNamedPipeW(name.c_str(),PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,1,16384,16384,0,nullptr)};
    if(pipe.value==INVALID_HANDLE_VALUE)return 1;
    std::wstring cmd=L"\""+std::wstring(debugger)+L"\" -Q -T \"WinDbg - VirtualBox AMD64 "+
        std::to_wstring(port)+L"\" -k com:pipe,port="+name+L",resets=0";
    STARTUPINFOW startup{};
    startup.cb=sizeof(startup);
    PROCESS_INFORMATION child{};
    if(!CreateProcessW(debugger,cmd.data(),nullptr,nullptr,FALSE,0,nullptr,nullptr,&startup,&child))
        return 1;
    Handle process{child.hProcess},thread{child.hThread};
    while(!ConnectNamedPipe(pipe.value,nullptr)){
        const auto error=GetLastError();
        if(error==ERROR_PIPE_CONNECTED)break;
        if(error!=ERROR_PIPE_LISTENING || WaitForSingleObject(process.value,50)!=WAIT_TIMEOUT)return 1;
    }
    ULONG pid=0;
    DWORD mode=PIPE_WAIT;
    if(!GetNamedPipeClientProcessId(pipe.value,&pid) || pid!=child.dwProcessId ||
       !SetNamedPipeHandleState(pipe.value,&mode,nullptr,nullptr))return 1;

    rsp::TcpStream stream;
    rsp::Client client(stream);
    std::string features,stop,xml;
    if(!stream.open(port) || !client.initialize(features,stop,"amd64")){
        std::fprintf(stderr,"Cannot attach to localhost:%u. %s\n",port,client.lastError().c_str());
        return 1;
    }
    std::vector<rsp::RegisterInfo> layout;
    if(!client.readTargetXml(xml) || !rsp::parseTargetXml(xml,layout))layout.clear();
    if(!layout.empty() && std::none_of(layout.begin(),layout.end(),[](const auto& r){
        return r.name=="rip" && r.bitsize==64;
    })){
        std::fprintf(stderr,"VirtualBox did not advertise a 64-bit RIP.\n");
        return 1;
    }
    if(serve(pipe.value,stream,client,layout,hint))return 0;
    std::fprintf(stderr,"KD bridge stopped. %s\n",client.lastError().c_str());
    return 1;
}
}

int wmain(int argc,wchar_t** argv){
    if(argc!=3)return 2;
    wchar_t* end=nullptr;
    const auto port=wcstoul(argv[2],&end,10);
    if(!port || port>65535 || *end)return 2;
    wchar_t value[32]{};
    const DWORD size=GetEnvironmentVariableW(L"EXDIVBOX_KPCR64",value,32);
    if(size>=32)return 2;
    const uint64_t hint=size?wcstoull(value,&end,16):0;
    if(size && (*end || !kd64::kernel(hint)))return 2;
    return launch(argv[1],port,hint);
}
