#pragma once
#include "TcpStream.h"  // Winsock2 before windows.h
#include "ExdiLegacyAbi.h"
#include <windows.h>
#include <oleauto.h>
#include <cwchar>
#include <cstring>
#include <vector>
#include <algorithm>
#include <mutex>
#include <condition_variable>
#include <thread>
#include <chrono>

inline std::wstring env(const wchar_t* key){
    DWORD n=GetEnvironmentVariableW(key,nullptr,0);
    if(n){std::vector<wchar_t> b(n);DWORD r=GetEnvironmentVariableW(key,b.data(),n);if(r&&r<n)return std::wstring(b.data(),r);}
    // A COM local-server surrogate does not inherit the launching WinDbg
    // process environment. Fall back to the per-machine ExdiVBox settings.
    DWORD type=0,bytes=0;LONG q=RegGetValueW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\ExdiVBox",key,RRF_RT_REG_SZ,&type,nullptr,&bytes);
    if(q!=ERROR_SUCCESS||bytes<sizeof(wchar_t))return L"";
    std::vector<wchar_t> b(bytes/sizeof(wchar_t)+1,L'\0');
    q=RegGetValueW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\ExdiVBox",key,RRF_RT_REG_SZ,&type,b.data(),&bytes);
    return q==ERROR_SUCCESS?std::wstring(b.data()):L"";
}
inline bool wideToUtf8(const std::wstring& input,std::string& output){
    output.clear(); if(input.empty())return true;
    int required=WideCharToMultiByte(CP_UTF8,0,input.c_str(),-1,nullptr,0,nullptr,nullptr);
    if(required<=0)return false;
    std::vector<char> buffer(static_cast<size_t>(required));
    if(WideCharToMultiByte(CP_UTF8,0,input.c_str(),-1,buffer.data(),required,nullptr,nullptr)!=required)return false;
    output.assign(buffer.data(),static_cast<size_t>(required-1)); return true;
}
inline std::wstring quoteWindowsArgument(const std::wstring& argument){
    std::wstring quoted(1,L'"');
    size_t slashes=0;
    for(wchar_t c:argument){
        if(c==L'\\'){++slashes;continue;}
        if(c==L'"'){
            quoted.append(slashes*2+1,L'\\');
            quoted.push_back(c);
        }else{
            quoted.append(slashes,L'\\');
            quoted.push_back(c);
        }
        slashes=0;
    }
    quoted.append(slashes*2,L'\\');
    quoted.push_back(L'"');
    return quoted;
}
inline std::wstring vboxManagePath(){
    auto configured=env(L"EXDIVBOX_VBOXMANAGE");
    if(!configured.empty())return configured;
    auto install=env(L"VBOX_MSI_INSTALL_PATH");
    if(install.empty()){
        DWORD n=GetEnvironmentVariableW(L"ProgramFiles",nullptr,0);
        if(n){
            std::vector<wchar_t> value(n);
            DWORD copied=GetEnvironmentVariableW(L"ProgramFiles",value.data(),n);
            if(copied&&copied<n)install.assign(value.data(),copied);
        }
        if(install.empty())return L"VBoxManage.exe";
        install+=L"\\Oracle\\VirtualBox";
    }
    if(!install.empty()&&install.back()!=L'\\')install.push_back(L'\\');
    return install+L"VBoxManage.exe";
}
inline void trace(const wchar_t* msg,HRESULT hr=S_OK) noexcept {
    wchar_t line[768];_snwprintf_s(line,_countof(line),_TRUNCATE,L"ExdiVBox [%lu] %s : 0x%08lX\r\n",GetCurrentProcessId(),msg,static_cast<unsigned long>(hr));OutputDebugStringW(line);
    try {auto path=env(L"EXDIVBOX_LOG");if(path.empty())return;HANDLE h=CreateFileW(path.c_str(),FILE_APPEND_DATA,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);if(h==INVALID_HANDLE_VALUE)return;char utf8[3072];int n=WideCharToMultiByte(CP_UTF8,0,line,-1,utf8,sizeof(utf8),nullptr,nullptr);DWORD wrote;if(n>1)WriteFile(h,utf8,n-1,&wrote,nullptr);CloseHandle(h);}catch(...){}
}
inline void traceAscii(const std::string& s,HRESULT hr=S_OK){std::wstring w(s.begin(),s.end());trace(w.c_str(),hr);}
template<class T> class ComRef {
    T* p=nullptr;
public:
    ~ComRef(){if(p)p->Release();}
    ComRef()=default;ComRef(const ComRef&)=delete;ComRef& operator=(const ComRef&)=delete;
    explicit operator bool()const{return p!=nullptr;}
    T* operator->()const{return p;}
    T* get()const{return p;}
    ComRef& operator=(T* q){if(q)q->AddRef();auto old=p;p=q;if(old)old->Release();return *this;}
    void Release(){*this=nullptr;}
};
// Run control is limited to resume and interrupt. Step, breakpoints and physical
// memory are not simulated using unsupported GDB packets.
class GdbBackend {
    rsp::TcpStream stream;
    rsp::Client client{stream};
    rsp::PageCache cache;
    rsp::Registers regs;
    std::vector<rsp::RegisterInfo> targetRegisters;
    rsp::MonitorRegisters cachedMonitorRegisters;
    bool monitorRegistersAttempted=false;
    bool attached=false,attempted=false,x64=false,wire64=false,cacheEnabled=false;
    mutable std::mutex stateMutex;
    std::condition_variable stateChanged;
    std::thread runThread;
    bool running=false,runError=false,userStopRequested=true;
    uint64_t lastPc=0;
    HRESULT runResult=S_OK;
    void traceRspLog(){
        for(const auto& event:client.takeTraceLog())
            traceAscii("RSP: "+event);
    }
    HRESULT runVBoxManage(const std::vector<std::wstring>& arguments,std::string& output){
        output.clear();
        const auto executable=vboxManagePath();
        SECURITY_ATTRIBUTES security{sizeof(security),nullptr,TRUE};
        HANDLE readPipe=nullptr,writePipe=nullptr;
        if(!CreatePipe(&readPipe,&writePipe,&security,65536))
            return HRESULT_FROM_WIN32(GetLastError());
        if(!SetHandleInformation(readPipe,HANDLE_FLAG_INHERIT,0)){
            DWORD error=GetLastError();CloseHandle(readPipe);CloseHandle(writePipe);
            return HRESULT_FROM_WIN32(error);
        }
        STARTUPINFOW startup{};startup.cb=sizeof(startup);
        startup.dwFlags=STARTF_USESTDHANDLES;
        startup.hStdInput=GetStdHandle(STD_INPUT_HANDLE);
        startup.hStdOutput=writePipe;
        startup.hStdError=writePipe;
        std::wstring command=quoteWindowsArgument(executable);
        for(const auto& argument:arguments)
            command+=L" "+quoteWindowsArgument(argument);
        std::vector<wchar_t> commandLine(command.begin(),command.end());
        commandLine.push_back(L'\0');
        PROCESS_INFORMATION process{};
        BOOL created=CreateProcessW(executable.c_str(),commandLine.data(),nullptr,nullptr,
                                    TRUE,CREATE_NO_WINDOW,nullptr,nullptr,&startup,&process);
        CloseHandle(writePipe);
        if(!created){
            DWORD error=GetLastError();CloseHandle(readPipe);
            return HRESULT_FROM_WIN32(error);
        }

        const ULONGLONG deadline=GetTickCount64()+10000;
        bool timedOut=false,readFailed=false;
        for(;;){
            DWORD available=0;
            if(!PeekNamedPipe(readPipe,nullptr,0,nullptr,&available,nullptr)){
                if(GetLastError()!=ERROR_BROKEN_PIPE)readFailed=true;
                break;
            }
            if(available){
                char buffer[4096];DWORD read=0;
                DWORD amount=available<sizeof(buffer)?available:static_cast<DWORD>(sizeof(buffer));
                if(!ReadFile(readPipe,buffer,amount,&read,nullptr)){
                    if(GetLastError()!=ERROR_BROKEN_PIPE)readFailed=true;
                    break;
                }
                if(output.size()>1024*1024-read){readFailed=true;break;}
                output.append(buffer,read);
                continue;
            }
            DWORD state=WaitForSingleObject(process.hProcess,25);
            if(state==WAIT_OBJECT_0)break;
            if(state==WAIT_FAILED){readFailed=true;break;}
            if(GetTickCount64()>=deadline){timedOut=true;break;}
        }
        if(timedOut||readFailed)TerminateProcess(process.hProcess,
                                                  timedOut?ERROR_TIMEOUT:ERROR_READ_FAULT);
        WaitForSingleObject(process.hProcess,INFINITE);
        DWORD exitCode=1;GetExitCodeProcess(process.hProcess,&exitCode);
        CloseHandle(process.hThread);CloseHandle(process.hProcess);CloseHandle(readPipe);
        if(timedOut)return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
        if(readFailed)return HRESULT_FROM_WIN32(ERROR_READ_FAULT);
        return exitCode==0?S_OK:E_FAIL;
    }
    HRESULT loadMonitorRegistersLocked(){
        if(monitorRegistersAttempted)
            return cachedMonitorRegisters.empty()?E_NOTIMPL:S_OK;
        monitorRegistersAttempted=true;
        std::string output;
        const bool monitorRead=client.monitorCommand("info registers",output);
        if(monitorRead){
            traceRspLog();
            rsp::MonitorRegisters monitorRegisters;
            if(rsp::parseMonitorRegisters(output,monitorRegisters))
                cachedMonitorRegisters=std::move(monitorRegisters);
            else
                trace(L"VirtualBox info registers output contained no parseable values",E_NOTIMPL);
        }else{
            traceAscii("VirtualBox info registers monitor request failed: "+client.lastError(),E_NOTIMPL);
            traceRspLog();
        }
        const auto vm=env(L"EXDIVBOX_VM");
        if(vm.empty()){
            if(!cachedMonitorRegisters.empty())return S_OK;
            trace(L"Set EXDIVBOX_VM to enable VBoxManage register fallback",E_NOTIMPL);
            return E_NOTIMPL;
        }
        std::string registerOutput;
        HRESULT commandResult=runVBoxManage(
            {L"debugvm",vm,L"getregisters",L"--cpu=0",L"all"},registerOutput);
        if(FAILED(commandResult)){
            traceAscii("VBoxManage register query failed: "+registerOutput,commandResult);
            return cachedMonitorRegisters.empty()?E_NOTIMPL:S_OK;
        }
        rsp::MonitorRegisters debugvmRegisters;
        if(!rsp::parseMonitorRegisters(registerOutput,debugvmRegisters)){
            trace(L"VBoxManage returned no parseable CPU registers",E_NOTIMPL);
            return cachedMonitorRegisters.empty()?E_NOTIMPL:S_OK;
        }
        cachedMonitorRegisters.insert(debugvmRegisters.begin(),debugvmRegisters.end());
        trace(L"Extended registers loaded through VBoxManage debugvm");
        return cachedMonitorRegisters.empty()?E_NOTIMPL:S_OK;
    }
public:
    ~GdbBackend(){
        {
            std::lock_guard<std::mutex> lock(stateMutex);
            if(running)client.interrupt();
        }
        client.cancel();
        if(runThread.joinable())runThread.join();
    }
    bool is64()const{return x64;}
    HRESULT ensure(){
        if(attached)return S_OK;
        if(attempted)return E_ABORT;attempted=true;
        auto arch=env(L"EXDIVBOX_ARCH"),layout=env(L"EXDIVBOX_REG_LAYOUT"),port=env(L"EXDIVBOX_PORT");
        if(arch!=L"x86"&&arch!=L"x64"){trace(L"Set EXDIVBOX_ARCH=x86 or x64",E_INVALIDARG);return E_INVALIDARG;}
        x64=arch==L"x64";if(layout.empty())layout=arch;if(layout!=L"x86"&&layout!=L"x64")return E_INVALIDARG;wire64=layout==L"x64";if(x64&&!wire64)return E_INVALIDARG;
        unsigned long p=1234;if(!port.empty()){wchar_t* end=nullptr;p=wcstoul(port.c_str(),&end,10);if(!end||*end||!p||p>65535)return E_INVALIDARG;}
        cacheEnabled=env(L"EXDIVBOX_CACHE")==L"1";
        client.enableTrace(env(L"EXDIVBOX_RSP_TRACE")==L"1");
        if(!stream.open(static_cast<unsigned>(p))){trace(L"TCP loopback connection failed",E_FAIL);return E_FAIL;}
        std::string features,stop,g,targetXml;
        if(!client.initialize(features,stop,x64?"amd64":"i386")){traceAscii(client.lastError());traceRspLog();stream.close();return E_FAIL;}
        traceAscii("qSupported: "+features);traceAscii("Stop: "+stop);

        bool haveTargetDescription = client.readTargetXml(targetXml) &&
            rsp::parseTargetXml(targetXml,targetRegisters);
        if(haveTargetDescription){
            traceAscii("Parsed target.xml register count="+std::to_string(targetRegisters.size()));
        }else{
            targetRegisters.clear();
            traceAscii("Target XML unavailable; using selected conventional register layout");
        }
        if(!client.request("g",g)){
            traceAscii("Cannot read g packet; hex digits="+std::to_string(g.size()));
            traceAscii(client.lastError());traceRspLog();stream.close();return E_FAIL;
        }
        bool decoded = haveTargetDescription
            ? rsp::decodeRegisterPacket(g,targetRegisters,regs)
            : rsp::coreRegisters(g,wire64,x64,regs);
        if(!decoded){
            traceAscii("Cannot decode g packet; hex digits="+std::to_string(g.size()));
            traceAscii(client.lastError());traceRspLog();stream.close();return E_FAIL;
        }
        if(regs.find("eflags")!=regs.end())regs["rflags"]=regs["eflags"];
        if(regs.find(x64?"rip":"eip")==regs.end()){
            trace(L"Instruction pointer missing from GDB register packet",E_FAIL);
            stream.close();return E_FAIL;
        }
        traceAscii("g packet hex digits="+std::to_string(g.size()));
        traceRegisterDescription();
        traceRspLog();
        auto ip=regs.find(x64?"rip":"eip");
        if(ip!=regs.end())lastPc=ip->second;
        attached=true;trace(L"GDB attached; halted inspection and run control enabled");return S_OK;
    }
    HRESULT reg(const wchar_t* key,uint64_t& v){
        HRESULT hr=ensure();if(FAILED(hr))return hr;
        std::lock_guard<std::mutex> lock(stateMutex);
        if(running)return HRESULT_FROM_WIN32(ERROR_BUSY);
        std::wstring w(key);std::string s;if(!wideToUtf8(w,s))return E_INVALIDARG;
        auto it=regs.find(s);
        if(it==regs.end()){
            auto info=std::find_if(targetRegisters.begin(),targetRegisters.end(),
                [&s](const rsp::RegisterInfo& r){return r.name==s;});
            if(info!=targetRegisters.end() && info->bitsize<=64){
                uint64_t value=0;
                bool read=client.readRegister(info->regnum,info->bitsize,value);
                traceRspLog();
                if(read){
                    it=regs.emplace(s,value).first;
                }
            }
        }
        if(it==regs.end())return E_NOTIMPL;
        v=it->second;return S_OK;
    }
    HRESULT regGroup(const char* const* keys,size_t count,DWORD* values){
        if(!keys||!count||!values)return E_INVALIDARG;
        HRESULT hr=ensure();if(FAILED(hr))return hr;
        std::lock_guard<std::mutex> lock(stateMutex);
        if(running)return HRESULT_FROM_WIN32(ERROR_BUSY);
        std::vector<uint32_t> fetched;
        const bool available=rsp::readRegisterGroup(
            keys,count,regs,cachedMonitorRegisters,monitorRegistersAttempted,
            false,
            [this](rsp::MonitorRegisters& monitor){
                if(SUCCEEDED(loadMonitorRegistersLocked()))monitor=cachedMonitorRegisters;
            },
            [this](const char* key,uint64_t& value){
                auto info=std::find_if(targetRegisters.begin(),targetRegisters.end(),
                    [key](const rsp::RegisterInfo& item){return item.name==key;});
                return info!=targetRegisters.end()&&info->bitsize<=64&&
                    client.readRegister(info->regnum,info->bitsize,value);
            },fetched);
        traceRspLog();
        if(!available)return E_NOTIMPL;
        for(size_t i=0;i<count;i++)values[i]=fetched[i];
        return S_OK;
    }
    HRESULT writeRegisterGroup(const char* const* keys,const DWORD* values,size_t count){
        if(!count)return S_OK;
        if(!keys||!values)return E_INVALIDARG;
        HRESULT hr=ensure();if(FAILED(hr))return hr;
        std::lock_guard<std::mutex> lock(stateMutex);
        if(running)return HRESULT_FROM_WIN32(ERROR_BUSY);

        std::vector<const rsp::RegisterInfo*> selected;
        selected.reserve(count);
        for(size_t i=0;i<count;i++){
            if(!keys[i])return E_INVALIDARG;
            auto info=std::find_if(targetRegisters.begin(),targetRegisters.end(),
                [key=keys[i]](const rsp::RegisterInfo& item){return item.name==key;});
            if(info==targetRegisters.end()||info->bitsize!=32)return EXDI_E_NOTIMPL;
            selected.push_back(&*info);
        }

        const auto vm=env(L"EXDIVBOX_VM");
        if(vm.empty()){
            trace(L"Set EXDIVBOX_VM to enable VirtualBox register writes",EXDI_E_NOTIMPL);
            return EXDI_E_NOTIMPL;
        }

        regs.clear();
        cachedMonitorRegisters.clear();
        monitorRegistersAttempted=false;
        cache.clear();
        std::vector<std::wstring> arguments{L"debugvm",vm,L"setregisters",L"--cpu=0"};
        for(size_t i=0;i<count;i++){
            std::wstring assignment;
            for(const char* ch=selected[i]->name.c_str();*ch;ch++)
                assignment.push_back(static_cast<unsigned char>(*ch));
            assignment+=L"=0x";
            static const wchar_t digits[]=L"0123456789abcdef";
            for(int shift=28;shift>=0;shift-=4)
                assignment.push_back(digits[(values[i]>>shift)&0x0f]);
            arguments.push_back(std::move(assignment));
        }
        std::string output;
        hr=runVBoxManage(arguments,output);
        if(FAILED(hr)){
            traceAscii("VBoxManage register write failed: "+output,hr);
            return hr;
        }
        for(size_t i=0;i<count;i++){
            regs[selected[i]->name]=values[i];
            if(selected[i]->name=="eip")lastPc=values[i];
        }
        trace(L"VirtualBox register write completed through VBoxManage");
        return S_OK;
    }
    HRESULT monitorRegisters(rsp::MonitorRegisters& registers){
        registers.clear();
        HRESULT hr=ensure();if(FAILED(hr))return hr;
        std::lock_guard<std::mutex> lock(stateMutex);
        if(running)return HRESULT_FROM_WIN32(ERROR_BUSY);
        HRESULT loaded=loadMonitorRegistersLocked();
        if(SUCCEEDED(loaded))registers=cachedMonitorRegisters;
        return loaded;
    }
    HRESULT write(uint64_t a,const uint8_t* data,DWORD n,DWORD* bytesWritten){
        if(bytesWritten)*bytesWritten=0;
        if(!bytesWritten||!data||!n||n>16*1024*1024||a>UINT64_MAX-(n-1))return E_INVALIDARG;
        HRESULT hr=ensure();if(FAILED(hr))return hr;
        std::lock_guard<std::mutex> lock(stateMutex);
        if(running)return HRESULT_FROM_WIN32(ERROR_BUSY);
        // Invalidate before attempting the write because an RSP error can follow
        // one or more successful chunks (a partial write).
        cache.clear();
        size_t completed=0;
        bool written=client.write(a,data,n,&completed);
        traceRspLog();
        if(!written){
            *bytesWritten=static_cast<DWORD>(completed);
            traceAscii("RSP virtual-memory write failed: "+client.lastError(),HRESULT_FROM_WIN32(ERROR_WRITE_FAULT));
            return HRESULT_FROM_WIN32(ERROR_WRITE_FAULT);
        }
        *bytesWritten=static_cast<DWORD>(completed);
        return S_OK;
    }
    HRESULT readRaw(uint64_t address,size_t length,std::vector<uint8_t>& data){
        data.clear();
        if(!length||length>16*1024*1024||address>UINT64_MAX-(length-1))
            return E_INVALIDARG;
        HRESULT hr=ensure();if(FAILED(hr))return hr;
        std::lock_guard<std::mutex> lock(stateMutex);
        if(running)return HRESULT_FROM_WIN32(ERROR_BUSY);
        bool read=client.read(address,length,data);
        traceRspLog();
        if(!read){
            traceAscii("RSP raw memory read failed at 0x"+rsp::hex(address)+
                       " length="+std::to_string(length)+": "+client.lastError(),
                       HRESULT_FROM_WIN32(ERROR_PARTIAL_COPY));
            data.clear();return HRESULT_FROM_WIN32(ERROR_PARTIAL_COPY);
        }
        return S_OK;
    }
    void traceRegisterDescription(){
        if(targetRegisters.empty())return;
        // The legacy x86 CONTEXT structure carries FS as a selector, not its
        // descriptor base or GDTR. If the VirtualBox target description exposes
        // those registers, fetch/log them so PCR-selector failures can be
        // diagnosed without guessing at a descriptor-table layout.
        const char* special[] = {"fs_base", "gs_base", "gdtr", "gdtr_base",
                                 "gdt_base", "idtr", "idtr_base"};
        for(const char* name:special){
            auto info=std::find_if(targetRegisters.begin(),targetRegisters.end(),
                [name](const rsp::RegisterInfo& r){return r.name==name;});
            if(info==targetRegisters.end())continue;
            auto value=regs.find(info->name);
            if(value==regs.end()){
                uint64_t fetched=0;
                if(client.readRegister(info->regnum,info->bitsize,fetched))
                    value=regs.emplace(info->name,fetched).first;
            }
            std::ostringstream detail;
            detail << "GDB descriptor register " << name << " bits=" << info->bitsize;
            if(value!=regs.end())detail << " value=0x" << std::hex << value->second;
            else detail << " value=<not-readable-in-g-packet-or-p-register>";
            traceAscii(detail.str(),value!=regs.end()?S_OK:E_NOTIMPL);
        }
        std::ostringstream line;
        line << "GDB target registers:";
        for(const auto& info:targetRegisters){
            line << " " << info.name << "/" << info.bitsize << "#" << info.regnum;
            auto value=regs.find(info.name);
            if(value!=regs.end())line << "=0x" << std::hex << value->second << std::dec;
        }
        traceAscii(line.str());
    }
    HRESULT read(bool phys,uint64_t a,DWORD n,SAFEARRAY** out){
        if(!out)return E_POINTER;*out=nullptr;if(phys)return E_NOTIMPL;if(!n||n>16*1024*1024||a>UINT64_MAX-(n-1))return E_INVALIDARG;
        HRESULT hr=ensure();if(FAILED(hr))return hr;
        std::lock_guard<std::mutex> lock(stateMutex);
        if(running)return HRESULT_FROM_WIN32(ERROR_BUSY);
        std::vector<uint8_t> b;auto exact=[this](uint64_t p,size_t len,std::vector<uint8_t>& data){return client.read(p,len,data);};
        bool ok=cacheEnabled?cache.read(a,n,b,exact):exact(a,n,b);
        traceRspLog();
        if(!ok||b.size()!=n){
            static volatile LONG failures=0;
            LONG sequence=InterlockedIncrement(&failures);
            if(sequence<=256){
                std::string detail="EXDI virtual read failed ("+std::to_string(sequence)+"): address=0x"+rsp::hex(a)+" length=0x"+rsp::hex(n)+"; "+client.lastError();
                traceAscii(detail,HRESULT_FROM_WIN32(ERROR_PARTIAL_COPY));
            }else if(sequence==257){
                trace(L"Further memory-read failures suppressed after 256 detailed entries",HRESULT_FROM_WIN32(ERROR_PARTIAL_COPY));
            }
            return HRESULT_FROM_WIN32(ERROR_PARTIAL_COPY);
        }
        *out=SafeArrayCreateVector(VT_UI1,0,n);if(!*out)return E_OUTOFMEMORY;void* dest=nullptr;hr=SafeArrayAccessData(*out,&dest);if(FAILED(hr)){SafeArrayDestroy(*out);*out=nullptr;return hr;}memcpy(dest,b.data(),n);SafeArrayUnaccessData(*out);return S_OK;
    }
    HRESULT run(){
        {
            std::lock_guard<std::mutex> stateLock(stateMutex);
            if(running)return S_FALSE;
        }
        HRESULT hr=ensure();if(FAILED(hr))return hr;
        std::unique_lock<std::mutex> lock(stateMutex);
        if(running)return S_FALSE;
        lock.unlock();
        if(runThread.joinable())runThread.join();
        lock.lock();
        if(running)return S_FALSE;
        cache.clear();
        regs.clear();
        cachedMonitorRegisters.clear();
        monitorRegistersAttempted=false;
        userStopRequested=false;
        if(!client.resume("c")){
            traceAscii(client.lastError());traceRspLog();
            runError=true;
            runResult=HRESULT_FROM_WIN32(ERROR_WRITE_FAULT);
            return runResult;
        }
        runError=false;
        runResult=S_OK;
        traceRspLog();
        running=true;
        try {
            runThread=std::thread([this]{
                std::string stop;
                bool stopped=client.waitStop(stop);
                bool userStop=false;
                HRESULT result=S_OK;
                rsp::Registers freshRegisters;
                if(stopped){
                    std::string packet;
                    if(!client.request("g",packet)){
                        stopped=false;
                        result=HRESULT_FROM_WIN32(ERROR_READ_FAULT);
                    }else{
                        client.clearStopNotification();
                        bool decoded=!targetRegisters.empty()
                            ?rsp::decodeRegisterPacket(packet,targetRegisters,freshRegisters)
                            :rsp::coreRegisters(packet,wire64,x64,freshRegisters);
                        if(!decoded){
                            stopped=false;
                            result=HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                        }else if(freshRegisters.find("eflags")!=freshRegisters.end()){
                            freshRegisters["rflags"]=freshRegisters["eflags"];
                        }
                        if(stopped&&freshRegisters.find(x64?"rip":"eip")==freshRegisters.end()){
                            stopped=false;
                            result=HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                        }
                    }
                }else{
                    result=HRESULT_FROM_WIN32(ERROR_CONNECTION_ABORTED);
                }
                traceRspLog();
                {
                    std::lock_guard<std::mutex> stateLock(stateMutex);
                    userStop=userStopRequested;
                    if(stopped){
                        regs.swap(freshRegisters);
                        auto ip=regs.find(x64?"rip":"eip");
                        if(ip!=regs.end())lastPc=ip->second;
                        cache.clear();
                        runError=false;
                    }else{
                        runError=true;
                    }
                    runResult=result;
                    running=false;
                }
                stateChanged.notify_all();
                if(!stopped)trace(L"GDB run-control connection failed",result);
            });
        }catch(...){
            client.interrupt();
            client.cancel();
            running=false;
            runError=true;
            runResult=E_OUTOFMEMORY;
            stateChanged.notify_all();
            return E_OUTOFMEMORY;
        }
        return S_OK;
    }
    HRESULT halt(){
        std::unique_lock<std::mutex> lock(stateMutex);
        if(!running)return runError?runResult:S_OK;
        userStopRequested=true;
        if(!client.interrupt())return HRESULT_FROM_WIN32(ERROR_WRITE_FAULT);
        if(!stateChanged.wait_for(lock,std::chrono::seconds(10),[this]{return !running;}))
            return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
        return runError?runResult:S_OK;
    }
    HRESULT runStatus(bool& isRunning,bool& failed,bool& userStop,uint64_t& pc){
        HRESULT hr=ensure();if(FAILED(hr))return hr;
        std::lock_guard<std::mutex> lock(stateMutex);
        isRunning=running;
        failed=runError;
        userStop=userStopRequested;
        pc=lastPc;
        return S_OK;
    }
};
