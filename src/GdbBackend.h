#pragma once
#include "TcpStream.h"  // Winsock2 before windows.h
#include <windows.h>
#include <oleauto.h>
#include <cwchar>
#include <cstring>
#include <vector>
#include <algorithm>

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
    ComRef& operator=(T* q){if(q)q->AddRef();auto old=p;p=q;if(old)old->Release();return *this;}
    void Release(){*this=nullptr;}
};
// This release is deliberately halted-only. Run, step, write and physical memory
// are not simulated using unsupported GDB packets. Reconnect after any VM change.
class GdbBackend {
    rsp::TcpStream stream;
    rsp::Client client{stream};
    rsp::PageCache cache;
    rsp::Registers regs;
    std::vector<rsp::RegisterInfo> targetRegisters;
    bool attached=false,attempted=false,x64=false,wire64=false,cacheEnabled=false;
    size_t tracedRspEvents=0;
    void traceRspLog(){
        const auto& events=client.traceLog();
        while(tracedRspEvents<events.size())
            traceAscii("RSP: "+events[tracedRspEvents++]);
    }
public:
    bool is64()const{return x64;}
    HRESULT ensure(){
        if(attached)return client.ok()?S_OK:E_ABORT;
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
        attached=true;trace(L"GDB attached; halted inspection only");return S_OK;
    }
    HRESULT reg(const wchar_t* key,uint64_t& v){
        HRESULT hr=ensure();if(FAILED(hr))return hr;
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
    HRESULT write(uint64_t a,const uint8_t* data,DWORD n,DWORD* bytesWritten){
        if(bytesWritten)*bytesWritten=0;
        if(!bytesWritten||!data||!n||n>16*1024*1024||a>UINT64_MAX-(n-1))return E_INVALIDARG;
        HRESULT hr=ensure();if(FAILED(hr))return hr;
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
};
