#pragma once
#include <cstdint>
#include <cwchar>
#include <string>

namespace exdi {
// Slot zero is the original manually configured class. Every other class
// has its own AppID so COM cannot share a surrogate between active VMs.
constexpr unsigned sessionSlots=16;
inline constexpr wchar_t manualClass[]=L"{A8DBEF92-8F0A-4A29-87F6-FFAA88A8C821}";
inline constexpr wchar_t slotPrefix[]=L"{7B5DCA3C-97FC-460D-8B27-4256584449";
inline std::wstring sessionClass(unsigned slot) {
    if(!slot)return manualClass;
    if(slot>sessionSlots)return {};
    return std::wstring(slotPrefix)+wchar_t(L'0'+slot/10)+wchar_t(L'0'+slot%10)+L"}";
}
inline bool classText(const wchar_t* text,const wchar_t* expected,size_t length){
    for(size_t i=0;i<length;++i){
        wchar_t c=text[i];
        if(!c)return false;
        if(c>=L'a' && c<=L'z')c-=L'a'-L'A';
        if(c!=expected[i])return false;
    }
    return true;
}
inline int sessionSlot(const wchar_t* id){
    if(!id || std::wcslen(id)!=38)return -1;
    if(classText(id,manualClass,38))return 0;
    if(!classText(id,slotPrefix,35) || id[37]!=L'}' ||
       id[35]<L'0' || id[35]>L'9' || id[36]<L'0' || id[36]>L'9')return -1;
    const int n=10*(id[35]-L'0')+(id[36]-L'0');
    return n>0 && n<=static_cast<int>(sessionSlots)?n:-1;
}
inline unsigned channelKey(unsigned slot,unsigned port){
    return slot ? 65536u+slot : port;
}
struct SessionRoute {
    uint64_t birth;
    uint32_t pid,port;
    bool matches(uint32_t actual,uint64_t stamp) const {
        return pid && birth && pid==actual && birth==stamp && port && port<=65535;
    }
};
// Keep SessionRoute at offset zero for readers that only need the endpoint.
struct LaunchInfo {
    SessionRoute route{};
    wchar_t vm[512]{};
    uint32_t amd64=0; // Per-VM selection, also visible to the COM surrogate.
    void setName(const std::wstring& text){
        size_t i=0;
        for(;i<text.size() && i+1<512;++i)vm[i]=text[i]<32?L' ':text[i];
        vm[i]=0;
    }
    std::wstring name() const {
        size_t n=0;
        while(n<512 && vm[n])++n;
        return n?std::wstring(vm,n):L"VM-"+std::to_wstring(route.pid);
    }
    std::wstring stem() const {
        auto label=name().substr(0,64);
        for(auto& ch:label)
            if(ch<32 || std::wcschr(L"<>:\"/\\|?*",ch))ch=L'_';
        if(!label.empty() && label.back()>=0xd800 && label.back()<=0xdbff)label.pop_back();
        return L"ExdiVBox-"+label+L"-"+std::to_wstring(route.port)+L"-"+
               std::to_wstring(route.birth);
    }
};
inline std::wstring routeName(unsigned slot){
    return L"Local\\ExdiVBox.Route.v1."+std::to_wstring(slot);
}
}
