#pragma once
#include "Rsp.h"
#include "KdVersion.h"

namespace exdi {
// Win7 SP1 x86 ntdll, immediately before push eax / call RtlRaiseException.
// A trap alone is never sufficient to take over a stop.
struct UserPrint {
    uint32_t site=0;
    static uint32_t parse(const std::wstring& value){
        if(value.size()!=8)return 0;
        uint32_t address=0;
        for(auto ch:value){
            if(ch>127)return 0;
            int digit=rsp::nibble(static_cast<char>(ch));
            if(digit<0)return 0;
            address=(address<<4)|static_cast<uint32_t>(digit);
        }
        return address>=0x10010 && address<0x7ffefff0?address:0;
    }
    static bool trap(const std::string& stop){
        if(stop=="S05" || stop=="T05")return true;
        return stop.compare(0,10,"T05thread:")==0 && stop.size()>11 &&
               stop.back()==';' && stop.find_first_not_of("0123456789abcdefABCDEF",10)==stop.size()-1;
    }
    bool set(rsp::Client& client,uint32_t address){
        if(site==address)return true;
        if(site && address)return false;
        std::string response;
        if(!client.request(std::string(address?"Z1,":"z1,")+rsp::hex(address?address:site)+",1",response)
           || response!="OK")return false;
        site=address;
        return true;
    }
    template<class Read>
    bool decode(const rsp::Registers& r,Read read,std::string& line) const {
        line.clear();
        for(auto key:{"eip","eax","esp","ebp","eflags"})
            if(!r.count(key) || r.at(key)>0xffffffffu)return false;
        if(!site || r.at("eip")!=site || (r.at("eflags")&0x100) ||
           (r.count("cs") && (r.at("cs")&3)!=3))return false;
        const auto bp=static_cast<uint32_t>(r.at("ebp"));
        const auto sp=r.at("esp");
        if(bp<0x10400 || bp>=0x7fff0000 || sp<0x10004 || sp>bp-0x28c ||
           bp-sp>4096 || r.at("eax")!=bp-0x28c)return false;
        // lea eax,[ebp-28Ch] / push eax / call rel32 / mov [ebp-4],esi
        std::vector<uint8_t> bytes;
        const std::vector<uint8_t> prefix={0x8d,0x85,0x74,0xfd,0xff,0xff,0x50,0xe8};
        if(!read(site-6,15,bytes) || bytes.size()!=15 ||
           !std::equal(prefix.begin(),prefix.end(),bytes.begin()) ||
           bytes[12]!=0x89 || bytes[13]!=0x75 || bytes[14]!=0xfc)return false;
        if(!read(bp-0x28c,28,bytes) || bytes.size()!=28 ||
           kd::read32(bytes,0)!=0x40010006 || kd::read32(bytes,4) ||
           kd::read32(bytes,8) || kd::read32(bytes,16)!=2 ||
           kd::read32(bytes,24)!=bp-0x21c)return false;
        const auto n=kd::read32(bytes,20);
        if(n<2 || n>512 || !read(bp-0x21c,n,bytes) || bytes.size()!=n ||
           bytes.back() || std::find(bytes.begin(),bytes.end()-1,0)!=bytes.end()-1)return false;
        line="[User DbgPrint] ";
        line.append(bytes.begin(),bytes.end()-1);
        if(line.back()!='\n')line+='\n';
        return true;
    }
    static bool stepped(uint32_t pc,uint64_t sp,const std::string& stop,const rsp::Registers& r){
        return trap(stop) && r.count("eip") && r.at("eip")==pc+1 &&
               r.count("esp") && r.at("esp")==sp-4;
    }
};
}
