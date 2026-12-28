#pragma once
#include "Rsp.h"
#include "KdVersion.h"

namespace exdi {
// Internal x86 print stops only. Match the twelve registers returned by
// r150532's g packet, including the rflags alias used in stoppedRegisters.
struct PrintCpu {
    rsp::Registers first;
    unsigned checks=0,used=0,sinceCheck=0;
    bool disabled=false;
    unsigned rejected=0,consecutive=0;
    enum class Issue { None, Format, Site, Flags, NoRf };
    void reject(){
        ++rejected;
        if(++consecutive>=3)disabled=true;
        checks=sinceCheck=0;
        first.clear();
    }
    static bool decode(const std::string& dump,uint32_t site,rsp::Registers& out,Issue* issue=nullptr){
        if(issue)*issue=Issue::Format;
        const std::string header="Guest CPUM (VCPU 0) state:";
        if(dump.compare(0,header.size(),header) || dump.find("Guest CPUM",1)!=std::string::npos ||
           dump.find("error:")!=std::string::npos || dump.size()>2048)return false;
        rsp::MonitorRegisters raw;
        if(!rsp::parseMonitorRegisters(dump,raw))return false;
        rsp::Registers regs;
        for(const char* key:{"eax","ebx","ecx","edx","esi","edi","ebp","esp","eip","eflags","cs","ss"}){
            uint32_t v=0;
            if(!rsp::parseMonitorDword(raw,key,v))return false;
            regs[key]=v;
        }
        if(issue)*issue=Issue::Site;
        if(!site || regs.at("eip")!=site || regs.at("cs")!=(site>=0x80000000u?8u:0x1bu))return false;
        if(issue)*issue=Issue::Flags;
        if(!rsp::validX86Flags(regs.at("eflags")) || (regs.at("eflags")&0x100u))return false;
        if(issue)*issue=Issue::NoRf;
        if(!(regs.at("eflags")&0x10000u))return false;
        if(issue)*issue=Issue::None;
        regs["rflags"]=regs.at("eflags");
        out.swap(regs);
        return true;
    }

    // Always use the wire sample on calibration, repeated state and audit
    // stops. A mismatch disables COM for the rest of this Run.
    template<class ReadWire>
    bool selectSnapshot(const rsp::Registers& cpu,const rsp::Registers& previous,
                        ReadWire readWire,rsp::Registers& out){
        if(disabled)return readWire(out);
        if(checks<2 || cpu==previous || sinceCheck>=16){
            if(!readWire(out))return false;
            if(cpu!=out){disabled=true;return true;}
            consecutive=0;
            if(!checks){first=cpu;checks=1;}
            else if(checks==1 && cpu!=first){checks=2;first.clear();}
            sinceCheck=0;
            return true;
        }
        ++sinceCheck;
        out=cpu;
        ++used;
        return true;
    }
};

// Win7 SP1 x86 ntdll, immediately before push eax / call RtlRaiseException.
// A trap alone is never sufficient to take over a stop.
struct UserPrint {
    uint32_t site=0;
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
    bool decode(const rsp::Registers& r,Read read,std::string& line,size_t maxRead=512) const {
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
        // The record and inline text share this verified ntdll stack
        // frame. Fetch short messages with the record on a single page.
        constexpr uint32_t offset=0x28c-0x21c;
        const uint32_t record=bp-0x28c;
        // Stay within the current page, the inline buffer and one RSP reply.
        const auto span=(std::min)(maxRead,size_t((std::min)(4096u-(record&4095u),offset+512u)));
        const bool combined=span>=offset+2;
        const uint32_t take=combined?static_cast<uint32_t>(span):28;
        if(!read(record,take,bytes) || bytes.size()!=take ||
           kd::read32(bytes,0)!=0x40010006 || kd::read32(bytes,4) ||
           kd::read32(bytes,8) || kd::read32(bytes,16)!=2 ||
           kd::read32(bytes,24)!=bp-0x21c)return false;
        const auto n=kd::read32(bytes,20);
        if(n<2 || n>512)return false;
        uint32_t start=offset;
        if(!combined || n>span-offset){
            if(!read(bp-0x21c,n,bytes) || bytes.size()!=n)return false;
            start=0;
        }
        auto first=bytes.begin()+start,last=first+(n-1);
        if(*last || std::find(first,last,0)!=last)return false;
        line="[User DbgPrint] ";
        line.append(first,last);
        if(line.back()!='\n')line+='\n';
        return true;
    }
    static bool stepped(uint32_t pc,uint64_t sp,const std::string& stop,const rsp::Registers& r){
        return trap(stop) && r.count("eip") && r.at("eip")==uint64_t(pc)+1 &&
               r.count("esp") && r.at("esp")==sp-4;
    }
};
}
