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
        line.assign(first,last);
        if(line.back()!='\n')line+='\n';
        return true;
    }
    // A pending external interrupt can win the race with the single step
    // of push eax. Accept only the untouched entry frame at the actual IDT
    // target. Never infer an IRQ from a T05 or a kernel PC alone.
    template<class Read,class Idtr>
    static bool interruptedStep(uint32_t pc,const rsp::Registers& before,
                                const std::string& stop,const rsp::Registers& after,
                                Read read,Idtr idtr){
        if(stop!="T05thread:01;" || pc<0x10000 || pc>=0x80000000u)return false;
        for(auto key:{"eip","esp","cs","ss","eflags","eax","ebx","ecx","edx","esi","edi","ebp"})
            if(!before.count(key) || !after.count(key) ||
               before.at(key)>UINT32_MAX || after.at(key)>UINT32_MAX)return false;
        for(auto key:{"eax","ebx","ecx","edx","esi","edi","ebp"})
            if(before.at(key)!=after.at(key))return false;
        const auto flags=static_cast<uint32_t>(before.at("eflags"));
        const auto ip=static_cast<uint32_t>(after.at("eip"));
        const auto sp=static_cast<uint32_t>(after.at("esp"));
        // RF must survive in the return frame to avoid hitting Z1 twice.
        // An interrupt gate clears IF and RF on entry. Reject TF, NT and VM.
        constexpr uint32_t required=0x200u|0x10000u, forbidden=0x100u|0x4000u|0x20000u;
        if(before.at("eip")!=pc || before.at("cs")!=0x1b || before.at("ss")!=0x23 ||
           before.at("esp")<0x10004 || before.at("esp")>=0x80000000u ||
           !rsp::validX86Flags(flags) || (flags&required)!=required || (flags&forbidden) ||
           after.at("cs")!=8 || after.at("ss")!=0x10 ||
           after.at("eflags")!=(flags&~required) ||
           ip<0x80000000u || ip>UINT32_MAX-4 ||
           sp<0x80000000u || sp>UINT32_MAX-19 || (sp&3))return false;
        std::vector<uint8_t> bytes;
        if(!read(sp,20,bytes) || bytes.size()!=20 || kd::read32(bytes,0)!=pc ||
           kd::read32(bytes,4)!=0x1b || kd::read32(bytes,8)!=flags ||
           kd::read32(bytes,12)!=before.at("esp") || kd::read32(bytes,16)!=0x23)return false;
        // Win7 x86 KiUnexpectedInterrupt*Shadow starts with push imm32.
        if(!read(ip,5,bytes) || bytes.size()!=5 || bytes[0]!=0x68)return false;
        const auto vector=kd::read32(bytes,1);
        if(vector<0x30 || vector>0xff)return false;
        uint32_t base=0,limit=0;
        if(!idtr(base,limit) || base<0x80000000u || limit>0xffff ||
           limit<vector*8+7 || base>UINT32_MAX-limit)return false;
        if(!read(base+vector*8,8,bytes) || bytes.size()!=8)return false;
        return kd::read16(bytes,2)==8 && kd::read16(bytes,4)==0x8e00 &&
               (kd::read16(bytes,0)|(uint32_t(kd::read16(bytes,6))<<16))==ip;
    }
    static bool stepped(uint32_t pc,uint64_t sp,const std::string& stop,const rsp::Registers& r){
        return trap(stop) && r.count("eip") && r.at("eip")==uint64_t(pc)+1 &&
               r.count("esp") && r.at("esp")==sp-4;
    }
};
}
