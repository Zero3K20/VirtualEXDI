#pragma once
#include "Rsp.h"
#include "KernelPrint.h"
#include <cstring>
#include <chrono>

namespace exdi {
// NT 5.x x86 routes DebugService through IDT vector 2D. Inspect the entry
// before it saves registers. No guest code, descriptors or flags are patched.
struct LegacyPrint {
    uint32_t site=0,opcode=0;
    unsigned length=0,stackBytes=0;

    static bool supported(uint16_t build,uint32_t major,uint32_t minor){
        return major==5 && ((minor==1 && (!build || build==2600)) ||
                            (minor==2 && (!build || build==3790)));
    }

    template<class Read>
    bool locate(Read read,uint32_t pcr){
        *this={};
        uint32_t self=0,idt=0;
        if(pcr<0x80000000 || pcr>0xffffffc4 || (pcr&3))return false;
        uint32_t descriptor[8]{};
        if((pcr&4095u)<=4096u-0x3c && read(pcr+0x1c,descriptor,sizeof(descriptor))){
            self=descriptor[0];
            idt=descriptor[7];
        }else if(!read(pcr+0x1c,&self,4) || !read(pcr+0x38,&idt,4))return false;
        if(self!=pcr || idt<0x80000000 || idt>0xfffffe90 || (idt&3))return false;
        uint16_t gate[4]{};
        if(!read(idt+8*0x2d,gate,8) || gate[1]!=8 ||
           (gate[2]!=0xee00 && gate[2]!=0xef00))return false;
        const uint32_t addr=gate[0]|(uint32_t(gate[3])<<16);
        if(addr<0x80000000 || addr>0xfffffff9)return false;
        uint8_t code[6]{};
        if(!read(addr,code,6))return false;
        // NT dummy error-code push or ReactOS KiEnterTrap stack allocation.
        if(code[0]==0x6a && code[1]==0){length=2;stackBytes=4;}
        else if(code[0]==0x55 || code[0]==0x50){length=1;stackBytes=4;}
        else if(code[0]==0x83 && code[1]==0xec && code[2]==0x68){length=3;stackBytes=0x68;}
        else if(code[0]==0x81 && code[1]==0xec && code[2]==0x68 &&
                !code[3] && !code[4] && !code[5]){length=6;stackBytes=0x68;}
        else return false;
        site=addr;
        std::memcpy(&opcode,code,4);
        return true;
    }

    // Run-worker local. Never retain stack, message or user code bytes.
    struct CodeWindow {
        using Clock=std::chrono::steady_clock;
        uint32_t entry=0,signature=0,caller=0;
        unsigned remaining=0;
        Clock::time_point expires{};
    };

    template<class Read>
    bool decode(const rsp::Registers& regs,Read read,std::string& line,std::string* raw=nullptr,size_t maxRead=512,
                CodeWindow* window=nullptr) const {
        const CodeWindow prior=window?*window:CodeWindow{};
        if(window)*window={}; // Fail closed on every early return.
        if(raw)raw->clear();
        line.clear();
        for(auto name:{"eip","esp","eax","ecx","edx","eflags"})
            if(!regs.count(name) || regs.at(name)>0xffffffffu)return false;
        if(!site || regs.at("eip")!=site || (regs.at("eflags")&0x100) ||
           (regs.count("cs") && regs.at("cs")!=8))return false;
        auto sp=static_cast<uint32_t>(regs.at("esp"));
        if(sp<0x80001000 || sp>0xfffffff4)return false;
        std::vector<uint8_t> b;
        const auto service=regs.at("eax");
        const auto ptr=static_cast<uint32_t>(regs.at("ecx"));
        const auto count=static_cast<uint32_t>(regs.at("edx"));
        // A short kernel print can be in the same stack page as the trap
        // frame. Bound the span and still validate the caller before use.
        const bool combined=service==1 && count && count<=256 && ptr>=sp && ptr-sp>=12u &&
            ptr-sp<=512u-count && ptr-sp+count<=maxRead && (sp&4095u)+(ptr-sp)+count<=4096;
        const uint32_t take=combined?ptr-sp+count:12;
        if(!read(sp,take,b) || b.size()!=take)return false;
        const auto ip=kd::read32(b,0);
        const auto cs=kd::read16(b,4);
        const bool user=cs==0x1b;
        if((!user && cs!=8) || ip<0x10002 || ip==0xffffffffu ||
           (ip<0x80000000)!=user || (kd::read32(b,8)&0x20100u))return false;
        const bool eligible=window && !user && service==1 && count && !raw &&
            ptr>=0x80000000 && regs.count("cs") && regs.at("cs")==8;
        const bool reuse=eligible && prior.remaining && prior.entry==site &&
            prior.signature==opcode && prior.caller==ip && CodeWindow::Clock::now()<prior.expires;
        if(!reuse){
            std::vector<uint8_t> instruction;
            if(!read(site,6,instruction) || instruction.size()!=6 || kd::read32(instruction,0)!=opcode ||
               (length==6 && kd::read16(instruction,4)))return false;
            if(!read(ip-2,3,instruction) || instruction.size()!=3 ||
               instruction[0]!=0xcd || instruction[1]!=0x2d || instruction[2]!=0xcc)return false;
        }
        // Other defined services (prompt, symbol notifications, command)
        // must still run in the guest. Never interpret their arguments.
        if(service!=1)return service>=2 && service<=5;
        if(!count)return true;
        if(count>512 || ptr<0x10000 || (ptr<0x80000000)!=user ||
           uint64_t(ptr)+count>(user?0x80000000ULL:0x100000000ULL))return false;
        if(combined)b.erase(b.begin(),b.end()-count);
        else if(!read(ptr,count,b) || b.size()!=count)return false;
        if(raw)raw->assign(b.begin(),b.end());
        if(!b.back())b.pop_back();
        if(b.empty())return true;
        if(eligible){
            if(reuse){
                *window=prior;
                --window->remaining;
            }else{
                *window={site,opcode,ip,15,CodeWindow::Clock::now()+std::chrono::seconds(2)};
            }
        }
        line=user?"[User DbgPrint] ":"[Kernel DbgPrint] ";
        line.append(b.begin(),b.end());
        if(line.back()!='\n')line+='\n';
        return true;
    }
    bool stepped(uint64_t sp,const rsp::Registers& regs) const {
        return site && regs.count("eip") && regs.at("eip")==uint64_t(site)+length &&
               regs.count("esp") && regs.at("esp")==sp-stackBytes;
    }
};

// Only trust the resume flag supplied by the stub after a step with
// Z1 still armed has advanced the expected instruction and cleared RF.
// Never write flags or infer progress from the message text.
struct LegacyResume {
    uint32_t site=0;
    bool verified=false,disabled=false;
    rsp::Registers previous, repeated;
    unsigned repeats=0;

    static bool rf(const rsp::Registers& regs){
        const auto flags=regs.find("eflags");
        return flags!=regs.end() && (flags->second&0x10100u)==0x10000u;
    }
    bool keep(uint32_t address,const rsp::Registers& regs){
        if(disabled || !address || address!=site || !rf(regs))return false;
        // A stub can behave differently on continue and step. Never spin
        // on an unchanged snapshot. Preserve legitimate repeated prints.
        // A print loop may reuse the same stack and buffer. Keep stepping
        // that snapshot with Z1 removed. A distinct stop may try an
        // armed step again, but cannot go straight to continue.
        if(!repeated.empty() && regs==repeated)return false;
        if(verified && regs==previous){
            repeated=regs;
            ++repeats;
            verified=false;
            return false;
        }
        return true;
    }
    void observe(uint32_t address,const rsp::Registers& before,
                 const rsp::Registers& after,bool armed){
        if(disabled)return;
        if(!rf(before) || !after.count("eflags") || (after.at("eflags")&0x10100u)){
            site=0;
            verified=false;
            return;
        }
        site=address;
        verified=armed;
        if(armed)repeated.clear();
        previous.clear();
    }
};

// A readable ring can be inactive when KD is disabled. At the next INT 2D
// entry, prove the preceding call was logged by comparing its exact bytes.
// No timing heuristics or text-based suppression of repeated messages.
struct LegacyRingProbe {
    PrintFields fields{};
    PrintCursor before{};
    std::string previous;
    unsigned matches=0,remaining=0;
    bool proven=false;

    // Once the handoff trial ends, recheck the cursor without forcing
    // another four disarmed stops. Periodically refresh the KDBG mapping.
    unsigned quietChecks=0;
    bool unchanged(const PrintCursor& now) const {
        return !remaining && !proven && before.valid() && now.valid() &&
               before.base==now.base && before.size==now.size &&
               before.write==now.write && before.wraps==now.wraps;
    }
    template<class Read>
    bool quiet(Read read){
        if(remaining || proven || !before.valid() || quietChecks>=7)return false;
        PrintCursor now;
        if(!fields.sample(read,now) || !unchanged(now))return false;
        ++quietChecks;
        return true;
    }
    bool refresh(const PrintFields& f,const PrintCursor& now){
        if(unchanged(now) && fields.write==f.write && fields.wraps==f.wraps &&
           fields.base==f.base && fields.size==f.size){
            quietChecks=0;
            return false;
        }
        begin(f);
        return true;
    }
    void begin(const PrintFields& f){
        *this={};
        fields=f;
        remaining=4;
    }
    template<class Read>
    bool observe(Read read,const std::string& raw){
        if(!remaining || raw.empty())return false;
        --remaining;
        PrintCursor now;
        if(!fields.sample(read,now)){*this={};return false;}
        bool matched=false;
        if(before.valid() && before.base==now.base && before.size==now.size &&
           previous.size()<=now.size){
            const uint64_t end=uint64_t(before.write-now.base)+previous.size();
            const uint32_t wraps=end<now.size?before.wraps:
                (before.wraps==UINT32_MAX?1u:before.wraps+1);
            // Bound verification to one message, even on a very busy ring.
            if(now.wraps==wraps && now.write-now.base==end%now.size){
                std::string bytes;
                bool lost=false;
                auto last=before;
                matched=collectPrint(last,now,read,bytes,lost) && !lost && bytes==previous;
            }
        }
        matches=matched?matches+1:0;
        before=now;
        if(remaining)previous=raw;
        else previous.clear();
        return matches>=2;
    }
};
}
