#include "Rsp.h"
#include "../src/StopMessages.h"
#include "../src/KernelStops.h"
#include "../src/KdAmd64.h"
#include "../src/Amd64Print.h"
#include <map>
#include "../src/Amd64Context.h"
#include "../src/UserPrint.h"
#include "../src/LegacyPrint.h"
#include "../src/UserPrintDiscovery.h"
#include <cstring>
#include "../src/Watchpoints.h"
#include "../src/AutoLaunch.h"
#include "../src/SurrogateLifetime.h"
#include "../src/ProxyStartup.h"
#include "../src/KernelPrint.h"
#include "../src/ExdiAddress.h"
#include "../src/KdVersion.h"
#include <iostream>
#include <deque>
#include <stdexcept>
#include <sstream>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "../src/PrintChannel.h"
#endif

#define CHECK(x) do { if (!(x)) throw std::runtime_error(#x); } while (0)

struct Fake : rsp::Stream {
    std::string input, output;
    size_t offset = 0;
    bool closed = false;
    bool sendAll(const std::string& s) override { output += s; return !closed; }
    bool receive(char& c) override {
        if (closed || offset >= input.size()) return false;
        c = input[offset++];
        return true;
    }
    void close() override { closed = true; }
};

static std::string littleHex(uint64_t value, size_t bytes) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (size_t i = 0; i < bytes; ++i) {
        unsigned b = static_cast<unsigned>((value >> (i * 8)) & 0xff);
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 15]);
    }
    return out;
}

static void testStopMessages(){
    using namespace exdi;
    CHECK(!needsInterrupt(StopNotice::Manual) && !needsInterrupt(StopNotice::BugCheck));
    CHECK(!needsInterrupt(StopNotice::None) && needsInterrupt(StopNotice::Kernel));
    CHECK(needsInterrupt(StopNotice::Assert) && needsInterrupt(StopNotice::InlineAssert));
    const std::string manual=manualBreakBanner;
    CHECK(manual.size()<1200 && manual.find("THIS IS NOT A BUG OR A SYSTEM CRASH")!=std::string::npos);
    CHECK(manual.find("CTRL+BREAK")!=std::string::npos && manual.find("type g")!=std::string::npos);
    const uint32_t words[]={0x7e,0xc0000005,0x80401234,0,1};
    CHECK(bugCheckBanner(words)=="\n*** Fatal System Error: 0x0000007E\n"
          "                       (0xC0000005, 0x80401234, 0x00000000, 0x00000001)");
    const uint64_t args[]={0xfffff80218600000ULL,0,1,2};
    CHECK(bugCheckBanner(1,args,true).find("0xFFFFF80218600000")!=std::string::npos);
}

static void testInlineAssertion(){
    using Frame=exdi::AssertionFrame;
    using Bytes=Frame::Bytes;
    for(bool wide:{false,true}){
        // Recreate the ROSBE driver's return PC, with synthetic gate and
        // stack fields. Check long-mode stack alignment and high bits too.
        const uint64_t high=wide?0xfffff80500000000ULL:0;
        const auto idt=high+0x80b94000,handler=high+0x8344af8f;
        const auto stack=high+0x807cd8b0,site=high+0x8f483946;
        const unsigned n=wide?16:8;
        const auto oldSp=wide?stack+56:stack+12;
        Bytes gate(n),frame(wide?40:12),opcode={0xcd,0x2c};
        auto put=[](Bytes& b,unsigned at,uint64_t value,unsigned size){
            for(unsigned i=0;i<size;++i)b.at(at+i)=static_cast<uint8_t>(value>>(8*i));
        };
        put(gate,0,handler,2);put(gate,2,wide?16:8,2);
        put(gate,5,0xee,1);put(gate,6,handler>>16,2);
        if(wide)put(gate,8,handler>>32,4);
        auto read=[&](uint64_t addr,uint32_t bytes,Bytes& b){
            if(addr==idt+0x2c*n)b=gate;
            else if(addr==stack)b=frame;
            else if(addr==site)b=opcode;
            else return false;
            return bytes==b.size();
        };
        CHECK(Frame::gate(wide,idt,256*n-1,read)==handler);
        CHECK(!Frame::gate(wide,idt,0x2d*n-2,read));
        CHECK(!Frame::gate(wide,UINT64_MAX,0xfff,read));
        gate[5]=0x6e;CHECK(!Frame::gate(wide,idt,0xfff,read));
        gate[5]=0xef;CHECK(Frame::gate(wide,idt,0xfff,read)==handler);
        gate[2]|=3;CHECK(!Frame::gate(wide,idt,0xfff,read));
        put(frame,0,site+2,n/2);put(frame,n/2,wide?16:8,2);put(frame,n,0x246,4);
        if(wide){put(frame,24,oldSp,8);put(frame,32,0x18,2);}
        const auto ip=wide?"rip":"eip",sp=wide?"rsp":"esp",bp=wide?"rbp":"ebp";
        rsp::Registers live={{sp,stack},{ip,handler},{bp,oldSp+32},{"ss",wide?0x18u:0x10u}};
        auto recover=[&](){return Frame::recover(wide,live,read);};
        auto saved=recover();
        CHECK(saved.pc==site && saved.sp==oldSp && saved.flags==0x246);
        auto view=live;
        saved.apply(wide,view);
        CHECK(view.at(ip)==site && view.at(sp)==oldSp && view.at(bp)==live.at(bp));
        CHECK(view.at("eflags")==0x246 && view.at("rflags")==0x246);
        CHECK(live.at(ip)==handler && live.at(sp)==stack);
        const char* keys[]={ip,sp};
        uint64_t echo[]={site,oldSp};
        CHECK(Frame::unchanged(view,keys,echo,2));
        echo[1]=stack;
        CHECK(!Frame::unchanged(view,keys,echo,2));
        opcode[1]=0x2d;CHECK(!recover().pc);opcode[1]=0x2c;
        frame[n/2]|=3;CHECK(!recover().pc);frame[n/2]&=0xfc;
        frame[n]=0;CHECK(!recover().pc);frame[n]=0x46;
        if(wide){put(frame,24,0x1234,8);CHECK(!recover().pc);put(frame,24,oldSp,8);}
        frame.pop_back();CHECK(!recover().pc);
        live.erase(sp);CHECK(!recover().pc);
    }
}

static void testKernelStops(){
    using K=exdi::KernelStops;
    using Bytes=K::Bytes;
    for(bool wide:{false,true}){
        const uint64_t base=wide?0xfffff80180000000ULL:0x83451000u;
        Bytes image(0x5000);
        auto put=[&](size_t off,uint64_t value,unsigned n=4){
            for(unsigned i=0;i<n;++i)image.at(off+i)=static_cast<uint8_t>(value>>(8*i));
        };
        auto str=[&](size_t off,const char* s){std::memcpy(image.data()+off,s,std::strlen(s)+1);};
        auto read=[&](uint64_t addr,uint32_t n,Bytes& out){
            if(addr<base || addr-base>image.size() || n>image.size()-(addr-base))return false;
            const auto k=static_cast<size_t>(addr-base);
            out.assign(image.data()+k,image.data()+k+n);
            return true;
        };
        constexpr unsigned pe=0x100;
        const unsigned opt=wide?240:224,section=pe+24+opt,dir=pe+(wide?136:120);
        put(0,0x5a4d,2);put(60,pe);put(pe,0x4550);put(pe+4,wide?0x8664:0x14c,2);
        put(pe+6,1,2);put(pe+20,opt,2);put(pe+24,wide?0x20b:0x10b,2);
        put(pe+80,image.size());put(dir-4,16);put(dir,0x1000);put(dir+4,0x500);
        put(section+8,0x1000);put(section+12,0x2000);put(section+36,0x60000020);
        put(0x1014,3);put(0x1018,3);put(0x101c,0x1100);put(0x1020,0x1120);put(0x1024,0x1140);
        for(unsigned i=0;i<3;++i){
            put(0x1100+4*i,0x2000+16*i);
            put(0x1120+4*i,0x1200+32*i);put(0x1140+2*i,(i+1)%3,2);
            str(0x1200+32*i,K::names[(i+1)%3]);
        }
        K k;
        CHECK(!k.discover(base,!wide,read));
        put(0x1018,UINT32_MAX);CHECK(!k.discover(base,wide,read));put(0x1018,3);
        put(section+36,0x40000040);CHECK(!k.discover(base,wide,read));put(section+36,0x60000020);
        put(0x1100,0x1234);CHECK(k.discover(base,wide,read) && !k.sites[0].pc);
        put(0x1100,0x2000);CHECK(k.discover(base,wide,read));
        struct Stub {
            std::string stop,reject;
            std::vector<std::string> sent;
            const std::string& lastStopNotification()const{return stop;}
            bool request(const std::string& cmd,std::string& result){
                sent.push_back(cmd);result=cmd==reject?"E01":"OK";return true;
            }
        } stub;
        CHECK(k.change(stub,true) && k.active() && stub.sent.size()==3);
        for(unsigned i=0;i<3;++i){
            const auto pc=base+0x2000+16*i;
            CHECK(k.hit(pc)==static_cast<int>(i) && k.hit(pc+1)==-1);
            CHECK(stub.sent[i]=="Z1,"+rsp::hex(pc)+",1");
        }
        stub.reject="z1,"+rsp::hex(base+0x2000)+",1";
        CHECK(!k.change(stub,false) && k.active() && k.hit(base+0x2000)==0);
        stub.reject.clear(); CHECK(k.change(stub,false) && !k.active());
        CHECK(k.change(stub,true,base+0x2000) && k.hit(base+0x2000)<0);
        CHECK(k.change(stub,false));
        stub.reject="Z1,"+rsp::hex(base+0x2010)+",1";
        CHECK(!k.change(stub,true) && k.hit(base+0x2010)<0 && k.hit(base+0x2000)==0);
        CHECK(k.change(stub,false));
        k.sites[K::assertion].pc=base+0x2100;
        stub.reject.clear();stub.sent.clear();
        CHECK(k.change(stub,true) && stub.sent.size()==4);
        CHECK(stub.sent.front()=="Z1,"+rsp::hex(base+0x2100)+",1");
        CHECK(k.hit(base+0x2100)==K::assertion);
        CHECK(k.change(stub,false) && !k.active());
        CHECK(k.change(stub,true,base+0x2100) && k.hit(base+0x2100)<0);
        CHECK(k.change(stub,false));
        stub.stop="S02";CHECK(!k.change(stub,true) && !k.active());
        str(0x3200,"Extent != NULL %s");str(0x3400,"udfs\\cow.c");
        put(0x3000,base+0x2600,wide?8:4);
        rsp::Registers regs;
        if(wide){
            regs={{"rsp",base+0x3000},{"rcx",base+0x3200},{"rdx",base+0x3400},{"r8",425}};
        }else{
            regs={{"esp",base+0x3000}};
            put(0x3004,base+0x3200);put(0x3008,base+0x3400);put(0x300c,425);
        }
        auto message=K::describe(0,wide,regs,read);
        CHECK(message.find("Extent != NULL %s")!=std::string::npos);
        CHECK(message.find("udfs\\cow.c  Line: 425")!=std::string::npos);
        CHECK(message.find("caller=0x"+rsp::hex(base+0x2600))!=std::string::npos);
        CHECK(K::describe(1,wide,regs,read).find("nt!DbgBreakPoint ")!=std::string::npos);
        CHECK(K::describe(2,wide,regs,read).find("nt!DbgBreakPointWithStatus ")!=std::string::npos);
        CHECK(K::describe(0,wide,{},read).find("<unavailable>")!=std::string::npos);
    }
}

static void testPrintInterrupt(){
    // ROSBE trace: return to the unexecuted ntdll push via vector A2.
    constexpr uint32_t pc=0x76e14dc6,handler=0x83544bc0,sp=0x80b95fec,idt=0x81234000;
    rsp::Registers before={{"eip",pc},{"esp",0x2bd8a4},{"cs",0x1b},{"ss",0x23},
        {"eflags",0x210206},{"eax",1},{"ebx",2},{"ecx",3},{"edx",4},{"esi",5},{"edi",6},{"ebp",7}};
    auto after=before;
    after["eip"]=handler; after["esp"]=sp; after["cs"]=8; after["ss"]=16;
    after["eflags"]=0x200006;
    std::vector<uint8_t> frame={0xc6,0x4d,0xe1,0x76,0x1b,0,0,0,6,2,0x21,0,
                                0xa4,0xd8,0x2b,0,0x23,0,0,0};
    std::vector<uint8_t> code={0x68,0xa2,0,0,0},gate={0xc0,0x4b,8,0,0,0x8e,0x54,0x83};
    auto read=[&](uint32_t address,uint32_t n,std::vector<uint8_t>& out){
        if(address==sp)out=frame;
        else if(address==handler)out=code;
        else if(address==idt+8*0xa2)out=gate;
        else return false;
        return out.size()<=n;
    };
    bool available=true;
    uint32_t limit=0x7ff;
    auto idtr=[&](uint32_t& base,uint32_t& bound){base=idt; bound=limit; return available;};
    auto recover=[&](const std::string& stop="T05thread:01;"){
        return exdi::UserPrint::interruptedStep(pc,before,stop,after,read,idtr);
    };
    CHECK(recover());
    for(auto stop:{"S02","T05","T05thread:02;","T05thread:01;swbreak:;","T05thread:01;watch:1;"})
        CHECK(!recover(stop));
    for(auto& reg:after){reg.second^=1; CHECK(!recover()); reg.second^=1;}
    for(auto bytes:{&frame,&gate,&code}){
        for(auto& b:*bytes){b^=1; CHECK(!recover()); b^=1;}
        auto last=bytes->back(); bytes->pop_back(); CHECK(!recover()); bytes->push_back(last);
    }
    available=false; CHECK(!recover()); available=true;
    limit=0x50f; CHECK(!recover()); limit=0x7ff;
    code[0]=0xcc; CHECK(!recover()); code[0]=0x68;
    before["eflags"]^=0x10000; frame[10]^=1; CHECK(!recover());
    before["eflags"]^=0x10000; frame[10]^=1;
    after.erase("esp"); CHECK(!recover());
}

static void testAmd64Print(){
    constexpr uint64_t nt=0xfffff80766600000ULL,list=nt+4096,kdbg=nt+8192,
        write=nt+12288,wraps=write+8,base=write+16,size=write+24,
        buf=0xffffa351be008000ULL,other=buf+0x100000000ULL;
    std::map<uint64_t,uint8_t> mem;
    auto put=[&](uint64_t a,uint64_t value,unsigned n=8){
        for(unsigned i=0;i<n;++i)mem[a+i]=static_cast<uint8_t>(value>>(8*i));
    };
    bool torn=false;
    auto read=[&](uint64_t a,void* dest,uint32_t n){
        for(uint32_t i=0;i<n;++i){
            if(!mem.count(a+i))return false;
            static_cast<uint8_t*>(dest)[i]=mem.at(a+i);
        }
        if(torn && a==other)put(base,buf);
        return true;
    };
    for(unsigned i=0;i<728;++i)mem[kdbg+i]=0;
    put(list,kdbg); put(kdbg+16,0x4742444b,4); put(kdbg+20,832,4); put(kdbg+24,nt);
    put(kdbg+496,write); put(kdbg+504,wraps); put(kdbg+712,base); put(kdbg+720,size);
    put(base,buf); put(size,8,4); put(write,buf+3); put(wraps,0,4);
    for(unsigned i=0;i<8;++i)mem[buf+i]="abcDEFGH"[i];
    exdi::Amd64Print ring;
    exdi::PrintCursor cursor;
    std::string data;
    bool lost=false;
    auto poll=[&](){return ring.poll(read,cursor,data,lost);};
    CHECK(!ring.discover(list,nt+1,read));
    CHECK(ring.discover(list,nt,read));
    CHECK(poll() && data=="abc" && !lost);
    CHECK(poll() && data.empty());
    mem[buf]='I'; mem[buf+1]='J'; put(write,buf+2); put(wraps,1,4);
    CHECK(poll() && data=="DEFGHIJ" && !lost);
    put(base,other); put(write,other+2); put(wraps,0,4);
    mem[other]='K'; mem[other+1]='L';
    torn=true;
    CHECK(!poll() && cursor.wraps==1 && ring.buffer==buf);
    torn=false; put(base,other);
    CHECK(poll() && data=="KL" && !lost);
    put(write,buf+2);
    CHECK(!poll());
    put(kdbg+20,512,4); put(kdbg+480,buf); put(kdbg+488,buf+8);
    CHECK(ring.discover(list,nt,read) && poll() && data=="IJ");
}

static void testKd64(){
    using namespace kd64;
    constexpr uint64_t base=0xfffff80001234000ull,pc=base+0x5678;
    Snapshot state;
    Fake stream;
    rsp::Client client(stream);
    std::string g;
    for(unsigned i=0;i<16;++i)g+=littleHex(base+i,8);
    g+=littleHex(pc,8)+littleHex(0x202,4)+littleHex(0x10,4);
    for(int i=0;i<5;++i)g+=littleHex(0x18,4);
    stream.input="+"+rsp::frame(g);
    rsp::Registers regs;
    CHECK(client.stoppedRegisters({},true,true,regs)==rsp::Client::StopRead::Bulk);
    CONTEXT_X86_64 c{};
    c.RegGroupSelection.fControlRegs=1;
    c.RegGroupSelection.fIntegerRegs=1;
    c.RegGroupSelection.fSegmentRegs=1;
    CHECK(exdi::readCore(c,regs));
    CHECK(c.Rip==pc && c.Rsp==base+7 && c.R15==base+15 && c.ModeFlags==6);
    // Win7 SP1 x64: dbgeng previously narrowed this address to 0010:80e2.
    constexpr uint64_t kernelRip=0xfffff800028e80e2ULL;
    CHECK(exdi::narrowedKernelRip(kernelRip,0x80e2));
    CHECK(exdi::narrowedKernelRip(kernelRip,0x028e80e2));
    CHECK(!exdi::narrowedKernelRip(kernelRip,kernelRip+1));
    CHECK(!exdi::narrowedKernelRip(0x80e2,0x80e2));
    regs["rip"]=kernelRip;
    exdi::readDescriptors(c,regs,true);
    CHECK(c.DescriptorCs.SegFlags==0xa09b && c.ModeFlags==6);
    CHECK(!c.RegGroupSelection.fSegmentDescriptors);
    for(std::string name:{"cs","ss","ds","es","fs","gs","ldtr","tr","gdtr","idtr"}){
        regs[name+"_base"]=name=="gs"?base:0;
        regs[name+"_lim"]=0xffffffff;
        regs[name+"_attr"]=name=="cs"?0xa09b:0xc093;
    }
    regs["gdtr_base"]=base+0x1000;
    regs["ldtr"]=0;
    regs["tr"]=0x40;
    CHECK(exdi::readCore(c,regs));
    exdi::readDescriptors(c,regs,true);
    CHECK(c.RegGroupSelection.fSegmentDescriptors && c.DescriptorGs.SegBase==base);
    CHECK(c.GDTBase==base+0x1000 && c.Rip==kernelRip);
    CHECK(((c.DescriptorCs.SegFlags>>4)&0x300)==0x200);
    auto echo=c;
    CHECK(exdi::sameDescriptors(c,echo));
    echo.DescriptorCs.SegFlags=0;
    CHECK(!exdi::sameDescriptors(c,echo));
    regs.erase("cs_attr");
    c.Rip=pc;
    c.Rax=UINT64_MAX;
    rsp::Registers changed;
    CHECK(exdi::visitCore(c,[&](const char* key,uint64_t value){
        changed[key]=value;
        return true;
    }));
    CHECK(changed.size()==24 && changed.at("rax")==UINT64_MAX && changed.at("rip")==pc);
    regs.erase("rip");
    CHECK(!exdi::readCore(c,regs));
    c.RegGroupSelection.fControlRegs=0;
    regs["cs"]=0x23;
    CHECK(exdi::readCore(c,regs) && c.ModeFlags==5);
    regs["cs_attr"]=0xfb; // Access byte alone lacks the D/L bits.
    exdi::readDescriptors(c,regs,true);
    CHECK(c.DescriptorCs.SegFlags==0xc0fb && c.ModeFlags==5);
    regs["cs"]=0x33;
    regs["cs_attr"]=0xa0fb;
    exdi::readDescriptors(c,regs,true);
    CHECK(c.DescriptorCs.SegFlags==0xa0fb && c.ModeFlags==6);
    uint64_t va=0;
    CHECK(exdi::guestRange(true,pc,8,va) && va==pc);
    CHECK(exdi::guestRange(true,0x7fff00123456ULL,4,va) && va==0x7fff00123456ULL);
    CHECK(!exdi::guestRange(true,UINT64_MAX,2,va));
    CHECK(!exdi::guestRange(true,0x7fffffffffffULL,2,va));
    CHECK(!exdi::guestRange(false,pc,8,va));
    CHECK(exdi::guestRange(false,0xffffffff80600000ULL,8,va) && va==0x80600000);
    stream.input+="+"+rsp::frame("90cc");
    Bytes memory;
    CHECK(client.read(pc,2,memory) && stream.output.find("mfffff80001239678,2")!=std::string::npos);
    stream.input+="+"+rsp::frame("OK");
    size_t done=0;
    CHECK(client.writeWithByteFallback(pc,memory.data(),memory.size(),done,false));
    CHECK(done==2 && stream.output.find("Mfffff80001239678,2:90cc")!=std::string::npos);
    auto put=[](Bytes& b,size_t offset,uint64_t value,size_t width=4){
        for(size_t i=0;i<width;++i)b.at(offset+i)=uint8_t(value>>(8*i));
    };
    Bytes pcr(0x110),version(40),thread(8);
    put(pcr,0x18,base,8);
    put(pcr,0x20,base+0x180,8);
    put(pcr,0x108,base+0x4000,8);
    put(thread,0,base+0x9000,8);
    put(version,6,6,2);
    put(version,8,0x8664,2);
    for(unsigned i=16;i<40;i+=8)put(version,i,base+i*4096,8);
    auto read=[&](uint64_t addr,size_t n,Bytes& data){
        if(addr==base)data=pcr;
        else if(addr==base+0x4000)data=version;
        else if(addr==base+0x188)data=thread;
        else return client.read(addr,n,data);
        return data.size()==n;
    };
    CHECK(state.discover(base,read));
    Bytes gate(16),image(4096);
    put(gate,0,base+4096,2);
    put(gate,5,0x8e,1);
    put(gate,6,(base+4096)>>16,2);
    put(gate,8,base>>32);
    put(image,0,0x5a4d,2);
    put(image,60,0x80);
    put(image,0x80,0x4550);
    put(image,0x84,0x8664,2);
    put(image,0x86,1,2);
    put(image,0x94,0xf0,2);
    put(image,0x98,0x20b,2);
    put(image,0xd0,0x10000);
    put(image,0x188,0x7461642e);
    put(image,0x18c,0x61,2);
    put(image,0x190,40);
    put(image,0x194,0x4000);
    auto scan=[&](uint64_t addr,size_t n,Bytes& data){
        if(addr==base+0x8000)data=gate;
        else if(addr==base)data=Bytes(image.begin(),image.begin()+n);
        else if(addr==base+0x4000){data=version;put(data,16,base,8);}
        else return false;
        return data.size()==n;
    };
    CHECK(locateVersion(base+0x8000,scan)==base+0x4000);
    put(image,60,0xffffffff);
    CHECK(locateVersion(base+0x8000,scan)==0);
    put(image,60,0x80);
    // Windows 11: an interrupt handler several MiB into a large-page image.
    // Keep the record across a page boundary to verify the carried bytes.
    constexpr uint64_t aligned=0xfffff80218600000ULL;
    const uint64_t handler=aligned+0x8229fc;
    put(gate,0,handler,2);
    put(gate,6,handler>>16,2);
    put(gate,8,handler>>32);
    put(image,0xd0,0x1000000);
    put(image,0x190,8192);
    Bytes section(8192);
    auto record=version;
    put(record,16,aligned,8);
    std::copy(record.begin(),record.end(),section.begin()+4080);
    unsigned calls=0;
    auto large=[&](uint64_t addr,size_t n,Bytes& data){
        ++calls;
        if(addr==aligned+0x8000)data=gate;
        else if(addr==aligned)data.assign(image.begin(),image.begin()+n);
        else if((addr==aligned+0x4000 || addr==aligned+0x5000) && n==4096){
            const auto from=section.begin()+(addr-aligned-0x4000);
            data.assign(from,from+n);
        }else return false;
        return data.size()==n;
    };
    CHECK(locateVersion(aligned+0x8000,large)==aligned+0x4000+4080);
    CHECK(calls==9);

    for(int mode=0;mode<3;++mode){
        Fake wire;
        rsp::Client probe(wire);
        std::string features,stop;
        wire.input="+"+rsp::frame(mode==2?"PacketSize=400":"qXfer:features:read+")+
                   "+"+rsp::frame("T05thread:01;");
        CHECK(probe.initialize(features,stop,"amd64"));
        if(mode==1)wire.input+="+"+rsp::frame("E1F");
        const int parts=mode?8:1;
        for(int part=0;part<parts;++part)
            wire.input+="+"+rsp::frame(std::string(8192/parts,'a'));
        Bytes received;
        CHECK(probe.readDiscovery(aligned,4096,received));
        CHECK(received==Bytes(4096,0xaa));
        CHECK((wire.output.find("mfffff80218600000,1000")!=std::string::npos)==(mode!=2));
        CHECK((wire.output.find("mfffff80218600000,200")!=std::string::npos)==(mode!=0));
    }
    put(version,8,0x14c,2);
    CHECK(!state.discover(base,read));
    CHECK(!state.discover(0xffdff000,read));
    CHECK(state.versionAddress==base+0x4000);
    using namespace autolaunch;
    rsp::MonitorRegisters cpu={{"cs","10"},{"cr0","80050033"},{"cs_attr","a09b"},
                               {"gdtr_base","fffff80012345000"},{"efer","d01"}};
    Readiness readiness;
    CHECK(inspectCpu(cpu)==CpuState::Ready64);
    CHECK(!readiness.sample(1234,CpuState::Ready));
    CHECK(!readiness.sample(1234,inspectCpu(cpu)));
    cpu["cs"]="33";
    CHECK(readiness.sample(1234,inspectCpu(cpu)));
    cpu["cs"]="23";
    cpu["cs_attr"]="c0fb";
    CHECK(inspectCpu(cpu)==CpuState::Ready64);
    cpu["efer"]="0";
    CHECK(inspectCpu(cpu)==CpuState::Booting);
    cpu.erase("efer");
    cpu["gdtr_base"]="83000000";
    CHECK(inspectCpu(cpu)==CpuState::Booting);
}

int main() {
    try {
        testStopMessages();
        testInlineAssertion();
        testKernelStops();
        testPrintInterrupt();
        testAmd64Print();
        testKd64();
        {
            Fake stream;
            rsp::Client client(stream);
            rsp::PrintTiming stats;
            stream.input="-+"+rsp::frame("0102")+"+"+rsp::frame("T05thread:01;")+
                         rsp::frame("aa")+"++"+rsp::frame("bb");
            std::string reply;
            std::vector<uint8_t> data;
            {
                rsp::Client::MeasurePrint scope(client,&stats);
                CHECK(client.request("g",reply) && reply=="0102");
                CHECK(client.readPrint(0x1234,1,data) && data[0]==0xaa);
                CHECK(client.lastStopNotification()=="T05thread:01;");
                client.clearStopNotification();
                CHECK(client.resume("c"));
            }
            CHECK(client.readPrint(0x1235,1,data) && data[0]==0xbb);
            CHECK(stats.regsAck.count==1 && stats.regsReply.count==1);
            CHECK(stats.memAck.count==1 && stats.memReply.count==1 && stats.continueAck.count==1);
            CHECK(stream.output==rsp::frame("g")+rsp::frame("g")+"+"+rsp::frame("m1234,1")+
                  "++"+rsp::frame("c")+rsp::frame("m1235,1")+"+");
        }
        {
            exdi::PrintFields fields{0x806017e8,0x806127a4,0x806017ec,0x806017f0,{}};
            unsigned reads=0;
            auto read=[&](uint32_t a,void* dest,uint32_t n){
                ++reads;
                uint32_t values[]={0x806127c0,0x806127c0,0x8000,0};
                if(a==fields.write && n==12)std::memcpy(dest,values,n);
                else if(a==fields.wraps && n==4)std::memcpy(dest,values+3,n);
                else return false;
                return true;
            };
            exdi::PrintCursor cursor;
            CHECK(fields.sample(read,cursor) && reads==2 && cursor.write==cursor.base &&
                  cursor.base==0x806127c0 && cursor.size==0x8000 && !cursor.wraps);
        }
        {
            // ReactOS x86 trace at KiDebugService and after sub esp,68h.
            exdi::LegacyResume resume;
            const uint32_t site=0x80403c2f;
            rsp::Registers before={{"eip",site},{"eflags",0x210046},{"esp",0xafa8848c}};
            rsp::Registers after={{"eip",site+3},{"eflags",0x200086},{"esp",0xafa88424}};
            CHECK(!resume.keep(site,before));
            resume.observe(site,before,after,false);
            CHECK(resume.keep(site,before) && !resume.verified);
            resume.observe(site,before,after,true);
            CHECK(resume.verified && resume.keep(site,before));
            CHECK(!resume.keep(site+1,before) && !resume.keep(site,after));
            auto single=before;single["eflags"]|=0x100;
            CHECK(!resume.keep(site,single));
            resume.previous=before;
            CHECK(!resume.keep(site,before) && !resume.verified && resume.repeats==1);
            for(unsigned i=0;i<100;++i){
                resume.observe(site,before,after,false);
                CHECK(!resume.keep(site,before) && !resume.verified);
            }
            auto changed=before;
            changed["ecx"]=0x80408000;
            CHECK(resume.keep(site,changed) && !resume.verified);
            resume.observe(site,changed,after,true);
            CHECK(resume.verified && resume.keep(site,changed));
            resume.previous=changed;
            CHECK(!resume.keep(site,changed) && resume.repeats==2);
            resume.disabled=true; // actual armed-step retrap is permanent
            resume.observe(site,changed,after,false);
            CHECK(!resume.keep(site,before) && !resume.verified);
        }
        {
            using L=exdi::LegacyPrint;
            CHECK(L::supported(2600,5,1) && L::supported(3790,5,2));
            CHECK(L::supported(0,5,1) && L::supported(0,5,2));
            CHECK(!L::supported(7601,5,2) && !L::supported(0,6,1) && !L::supported(2600,5,2));
            uint32_t pcr=0xffdff000,idt=0x80a93000,pc=0x80412340,sp=0x80505000;
            uint16_t gate[]={0x2340,8,0xee00,0x8041};
            unsigned char code[]={0x83,0xec,0x68,0x89,0x6c,0x24};
            auto locate=[&](uint32_t a,void* dest,uint32_t n){
                if(a==pcr+0x1c && n==4)std::memcpy(dest,&pcr,n);
                else if(a==pcr+0x38 && n==4)std::memcpy(dest,&idt,n);
                else if(a==idt+0x168 && n==8)std::memcpy(dest,gate,n);
                else if(a==pc && n==6)std::memcpy(dest,code,n);
                else return false;
                return true;
            };
            L trap;
            CHECK(trap.locate(locate,pcr) && trap.site==pc);
            unsigned descriptorReads=0;
            auto packed=[&](uint32_t a,void* dest,uint32_t n){
                ++descriptorReads;
                if(a!=pcr+0x1c || n!=32)return locate(a,dest,n);
                uint32_t words[8]={pcr,0,0,0,0,0,0,idt};
                std::memcpy(dest,words,n);
                return true;
            };
            CHECK(trap.locate(packed,pcr) && trap.site==pc && descriptorReads==3);
            for(bool user:{true,false}){
                const uint32_t ip=user?0x7c801234:0x80440123;
                const uint32_t text=user?0x123450:0x80505200;
                uint32_t frame[]={ip,user?0x1bu:8u,0x202};
                bool bad=false;
                auto read=[&](uint32_t a,uint32_t n,std::vector<uint8_t>& out){
                    out.resize(n);
                    if(a==sp && n==12)std::memcpy(out.data(),frame,n);
                    else if(a==pc && n==6)std::memcpy(out.data(),code,n);
                    else if(a==ip-2 && n==3)out={0xcd,0x2d,static_cast<uint8_t>(bad?0:0xcc)};
                    else if(a==text && n==4)out={'x','%','y',0};
                    else return false;
                    return true;
                };
                rsp::Registers regs={{"eip",pc},{"esp",sp},{"cs",8},{"eflags",2},
                                     {"eax",1},{"ecx",text},{"edx",4}};
                std::string line;
                CHECK(trap.decode(regs,read,line));
                CHECK(line=="x%y\n");
                if(!user){
                    unsigned reads=0;
                    regs["ecx"]=sp+64;
                    auto combined=[&](uint32_t a,uint32_t n,std::vector<uint8_t>& out){
                        ++reads;
                        if(a!=sp || n!=68)return read(a,n,out);
                        out.assign(n,0xcc);
                        std::memcpy(out.data(),frame,12);
                        std::memcpy(out.data()+64,"x%y",4);
                        return true;
                    };
                    CHECK(trap.decode(regs,combined,line) && reads==3 && line=="x%y\n");
                    L::CodeWindow window;
                    unsigned messages=0;
                    auto fresh=[&](uint32_t a,uint32_t n,std::vector<uint8_t>& out){
                        if(!combined(a,n,out))return false;
                        if(a==sp)out[64]=uint8_t('A'+(messages++%26));
                        return true;
                    };
                    reads=0;
                    for(unsigned i=0;i<64;++i){
                        CHECK(trap.decode(regs,fresh,line,nullptr,512,&window));
                        CHECK(line==std::string(1,char('A'+i%26))+"%y\n");
                    }
                    CHECK(reads==72 && messages==64);
                    CHECK(trap.decode(regs,combined,line,nullptr,512,&window));
                    CHECK(window.remaining==15);
                    frame[0]++;
                    CHECK(!trap.decode(regs,combined,line,nullptr,512,&window) && !window.remaining);
                    frame[0]--;
                    CHECK(trap.decode(regs,combined,line,nullptr,512,&window));
                    window.expires={};
                    bad=true;
                    CHECK(!trap.decode(regs,combined,line,nullptr,512,&window) && !window.remaining);
                    bad=false;
                    CHECK(trap.decode(regs,combined,line,nullptr,512,&window));
                    frame[2]|=0x100;
                    CHECK(!trap.decode(regs,combined,line,nullptr,512,&window) && !window.remaining);
                    frame[2]=0x202;
                    regs["ecx"]=text;
                }else{
                    L::CodeWindow window;
                    CHECK(trap.decode(regs,read,line,nullptr,512,&window) && !window.remaining);
                    bad=true;
                    CHECK(!trap.decode(regs,read,line,nullptr,512,&window));
                    bad=false;
                }
                bad=true;CHECK(!trap.decode(regs,read,line));bad=false;
                regs["edx"]=513;CHECK(!trap.decode(regs,read,line));
                regs["eax"]=3;CHECK(trap.decode(regs,read,line) && line.empty());
                regs["eax"]=0xdead;CHECK(!trap.decode(regs,read,line));
                regs["eax"]=1;regs["edx"]=4;frame[2]|=0x100;
                CHECK(!trap.decode(regs,read,line));
                CHECK(!trap.stepped(sp,regs));
                regs["eip"]=pc+3;regs["esp"]=sp-0x68;
                CHECK(trap.stepped(sp,regs));
            }
            code[0]=0x6a;code[1]=0;
            CHECK(trap.locate(locate,pcr) && trap.length==2 && trap.stackBytes==4);
            code[0]=0xcc;CHECK(!trap.locate(locate,pcr) && !trap.site);
            code[0]=0x55;gate[2]=0x0e00;CHECK(!trap.locate(locate,pcr));
            gate[2]=0xee00;gate[3]=0x8051;pc+=0x100000;
            CHECK(trap.locate(locate,pcr) && trap.site==pc);
        }
        {
            // Synthetic relocated x86 ntdll with the captured Win7 call path.
            std::vector<uint8_t> image(0x30000);
            auto put=[&](unsigned offset,uint32_t value){
                for(unsigned i=0;i<4;++i)image[offset+i]=uint8_t(value>>(8*i));
            };
            auto code=[&](unsigned offset,std::initializer_list<uint8_t> bytes){
                std::copy(bytes.begin(),bytes.end(),image.begin()+offset);
            };
            put(0,0x5a4d);put(60,128);
            put(128,0x4550);put(132,0x1014c);put(148,224);put(152,0x10b);
            put(208,0x30000);put(244,16);put(248,0x1000);put(252,0x1000);
            put(376+8,0x2e000);put(376+12,0x2000);put(376+36,0x60000020);
            put(0x100c,0x1100);put(0x1014,2);put(0x1018,2);
            put(0x101c,0x1200);put(0x1020,0x1210);put(0x1024,0x1220);
            std::memcpy(&image[0x1100],"NTDLL.dll",10);
            put(0x1204,0x3000);put(0x1210,0x1300);put(0x1214,0x1400);put(0x1220,1);
            std::memcpy(&image[0x1300],"DbgPrint",9);
            std::memcpy(&image[0x1400],"DbgPrintEx",11);
            code(0x3010,{0x6a,3,0x6a,0x65,0x68,0,0,0,0,0xe8});
            put(0x301a,0x5000-0x301e);code(0x301e,{0x5d,0xc3});
            code(0x5037,{0x83,0x7d,0x0c,0xff,0x0f,0x84});
            put(0x503d,0x18000-0x5041);
            constexpr unsigned record=0x18108;
            code(record,{0xc7,0x85,0x74,0xfd,0xff,0xff,6,0,1,0x40});
            code(record+67,{0x8d,0x85,0x74,0xfd,0xff,0xff,0x50,0xe8});
            put(record+75,0x4000u-(record+79));code(record+79,{0x89,0x75,0xfc});
            uint32_t base=0x77000000;
            bool paged=true;
            auto read=[&](uint32_t a,void* out,uint32_t n){
                const auto offset=a-base;
                if(offset>=image.size() || n>image.size()-offset || (paged && offset==0x18000))return false;
                std::memcpy(out,&image[offset],n);
                return true;
            };
            exdi::UserPrintDiscovery d;
            CHECK(d.identify(0x83400000,base+0x22000,100));
            CHECK(!d.resolve(read) && !d.unsupported && d.cold==base+0x18000);
            paged=false;
            CHECK(d.resolve(read)==base+record+73);
            CHECK(!d.identify(d.kernel,d.systemCall,101));
            CHECK(d.identify(d.kernel,d.systemCall,1) && !d.site);
            base=0x72ac0000;
            CHECK(d.identify(d.kernel,base+0x22000,20) && d.resolve(read)==base+record+73);
            CHECK(d.identify(0x83800000,d.systemCall,21));
            image[record+73]=0xcc;
            CHECK(!d.resolve(read) && d.unsupported);
            image[record+73]=0x50;
            CHECK(d.identify(d.kernel,d.systemCall,0));
            put(0x1204,0x1200);
            CHECK(!d.resolve(read));
            put(0x1204,0x3000);put(0x1018,0xffffffffu);
            CHECK(!d.resolve(read));
            put(0x1018,2);image[0x1100]='X';
            CHECK(!d.resolve(read));
        }
        {
            const std::string dump="Guest CPUM (VCPU 0) state: \n"
                "eax=00000001 ebx=00000020 ecx=80505040 edx=00000004 esi=00000000 edi=00000000\n"
                "eip=80412340 esp=80505000 ebp=80505100 iopl=0 nv up ei pl nz na pe nc\n"
                "cs=0008 ss=0010 ds=0023 es=0023 fs=0030 gs=0000                eflags=00010202\n";
            const uint32_t site=0x80412340;
            rsp::Registers regs,out,previous;
            using Cpu=exdi::PrintCpu;
            CHECK(Cpu::decode(dump,site,regs) && regs.size()==13 && regs.at("rflags")==0x10202);
            CHECK(!Cpu::decode(dump,site+1,out));
            CHECK(!Cpu::decode(dump+dump,site,out));
            CHECK(!Cpu::decode(dump.substr(0,dump.find("eflags")),site,out));
            auto other=dump;
            other[other.find("VCPU 0")+5]='1';
            CHECK(!Cpu::decode(other,site,out));
            other=dump;
            other.replace(other.find("00010202"),8,"00000202");
            Cpu::Issue issue{};
            CHECK(!Cpu::decode(other,site,out,&issue) && issue==Cpu::Issue::NoRf);
            CHECK(!Cpu::decode(dump,site+1,out,&issue) && issue==Cpu::Issue::Site);
            CHECK(!Cpu::decode("",site,out,&issue) && issue==Cpu::Issue::Format);
            other.replace(other.find("00000202"),8,"00010302");
            CHECK(!Cpu::decode(other,site,out,&issue) && issue==Cpu::Issue::Flags);
            other=dump;
            other.replace(other.find("80412340"),8,"77214dc6");
            other.replace(other.find("cs=0008"),7,"cs=001b");
            CHECK(Cpu::decode(other,0x77214dc6,out));
            unsigned calls=0;
            auto wire=[&](rsp::Registers& dest){++calls;dest=regs;return true;};
            Cpu recovery;
            for(unsigned i=0;i<2;++i){
                ++regs["ebx"];
                CHECK(recovery.selectSnapshot(regs,previous,wire,out));
            }
            for(unsigned i=0;i<18;++i){
                ++regs["ebx"];
                CHECK(recovery.selectSnapshot(regs,previous,wire,out));
            }
            CHECK(recovery.used==17 && recovery.sinceCheck==1);
            recovery.reject();
            CHECK(!recovery.disabled && !recovery.checks && !recovery.sinceCheck);
            unsigned prior=calls;
            for(unsigned i=0;i<3;++i){
                ++regs["ebx"];
                CHECK(recovery.selectSnapshot(regs,previous,wire,out));
            }
            CHECK(calls==prior+2 && !recovery.consecutive && recovery.used==18);
            recovery.reject(); recovery.reject();
            CHECK(!recovery.disabled);
            recovery.reject();
            CHECK(recovery.disabled && recovery.rejected==4);
            calls=0;
            Cpu state;
            CHECK(state.selectSnapshot(regs,previous,wire,out) && state.checks==1);
            CHECK(state.selectSnapshot(regs,previous,wire,out) && state.checks==1);
            ++regs["ebx"];
            CHECK(state.selectSnapshot(regs,previous,wire,out) && state.checks==2);
            for(unsigned i=0;i<16;i++){
                previous=out;
                ++regs["ebx"];
                CHECK(state.selectSnapshot(regs,previous,wire,out) && out==regs);
            }
            CHECK(calls==3 && state.used==16);
            ++regs["ebx"];
            CHECK(state.selectSnapshot(regs,previous,wire,out) && calls==4);
            previous=out;
            CHECK(state.selectSnapshot(regs,previous,wire,out) && calls==5);
            ++regs["esp"];
            CHECK(state.selectSnapshot(previous,previous,wire,out) && state.disabled && out==regs);
            CHECK(state.selectSnapshot(previous,previous,wire,out) && calls==7);
        }
        {
            using U=exdi::UserPrint;
            constexpr uint32_t pc=0x77314dc6,bp=0x123000;
            CHECK(U::trap("T05thread:01;") && !U::trap("T02") &&
                  !U::trap("T05thread:01;watch:1234;") && !U::trap("T05swbreak:;"));
            Fake wire;
            wire.input="+"+rsp::frame("OK")+"+"+rsp::frame("OK")+"+"+rsp::frame("E01");
            rsp::Client client(wire);
            U u;
            CHECK(u.set(client,pc) && u.site==pc);
            rsp::Registers r={{"eip",pc},{"eax",bp-0x28c},{"esp",bp-0x300},
                              {"ebp",bp},{"eflags",0x202},{"cs",0x1b}};
            std::vector<uint8_t> code={0x8d,0x85,0x74,0xfd,0xff,0xff,0x50,0xe8,
                0xdc,0x1d,0xfc,0xff,0x89,0x75,0xfc};
            std::vector<uint8_t> record(28),data={'x','%',0};
            auto put=[&](unsigned index,uint32_t value){
                for(unsigned i=0;i<4;++i)record[index+i]=uint8_t(value>>(8*i));
            };
            put(0,0x40010006);put(16,2);put(20,3);put(24,bp-0x21c);
            auto read=[&](uint32_t a,uint32_t n,std::vector<uint8_t>& out){
                if(a==pc-6)out=code;
                else if(a==bp-0x28c){
                    out=record;
                    if(n>=114 && n<=624){
                        out.resize(n,0xaa);
                        std::copy_n(data.begin(),(std::min)(data.size(),size_t(n-112)),out.begin()+112);
                    }
                }
                else if(a==bp-0x21c)out=data;
                else return false;
                return out.size()==n;
            };
            std::string line;
            CHECK(u.decode(r,read,line) && line=="x%\n");
            unsigned reads=0;
            auto counted=[&](uint32_t a,uint32_t n,std::vector<uint8_t>& out){
                ++reads;
                return read(a,n,out);
            };
            CHECK(u.decode(r,counted,line) && reads==2);
            reads=0;CHECK(u.decode(r,counted,line,128) && reads==2);
            reads=0;CHECK(u.decode(r,counted,line,112) && reads==3);
            // Keep labels supplied by the guest and avoid adding a second newline.
            const std::string tagged="[driver] 100%\r\n";
            data.assign(tagged.begin(),tagged.end());
            data.push_back(0);put(20,static_cast<uint32_t>(data.size()));
            CHECK(u.decode(r,read,line) && line==tagged);
            data.assign(145,'q');data.back()=0;put(20,145);reads=0;
            CHECK(u.decode(r,counted,line) && reads==2 && line==std::string(144,'q')+"\n");
            for(unsigned n:{400u,401u,512u}){
                data.assign(n,'q');data.back()=0;put(20,n);reads=0;
                CHECK(u.decode(r,counted,line) && reads==(n<=400?2u:3u));
                CHECK(line==std::string(n-1,'q')+"\n");
            }
            data={'x','%',0};put(20,3);
            record[0]=5;CHECK(!u.decode(r,read,line));record[0]=6;
            put(24,0x80123400);CHECK(!u.decode(r,read,line));put(24,bp-0x21c);
            put(20,513);CHECK(!u.decode(r,read,line));put(20,3);
            data.back()='z';CHECK(!u.decode(r,read,line));data.back()=0;
            r["cs"]=8;CHECK(!u.decode(r,read,line));r["cs"]=0x1b;
            code[6]=0xcc;CHECK(!u.decode(r,read,line));
            CHECK(!U::stepped(pc,bp-0x300,"T05",r));
            ++r["eip"];r["esp"]-=4;
            CHECK(U::stepped(pc,bp-0x300,"T05",r));
            CHECK(!U::stepped(pc,bp-0x300,"T02",r));
            CHECK(u.set(client,0) && !u.site && !u.set(client,pc) && !u.site);
            CHECK(wire.output==rsp::frame("Z1,77314dc6,1")+"+"+rsp::frame("z1,77314dc6,1")+
                  "+"+rsp::frame("Z1,77314dc6,1")+"+");
        }
        {
            // Replay the Z4/T05 sequence with different failures after the
            // stop. The original trace filled before the g response.
            using R=rsp::Client::StopRead;
            const std::vector<rsp::RegisterInfo> layout={{"eax",32,0},{"eip",32,8}};
            auto reply=[](const std::string& s){return "+"+rsp::frame(s);};
            const auto good=reply("01000000E4F45083");
            for(unsigned scenario=0;scenario<5;++scenario){
                Fake wire;
                wire.input=reply("OK")+"+"+rsp::frame("T05thread:01;");
                if(scenario==0)wire.input+=good;
                if(scenario==1)wire.input+=reply("E1F")+good;
                if(scenario==2)wire.input+=reply("FFFFFFFF")+reply("")+reply("E4F45083");
                if(scenario==3)wire.input+=reply("xxxxxxxx")+reply("OK")+reply("E01")+good;
                rsp::Client client(wire);
                exdi::DebugWatches watches;
                exdi::DebugContext dr;
                dr.address[0]=0x8355374c;dr.dr7=0xf0401;
                CHECK(watches.set(client,dr)==exdi::Watchpoints::Result::Ok);
                CHECK(client.resume("c"));
                std::string stop;
                CHECK(client.waitStop(stop) && watches.hit(stop,false));
                rsp::Registers fresh={{"eip",0x914cc5d6}};
                auto result=client.stoppedRegisters(layout,false,false,fresh);
                if(scenario==4){
                    CHECK(result==R::Disconnected && fresh.empty() && !client.ok());
                    continue;
                }
                if(scenario==3){
                    CHECK(result==R::Invalid && fresh.empty() && client.ok());
                    result=client.stoppedRegisters(layout,false,false,fresh);
                }
                CHECK(result==(scenario==2?R::Individual:scenario==1?R::Retried:R::Bulk));
                CHECK(fresh.at("eip")==0x8350f4e4 && (watches.get().dr6&1));
                CHECK((fresh.count("eax")!=0)==(scenario!=2));
                CHECK(wire.output.find(rsp::frame("Z4,8355374c,4"))==0);
                CHECK(wire.output.find(rsp::frame("c"))==wire.output.rfind(rsp::frame("c")));
                CHECK(wire.output.find(char(3))==std::string::npos);
            }
        }
        {
            using W=exdi::Watchpoints;
            using R=W::Result;
            Fake wire;
            rsp::Client client(wire);
            W active;
            const exdi::WatchSpec one{0x835c5b0d,1,false};
            const exdi::WatchSpec pair{0x835c5b0c,2,true};
            CHECK(active.available()==4 && !active.hit("T05thread:01;",false));
            CHECK(active.change(client,{1,2,false},true)==R::Invalid && wire.output.empty());
            wire.input="+"+rsp::frame("E22")+"+"+rsp::frame("OK");
            CHECK(active.change(client,one,true)==R::Rejected && !active.armed());
            CHECK(active.change(client,one,true)==R::Ok && active.available()==3);
            CHECK(active.change(client,one,true)==R::Duplicate);
            CHECK(wire.output==rsp::frame("Z2,835c5b0d,1")+"+"+rsp::frame("Z2,835c5b0d,1")+"+");
            CHECK(active.hit("T05thread:01;",false) && !active.hit("T05thread:01;",true));
            CHECK(active.hit("T05watch:835c5b0d;thread:01;",false));
            CHECK(!active.hit("T05watch:835c5b0c;",false));
            CHECK(!active.hit("T05swbreak:;",false) && !active.hit("S02",false));
            wire.input+="+"+rsp::frame("")+"+"+rsp::frame("OK");
            CHECK(active.change(client,one,false)==R::Rejected && active.armed());
            CHECK(active.change(client,one,false)==R::Ok && !active.armed());
            CHECK(wire.output.find(rsp::frame("z2,835c5b0d,1"))!=std::string::npos);
            for(unsigned i=0;i<8;++i)wire.input+="+"+rsp::frame("OK");
            CHECK(active.change(client,pair,true)==R::Ok);
            CHECK(active.hit("T05awatch:835c5b0d;",false));
            for(unsigned i=0;i<3;++i)CHECK(active.change(client,{0x1000+4*i,4,false},true)==R::Ok);
            CHECK(active.change(client,one,true)==R::Full && !active.available());
            active.clear(client);
            CHECK(!active.armed() && wire.output.find(rsp::frame("z4,835c5b0c,2"))!=std::string::npos);
        }
        {
            using R=exdi::Watchpoints::Result;
            exdi::DebugWatches watches;
            exdi::DebugContext dr;
            Fake wire;
            rsp::Client client(wire);
            auto reply=[&](const char* status){wire.input+="+"+rsp::frame(status);};
            dr.address[0]=0x835c5b0d;
            dr.dr7=0x10401;
            reply("OK");
            CHECK(watches.set(client,dr)==R::Ok);
            CHECK(wire.output==rsp::frame("Z2,835c5b0d,1")+"+");
            CHECK(watches.hit("T05thread:01;",false) && (watches.get().dr6&15)==1);
            CHECK(!watches.hit("T05thread:01;",true) && !(watches.get().dr6&15));
            CHECK(watches.hit("T05watch:835c5b0d;",true) && (watches.get().dr6&15)==1);
            CHECK(!watches.hit("T05swbreak:;",false) && !(watches.get().dr6&15));
            CHECK(watches.set(client,dr)==R::Ok && !(watches.get().dr6&15));
            const exdi::WatchSpec same{dr.address[0],1,false};
            CHECK(watches.change(client,same,true)==R::Ok && watches.available()==3);
            CHECK(watches.set(client,{})==R::Ok && watches.armed());
            CHECK(wire.output==rsp::frame("Z2,835c5b0d,1")+"+");
            reply("OK");
            CHECK(watches.change(client,same,false)==R::Ok && !watches.armed());
            CHECK(wire.output.find(rsp::frame("z2,835c5b0d,1"))!=std::string::npos);
            dr.dr7=0x50402;
            CHECK(watches.set(client,dr)==R::Invalid);
            dr.dr7=0x401;
            CHECK(watches.set(client,dr)==R::Invalid);
            dr.address[2]=0x80400004;dr.dr7=0x0f000420;
            reply("OK");
            CHECK(watches.set(client,dr)==R::Ok && watches.available()==3);
            CHECK(wire.output.find(rsp::frame("Z4,80400004,4"))!=std::string::npos);
            CHECK(watches.hit("T05awatch:80400005;",false) && (watches.get().dr6&15)==4);
            dr.address[2]+=4;
            reply("OK");reply("E22");reply("OK");
            CHECK(watches.set(client,dr)==R::Rejected && watches.get().address[2]==0x80400004);
            CHECK(watches.available()==3);
            dr.address[2]-=4;dr.dr7|=0x10001;
            reply("OK");
            CHECK(watches.set(client,dr)==R::Ok && watches.available()==2);
            CHECK(watches.hit("T05thread:01;",false) && !(watches.get().dr6&15));
            CHECK(watches.hit("T05watch:835c5b0d;",false) && (watches.get().dr6&15)==1);
            reply("OK");reply("OK");
            watches.clear(client);
            CHECK(!watches.armed() && watches.get().dr7==0x400);
        }
        {
            using namespace autolaunch;
            CHECK(matches(L"TCP",L"Gdb",L"1234",1234));
            CHECK(matches(L"tcp",L"GDB",L"65535",65535));
            CHECK(!matches(L"IPC",L"Gdb",L"1234",1234));
            CHECK(!matches(L"TCP",L"Kd",L"1234",1234));
            CHECK(!matches(L"TCP",L"Gdb",L"1234",1235));
            CHECK(!portNumber(L"") && !portNumber(L"65536") && !portNumber(L"12x"));
            const std::wstring params=options;
            CHECK(params.substr(0,5)==L"-kx \"" && params.back()==L'"');
            const auto target=params.substr(5,params.size()-6);
            const wchar_t* command[]={L"windbg.exe",L"-kx",target.c_str()};
            CHECK(exdi::isExdiLaunch(3,command));
            CHECK(target.find(L",Kd=Ioctl")!=std::wstring::npos);
            CHECK(sessionOptions(0)==params);
            exdi::LaunchInfo vm{};
            vm.route={77,51,1234};
            CHECK(debuggerOptions(1,vm)==L"-Q -T \"WinDbg - VM-51\" "+sessionOptions(1));
            vm.setName(L"\u03a9\" -c \"test\t\\");
            CHECK(debuggerOptions(1,vm)==L"-Q -T \"WinDbg - \u03a9' -c 'test \\\\\" "+sessionOptions(1));
            vm.setName(L"Windows Server 2003");
            exdi::LaunchInfo vm64{};
            vm64.route={78,52,6011};
            vm64.amd64=1;
            CHECK(debuggerOptions(2,vm64)==L"-Q -T \"WinDbg - VM-52\" "+sessionOptions(2));
            vm64.setName(L"Windows 7 x64 Ultimate");
            for(unsigned slot=1;slot<=exdi::sessionSlots;++slot){
                const auto guid=exdi::sessionClass(slot);
                CHECK(exdi::sessionSlot(guid.c_str())==static_cast<int>(slot));
                const auto arg=sessionOptions(slot);
                const auto provider=arg.substr(5,arg.size()-6);
                CHECK(debuggerOptions(slot,vm)==L"-Q -T \"WinDbg - Windows Server 2003\" "+arg);
                CHECK(debuggerOptions(slot,vm64)==L"-Q -T \"WinDbg - Windows 7 x64 Ultimate\" "+arg);
                for(auto title:{L"WinDbg - Windows Server 2003",L"WinDbg - Windows 7 x64 Ultimate"}){
                    const wchar_t* argv[]={L"windbg.exe",L"-Q",L"-T",title,L"-kx",provider.c_str()};
                    unsigned selected=0;
                    CHECK(exdi::isExdiLaunch(6,argv,false,&selected) && selected==slot);
                }
                CHECK(exdi::channelKey(slot,1234)==exdi::channelKey(slot,4567));
                CHECK(exdi::channelKey(slot,1234)>65535);
                CHECK(exdi::channelKey(slot,1234)!=exdi::channelKey(slot-1,1234));
            }
            CHECK(exdi::channelKey(0,1234)==1234);
            CHECK(exdi::sessionSlot(L"{7B5DCA3C-97FC-460D-8B27-425658444900}")==-1);
            CHECK(exdi::sessionSlot(L"{7B5DCA3C-97FC-460D-8B27-425658444917}")==-1);
            CHECK(exdi::sessionSlot(L"{7B5DCA3C-97FC-460D-8B27-425658444901}x")==-1);
            CHECK(exdi::sessionSlot(L"{7b5dca3c-97fc-460d-8b27-425658444901}")==1);
            exdi::LaunchInfo log{};
            log.route={77,51,1234};
            log.setName(L"Windows 7");
            CHECK(log.name()==L"Windows 7" && log.stem()==L"ExdiVBox-Windows 7-1234-77");
            CHECK(static_cast<const void*>(&log)==static_cast<const void*>(&log.route));
            const auto original=log.stem();
            log.route.birth++;
            CHECK(log.stem()!=original);
            log.route.birth--;
            log.route.port++;
            CHECK(log.stem()!=original);
            log.setName(L"Test: \\VM/\"<>|?*\n\u03b1");
            CHECK(log.stem().find_first_of(L":\\/\"<>|?*\n")==std::wstring::npos);
            CHECK(log.name().find(L"\u03b1")!=std::wstring::npos);
            log.setName(std::wstring(600,L'x'));
            CHECK(log.name().size()==511 && log.stem().size()<100);
            log.setName(L"");
            CHECK(log.name()==L"VM-51");
            const exdi::SessionRoute first{12,111,1234},second{13,222,1235};
            CHECK(first.matches(111,12) && second.matches(222,13));
            CHECK(!first.matches(222,13) && !second.matches(222,14));
            CHECK(!first.matches(111,0) && !second.matches(111,13));
            std::map<uint32_t,Boot> boots;
            Listener a,b;
            a.add(111,true,false,true);
            b.add(222,true,false,true);
            CHECK(boots[111].observe(a,12) && boots[222].observe(b,13));
            boots[111].handled=true;
            CHECK(!boots[111].observe(a,12) && boots[222].observe(b,13));
            boots[222].handled=true;
            CHECK(boots[111].observe(a,14) && !boots[222].observe(b,13));
            Shutdown firstExit,otherExit;
            CHECK(firstExit.poll(false,false,30000)==ExitAction::Watch);
            CHECK(firstExit.poll(true,false,31000)==ExitAction::RequestClose);
            CHECK(otherExit.poll(false,false,42000)==ExitAction::Watch);
            CHECK(firstExit.poll(true,false,40999)==ExitAction::RequestClose);
            CHECK(firstExit.poll(true,false,41000)==ExitAction::EndChild);
            CHECK(firstExit.poll(true,true,41100)==ExitAction::Release);
            CHECK(otherExit.poll(false,true,43000)==ExitAction::Release);
            Readiness gate;
            rsp::MonitorRegisters bootCpu={{"cs","2000"},{"eip","0839"},{"cr0","10"}};
            CHECK(inspectCpu(bootCpu)==CpuState::Booting);
            bootCpu["cr0"]="80010033"; // temporary boot-loader paging
            CHECK(inspectCpu(bootCpu)==CpuState::Booting);
            bootCpu["cs"]="08";
            bootCpu["fs"]="30";
            bootCpu["gdtr_base"]="7000";
            CHECK(inspectCpu(bootCpu)==CpuState::Booting);
            bootCpu["gdtr_base"]="83000000";
            bootCpu["cs_attr"]="009b";
            CHECK(inspectCpu(bootCpu)==CpuState::Booting);
            bootCpu["cs_attr"]="c09b";
            CHECK(inspectCpu(bootCpu)==CpuState::Ready);
            CHECK(!gate.sample(1234,inspectCpu(bootCpu)));
            CHECK(!gate.sample(1234,inspectCpu({})));
            CHECK(!gate.sample(1234,inspectCpu(bootCpu)));
            CHECK(!gate.sample(1235,inspectCpu(bootCpu)));
            bootCpu["cs"]="1b";
            bootCpu["fs"]="3b";
            CHECK(gate.sample(1235,inspectCpu(bootCpu)));
            bootCpu["cr0"]="1";
            CHECK(!gate.sample(1235,inspectCpu(bootCpu)));
            CHECK(!gate.sample(1235,CpuState::Unknown));
            Boot state;
            Listener port;
            port.add(100,true,false,false); // unrelated interface
            CHECK(!state.observe(port,1));
            port.add(123,true,false,true);
            CHECK(!state.observe(port,0)); // PID not available yet
            CHECK(state.observe(port,1) && port.ready());
            CHECK(state.observe(port,1)); // COM metadata arrived later
            state.handled=true;
            CHECK(!state.observe({},0) && !state.observe(port,1)); // debugger closed
            CHECK(state.observe(port,2)); // PID reused, new VM boot
            Listener busy;
            busy.add(123,false,true,true); // pre-existing GDB client
            CHECK(!busy.ready() && !state.observe(busy,2));
            CHECK(!state.observe(port,2));
            port.add(456,true,false,true);
            CHECK(!port.ready() && !state.observe(port,3));
        }
        {
            uint64_t decoded=0;
            CHECK(rsp::little("ffffffffffffffff",0,8,decoded) && decoded==UINT64_MAX);
            CHECK(!rsp::little("ffgg",0,2,decoded));
            rsp::Registers wrapped={{"eip",0},{"esp",0x10000}};
            CHECK(!exdi::UserPrint::stepped(UINT32_MAX,0x10004,"T05",wrapped));
            exdi::LegacyPrint nearEnd{UINT32_MAX-1,0,2,4};
            CHECK(!nearEnd.stepped(0x10004,wrapped));
            CHECK(rsp::hex(0)=="0" && rsp::hex(UINT64_MAX)=="ffffffffffffffff");
            constexpr uint32_t base=0x80520000,meta=base+0x1000;
            uint32_t pos=6;
            std::string ring(8,' ');
            auto read=[&](uint32_t a,void* dest,uint32_t n){
                if(a==meta && n==16){
                    uint32_t m[]={base+pos%8,pos/8,base,8};
                    std::memcpy(dest,m,16);
                    return true;
                }
                if(a<base || a-base>=8 || n>8-(a-base))return false;
                std::memcpy(dest,ring.data()+(a-base),n);
                return true;
            };
            auto append=[&](const std::string& msg){for(char c:msg)ring[pos++%8]=c;};
            exdi::PrintFields fields{meta,meta+4,meta+8,meta+12,{}};
            exdi::LegacyRingProbe probe;
            probe.begin(fields);
            CHECK(!probe.observe(read,"abc"));
            append("abc");
            CHECK(!probe.observe(read,"abc"));
            append("abc");
            CHECK(probe.observe(read,"now"));
            auto cursor=probe.before;
            exdi::PrintPoller poller;
            poller.fields=fields;
            std::string data;
            bool lost=false;
            append("now");
            CHECK(poller.poll(read,cursor,data,lost)==exdi::PrintPoller::Result::Publish);
            CHECK(!lost && data=="now");
            data.clear();
            CHECK(poller.poll(read,cursor,data,lost)==exdi::PrintPoller::Result::Idle);
            probe.begin(fields);
            CHECK(!probe.observe(read,"abc"));
            append("abc");
            CHECK(!probe.observe(read,"abc"));
            append("xyz");
            CHECK(!probe.observe(read,"abc"));
            CHECK(!probe.observe(read,"abc") && !probe.remaining);
            CHECK(probe.previous.empty());
            for(unsigned i=0;i<7;++i)CHECK(probe.quiet(read));
            CHECK(!probe.quiet(read));
            exdi::PrintCursor idle;
            CHECK(fields.sample(read,idle) && !probe.refresh(fields,idle));
            CHECK(!probe.remaining && probe.quiet(read));
            CHECK(!probe.quiet([](uint32_t,void*,uint32_t){return false;}));
            append("12345678"); // identical offset, different rollover count
            CHECK(!probe.quiet(read));
            CHECK(fields.sample(read,idle) && probe.refresh(fields,idle) && probe.remaining==4);
            CHECK(!probe.observe(read,"abc"));
            append("abc");
            CHECK(!probe.observe(read,"xyz"));
            append("xyz");
            CHECK(probe.observe(read,"done"));
            probe.begin(fields);
            CHECK(!probe.observe([](uint32_t,void*,uint32_t){return false;},"abc"));
            CHECK(!probe.remaining);
        }
#ifdef _WIN32
        {
            // Use a key outside the TCP port range to avoid live sessions.
            const unsigned key=0x80000000u | GetCurrentProcessId();
            exdi::PrintChannel server,proxy,watcher;
            CHECK(server.connect(key,true) && proxy.connect(key,false));
            std::string userLine;
            for(unsigned cycle=0;cycle<4;++cycle){
                std::string expected;
                for(unsigned i=0;i<32;++i){
                    auto line=std::to_string(32*cycle+i)+"\n";
                    CHECK(server.sendUser(line));
                    expected+=line;
                }
                CHECK(!server.sendUser("busy"));
                CHECK(proxy.waitForOutput(0)==WAIT_OBJECT_0 && proxy.waitForOutput(0)==WAIT_TIMEOUT);
                CHECK(proxy.receiveUser(userLine) && userLine==expected && !proxy.receiveUser(userLine));
            }
            CHECK(!server.sendUser(std::string(545,'x')));
            CHECK(!proxy.publishDebugger(GetCurrentProcessId()));
            CHECK(!proxy.directPrint());
            server.directPrint(true);CHECK(proxy.directPrint());
            server.directPrint(false);CHECK(!proxy.directPrint());
            CHECK(server.shareWith(watcher) && !watcher.debuggerPid());
            server.beginDiscovery();
            CHECK(proxy.publishDebugger(GetCurrentProcessId()));
            CHECK(!proxy.kernelBase());
            CHECK(!proxy.discoveryDeferred());
            server.deferDiscovery();
            CHECK(proxy.discoveryDeferred());
            server.publishKernel(0x80800000,0x82a01000);
            CHECK(!proxy.discoveryDeferred());
            CHECK(proxy.pcrBase()==0x82a01000);
            // After the kernel is published, a pending batch must not inherit
            // the slower wait used when only the crash monitor is active.
            CHECK(server.pollDelay(5)==20);
            proxy.start({});
            CHECK(server.pollDelay(30)==30 && server.pollDelay(250)==50);
            const exdi::PrintCursor win7{0x837bc000,4096,0x837bc0e5,0};
            server.send(win7,"driver message",false);
            CHECK(proxy.waitForOutput(0)==WAIT_OBJECT_0 && proxy.waitForOutput(0)==WAIT_TIMEOUT);
            CHECK(server.ready() && server.pollDelay(0)==0);
            exdi::PrintCursor received;
            std::string text;
            bool lost=false;
            CHECK(proxy.receive(received,text,lost) && received.write==win7.write);
            CHECK(text=="driver message" && !lost && server.ready());
            CHECK(server.pollDelay(2)==2);
            for(unsigned cycle=0;cycle<12;++cycle){
                auto pos=win7;
                for(unsigned i=0;i<4;++i){
                    ++pos.write;
                    CHECK(server.ready());
                    server.send(pos,std::to_string(i),i==2 && cycle==0);
                }
                CHECK(!server.ready() && server.pollDelay(0)==1);
                server.send(win7,"overflow",false);
                CHECK(proxy.receive(received,text,lost) && text=="0123");
                CHECK(received.write==pos.write && lost==(cycle==0) && server.ready());
                CHECK(server.previous().write==pos.write);
            }
            server.unavailable();
            CHECK(server.pollDelay(2)==20);
            CHECK(!proxy.symbolsPending());
            server.requestSymbols(true);
            CHECK(proxy.symbolsPending() && proxy.takeSymbols());
            CHECK(!proxy.takeSymbols());
            server.requestSymbols(true);
            server.requestSymbols(false);
            CHECK(!proxy.takeSymbols());
            server.requestSymbols(true);
            CHECK(proxy.takeSymbols());
            server.signalKernelStop(exdi::manualBreakBanner,exdi::StopNotice::Manual);
            CHECK(proxy.kernelNotice()==exdi::StopNotice::Manual);
            CHECK(proxy.kernelStopText()==exdi::manualBreakBanner);
            proxy.signalKernelStop({});
            CHECK(server.kernelNotice()==exdi::StopNotice::None);
            server.signalKernelStop("nt!RtlAssert %s");
            CHECK(proxy.pendingKernelStop() && proxy.kernelStopText()=="nt!RtlAssert %s");
            proxy.signalKernelStop({});
            CHECK(!server.pendingKernelStop());
            server.signalWatch(true);
            CHECK(proxy.pendingWatch()==1 && !proxy.pendingBugCheck());
            server.signalWatch(true,true);
            CHECK(proxy.pendingWatch()==2 && proxy.pendingWatch()==2);
            proxy.signalWatch(false);
            CHECK(!server.pendingWatch());
            server.signalBugCheck(0xdeadbeef);
            CHECK(proxy.pendingBugCheck()==0xdeadbeef);
            proxy.signalBugCheck(0);
            CHECK(!server.pendingBugCheck());
            server.publishContext(0xaeeca6c4,0x804b4648);
            CHECK(proxy.pendingContext()==0xaeeca6c4 && proxy.contextIp()==0x804b4648);
            CHECK(!proxy.claimContext(0xaeeca6c8));
            CHECK(proxy.claimContext(0xaeeca6c4) && !proxy.claimContext(0xaeeca6c4));
            server.publishContext(0xaeeca6c4,0x804b4648);
            server.publishContext(0);
            CHECK(!proxy.pendingContext() && !proxy.contextIp());
            CHECK(proxy.publishDebugger(GetCurrentProcessId()));
            CHECK(!proxy.publishDebugger(GetCurrentProcessId()+1));
            CHECK(watcher.debuggerPid()==GetCurrentProcessId());
            watcher.releaseView();
            CHECK(server.debuggerPid()==GetCurrentProcessId());
        }
#endif
        {
            CHECK(exdi::imageNamed(L"C:\\Windows\\System32\\DllHost.exe",L"dllhost.exe"));
            CHECK(exdi::imageNamed(L"WinDbg.EXE",L"windbg.exe"));
            CHECK(!exdi::imageNamed(L"OtherWinDbg.exe",L"windbg.exe"));
            CHECK(!exdi::imageNamed(L"windbg.exe.bak",L"windbg.exe"));
            CHECK(!exdi::imageNamed(L"ComProbe.exe",L"windbg.exe"));
            exdi::SurrogateLifetime host;
            exdi::SurrogateLifetime::Client first,second,probe;
            CHECK(host.enter(first));
            CHECK(!host.beginShutdown());
            host.leave(first); // COM release before debugger exit
            CHECK(host.enter(second)); // reconnect during grace period
            host.leave(first); // watcher must not decrement twice
            CHECK(!host.beginShutdown());
            CHECK(host.enter(probe));
            host.leave(second); // process exit precedes COM release
            CHECK(!host.beginShutdown());
            host.leave(second);
            CHECK(host.lockServer(true));
            host.leave(probe);
            CHECK(host.locked() && !host.beginShutdown());
            CHECK(host.lockServer(false) && host.beginShutdown());
            CHECK(!host.beginShutdown() && !host.enter(second) && !host.lockServer(true));
            host.failedShutdown();
            CHECK(host.enter(second));
        }
        {
            CHECK(exdi::reloadProgress("ModLoad: 803bc000 803cc000 kdcom.dll\n"));
            CHECK(exdi::reloadProgress(".Loading symbols for 00400000 explorer.exe\n"));
            CHECK(exdi::reloadProgress("Loading User Symbols\r\n"));
            CHECK(exdi::reloadProgress("...\n"));
            CHECK(!exdi::reloadProgress("Loading symbols for foo.sys failed"));
            CHECK(!exdi::reloadProgress("*** ERROR: Symbol file could not be found."));
            CHECK(!exdi::reloadProgress("WARNING: Unable to verify checksum"));
            CHECK(!exdi::reloadProgress("*** Fatal System Error: 0x0000001a"));
            CHECK(!exdi::reloadProgress("Breakpoint 0 hit"));
            CHECK(exdi::autoResumeEnabled(true,false,nullptr));
            CHECK(exdi::autoResumeEnabled(false,true,L"1"));
            CHECK(!exdi::autoResumeEnabled(false,true,L"0"));
            CHECK(!exdi::autoResumeEnabled(false,true,L"11"));
            CHECK(!exdi::autoResumeEnabled(false,false,L"1"));
            const wchar_t* args[]={L"windbg.exe",L"-v",L"-kx",
                L"exdi:clsid={A8DBEF92-8F0A-4A29-87F6-FFAA88A8C821},Kd=Ioctl",L"-c",L"g"};
            CHECK(exdi::isExdiLaunch(4,args));
            CHECK(!exdi::isExdiLaunch(6,args));
            CHECK(exdi::isExdiLaunch(6,args,true));
            CHECK(!exdi::isExdiLaunch(3,args));
            args[1]=L"-b";
            CHECK(!exdi::isExdiLaunch(4,args));
            CHECK(exdi::isExdiLaunch(4,args,true));
            args[1]=L"-d";
            CHECK(!exdi::isExdiLaunch(4,args));
            CHECK(exdi::isExdiLaunch(4,args,true));
            args[1]=L"-v";
            args[3]=L"exdi:clsid={00000000-0000-0000-0000-000000000000}";
            CHECK(!exdi::isExdiLaunch(4,args));
            using Stop=exdi::AttachStop;
            CHECK(exdi::plainAttachTrap("T05thread:01;"));
            CHECK(exdi::plainAttachTrap("S05"));
            CHECK(!exdi::plainAttachTrap("T05thread:;"));
            CHECK(!exdi::plainAttachTrap("T05thread:01;swbreak:;"));
            CHECK(!exdi::plainAttachTrap("T05watch:ab;"));
            CHECK(!exdi::plainAttachTrap("T0bthread:01;"));
            constexpr uint32_t nt=0x80400000;
            exdi::ProxyStartup image;
            CHECK(!image.kernelEvent(1,Stop::Initial,0,nt)); // before VDKG
            CHECK(!image.kernelEvent(2,Stop::Initial,nt,0x80300000));
            CHECK(!image.kernelEvent(3,Stop::Unknown,nt,nt));
            CHECK(!image.kernelEvent(4,Stop::Initial,nt,0x1234567880400000ULL));
            image.execution(true,false,true);
            CHECK(image.kernelEvent(5,Stop::Initial,nt,0xffffffff80400000ULL));
            CHECK(!image.kernelEvent(6,Stop::Initial,nt,nt));
            CHECK(!image.poll(200,Stop::Initial,true,true));
            CHECK(!image.poll(400,Stop::Initial,true,true));
            for(int i=0;i<4;++i) {
                exdi::ProxyStartup guarded;
                if(i==0) guarded.cancel();
                if(i==1) guarded.execution(false,false,true);
                CHECK(!guarded.kernelEvent(i==2?60000:100,i==3?Stop::Retired:Stop::Initial,nt,nt));
            }
            // exdivbox(8).log: plain trap, VDKG 80400000 and no image
            // decision. Skip both nt byte probes on a completed wait.
            exdi::ProxyStartup boot;
            CHECK(!boot.completedWait(1,Stop::Initial,0,true,true));
            boot.execution(false,false,true);
            CHECK(boot.completedWait(2,Stop::Initial,0,true,true));
            CHECK(!boot.completedWait(2,Stop::Initial,0,false,true));
            CHECK(!boot.completedWait(2,Stop::Unknown,0,true,true));
            CHECK(!boot.completedWait(2,Stop::Retired,0,true,true));
            boot.cancel();
            CHECK(!boot.completedWait(3,Stop::Initial,0,true,true));
            exdi::ProxyStartup wait;
            wait.execution(true,false,true);
            wait.execution(false,true,true);
            CHECK(!wait.completedWait(1,Stop::Initial,nt,true));
            wait.execution(false,false,true);
            CHECK(!wait.completedWait(2,Stop::Initial,0,true));
            CHECK(!wait.completedWait(2,Stop::Unknown,nt,true));
            CHECK(!wait.completedWait(2,Stop::Retired,nt,true));
            CHECK(!wait.completedWait(2,Stop::Initial,nt,false));
            CHECK(!wait.completedWait(60000,Stop::Initial,nt,true));
            CHECK(wait.completedWait(2,Stop::Initial,nt,true));
            wait.cancel();
            CHECK(!wait.completedWait(3,Stop::Initial,nt,true));
            exdi::ProxyStartup startup;
            startup.execution(true,false,true); // inside WaitForEvent
            startup.execution(false,true,true); // a timeout is not a stop
            CHECK(!startup.poll(10,Stop::Unknown,true,true));
            CHECK(!startup.poll(120,Stop::Unknown,true,true));
            startup.execution(false,false,true);
            CHECK(!startup.poll(130,Stop::Initial,true,false)); // E_UNEXPECTED
            CHECK(!startup.poll(230,Stop::Initial,true,true));
            startup.execution(false,false,true); // duplicate BREAK
            CHECK(startup.poll(330,Stop::Initial,true,true));
            CHECK(startup.poll(430,Stop::Initial,true,true)); // rejected GO
            startup.cancel(); // accepted GO
            startup.execution(false,false,true);
            CHECK(!startup.poll(550,Stop::Initial,true,true));
            exdi::ProxyStartup missed;
            CHECK(!missed.poll(20,Stop::Initial,true,true));
            CHECK(missed.poll(120,Stop::Initial,true,true)); // callbacks missed
            CHECK(!missed.poll(220,Stop::Retired,true,true)); // manual break
            for(int scenario=0;scenario<6;++scenario) {
                exdi::ProxyStartup guarded;
                if(scenario==0)guarded.cancel(); // exception or disconnect
                if(scenario==1)guarded.execution(false,false,false);
                guarded.execution(false,false,true);
                CHECK(!guarded.poll(50,Stop::Unknown,true,true));
                if(scenario==2)guarded.execution(false,false,false);
                const unsigned age=scenario==3?exdi::ProxyStartup::timeoutMs:250;
                CHECK(!guarded.poll(age,Stop::Unknown,scenario!=4,scenario!=5));
            }
        }
        {
            const uint32_t base=0x80600000u;
            std::string ring="abcdefgh", data;
            exdi::PrintCursor last;
            bool lost=false;
            int reads=0;
            auto read=[&](uint32_t address,char* dest,uint32_t count){
                ++reads;
                CHECK(address>=base && (address-base)+count<=ring.size());
                return ring.copy(dest,count,address-base)==count;
            };
            auto collect=[&](uint32_t offset,uint32_t wraps) {
                return exdi::collectPrint(last,{base,8,base+offset,wraps},read,data,lost);
            };
            CHECK(collect(0,0) && !reads && data.empty());
            CHECK(collect(4,0) && data=="abcd" && !lost);
            CHECK(collect(4,0) && data.empty() && reads==1);
            CHECK(collect(7,0) && data=="efg");
            ring="ijcdefgh";
            auto failed=[&](uint32_t addr,char* dest,uint32_t count){
                return addr!=base && read(addr,dest,count);
            };
            CHECK(!exdi::collectPrint(last,{base,8,base+2,1},failed,data,lost));
            CHECK(data.empty() && last.write==base+7);
            CHECK(collect(2,1) && data=="hij" && !lost);
            reads=0;
            CHECK(collect(2,2) && data=="cdefghij" && !lost && reads==1);
            CHECK(collect(3,5) && data=="defghijc" && lost);
            CHECK(collect(2,0) && data=="ij" && lost);
            CHECK(!collect(8,0) && last.write==base+2);
            last={base,8,base+7,UINT32_MAX};
            CHECK(collect(1,1) && data=="hi" && !lost);
            last={};
            CHECK(collect(2,3) && data=="cdefghij");
            // Runtime stops only deliver a verified tail, even when the
            // ring has wrapped and a full history is available.
            auto atStop=[&](uint32_t offset,uint32_t wraps){
                return exdi::collectPrint(last,{base,8,base+offset,wraps},read,data,lost,
                                          exdi::PrintHistory::DeltaOnly);
            };
            last={};
            reads=0;
            CHECK(atStop(2,3) && data.empty() && !lost && !reads);
            CHECK(atStop(2,3) && data.empty() && !reads);
            CHECK(atStop(1,3) && data.empty() && !reads);
            CHECK(atStop(7,1) && data.empty() && !reads);
            CHECK(atStop(2,2) && data=="hij" && !lost);
            CHECK(collect(2,2) && data.empty());
            last={base,16,base+2,2};
            CHECK(atStop(2,2) && data.empty() && !lost);
            CHECK(atStop(4,2) && data=="cd");
            CHECK(collect(5,2) && data=="e");
            CHECK(!exdi::collectPrint(last,{0xfffffff0u,64,0xfffffff0u,0},read,data,lost));
            ring.assign(131072,'x');
            CHECK(exdi::collectPrint(last,{base,131072,base+100000,0},read,data,lost));
            CHECK(lost && data.size()==65536);
            std::string burst;
            for(unsigned i=0;i<32;++i)burst+="one line\n";
            size_t sent=0;
            unsigned calls=0;
            CHECK(exdi::emitPrint(burst,sent,[&](const char* chunk,bool flush){
                ++calls;
                return flush && burst==chunk;
            }));
            CHECK(calls==1 && sent==burst.size());
            std::string text("A\0B\x1b%s\r\n",8);
            exdi::cleanPrint(text);
            CHECK(text=="A B %s\r\n");
            text+="partial";
            text.append(600,'x');
            size_t offset=0;
            std::string shown;
            CHECK(!exdi::emitPrint(text,offset,[&](const char* chunk,bool flush) {
                if (!flush) return false;
                shown+=chunk;
                return true;
            }));
            CHECK(offset==8 && shown=="A B %s\r\n");
            CHECK(exdi::emitPrint(text,offset,[&](const char* chunk,bool) {
                shown+=chunk;
                return true;
            }));
            CHECK(offset==text.size() && shown==text);
        }
        uint32_t guestAddress = 0;
        CHECK(exdi::normalizeX86Address(0x00000000802b6067ULL, guestAddress) &&
              guestAddress == 0x802b6067);
        CHECK(exdi::normalizeX86Address(0xffffffff802b6067ULL, guestAddress) &&
              guestAddress == 0x802b6067);
        CHECK(exdi::normalizeX86Address(0x0000000000006040ULL, guestAddress) &&
              guestAddress == 0x6040);
        CHECK(!exdi::normalizeX86Address(0xffffffff00006040ULL, guestAddress));
        CHECK(!exdi::normalizeX86Address(0x0000000100000000ULL, guestAddress));

        CHECK(rsp::frame("g") == "$g#67");
        std::vector<uint8_t> data;
        CHECK(rsp::decodeHex("00Ff80", data) && data == std::vector<uint8_t>({0, 255, 128}));
        CHECK(!rsp::decodeHex("xyz", data));

        std::string decoded;
        CHECK(rsp::decodePayload("a* ", decoded) && decoded == "aaaa");
        CHECK(rsp::decodePayload("}", decoded) == false);
        CHECK(rsp::decodePayload("}]", decoded) && decoded == "}");

        uint64_t v = 0;
        CHECK(rsp::little("78563412", 0, 4, v) && v == 0x12345678);
        CHECK(!rsp::little("xxxxxxxx", 0, 4, v));

        std::vector<uint8_t> versionBlock(kd::KD_VERSION_BLOCK_SIZE, 0);
        auto put16 = [&](size_t offset, uint16_t value) {
            versionBlock[offset] = static_cast<uint8_t>(value);
            versionBlock[offset + 1] = static_cast<uint8_t>(value >> 8);
        };
        auto put64 = [&](size_t offset, uint64_t value) {
            for (size_t i = 0; i < 8; ++i)
                versionBlock[offset + i] = static_cast<uint8_t>(value >> (i * 8));
        };
        put16(0, 0x0f); put16(2, 3790); put16(6, 2); put16(8, 0x014c);
        put64(0x10, 0xffffffff80800000ULL);
        put64(0x18, 0xffffffff808a8e48ULL);
        put64(0x20, 0xffffffff80a00004ULL);
        kd::VersionBlock version;
        CHECK(kd::parseVersionBlock(versionBlock, 0x808973b8, version));
        CHECK(version.address == 0x808973b8 && version.majorVersion == 0x0f &&
              version.minorVersion == 3790 && version.kernelBase == 0x80800000 &&
              version.loadedModuleList == 0x808a8e48 &&
              version.debuggerDataList == 0x80a00004);
        CHECK(!kd::parseVersionBlock(versionBlock, 0x808973b9, version));
        auto invalidVersion = versionBlock;
        invalidVersion[8] = 0x64;
        CHECK(!kd::parseVersionBlock(invalidVersion, 0x808973b8, version));

        const std::vector<uint8_t> pcrPointer = {0xb8, 0x73, 0x89, 0x80};
        std::vector<uint8_t> discoveredBytes;
        CHECK(kd::discoverX86VersionBlock(
            [&](uint64_t address, size_t count, std::vector<uint8_t>& bytes) {
                if (address == 0xffdff034 && count == 4) {
                    bytes = pcrPointer;
                    return true;
                }
                if (address == 0x808973b8 && count == versionBlock.size()) {
                    bytes = versionBlock;
                    return true;
                }
                return false;
            }, version, discoveredBytes));
        CHECK(version.address == 0x808973b8 && discoveredBytes == versionBlock);

        // Windows 7 x86 trace: early empty list, E1F reading SelfPcr at
        // one user stop, then readable kernel memory at the next user stop.
        {
            constexpr uint32_t pcr=0x80b97000,base=0x8344e000;
            uint64_t unavailable=0;
            bool initialized=false;
            auto read=[&](uint64_t address,size_t count,std::vector<uint8_t>& out){
                if(address==unavailable)return false;
                const char* hex=nullptr;
                switch(address){
                    case 0x80b9701c: hex="0070B980";break;
                    case 0x80b97034: hex="C07D5883";break;
                    case 0x83587dc0: hex="0F00B11D060003004C010C032F00000000E04483FFFFFFFF30475A83FFFFFFFFEC4F7D83FFFFFFFF";break;
                    case 0x837d4fec: hex="E87D5883";break;
                    case 0x835a4730: hex=initialized?"98AC4385":"00000000";break;
                    default:return false;
                }
                return rsp::decodeHex(hex,out) && out.size()==count;
            };
            CHECK(!kd::canReloadX86(read,pcr,base));
            initialized=true;
            for(auto address:{0x80b9701cu,0x80b97034u,0x83587dc0u,0x837d4fecu,0x835a4730u}){
                unavailable=address;
                CHECK(!kd::canReloadX86(read,pcr,base));
            }
            unavailable=0;
            CHECK(!kd::canReloadX86(read,pcr,base+4096));
            CHECK(kd::canReloadX86(read,pcr,base));
        }

        // Reproduce a failed mffdff034,4 with a relocated x86 PCR. The
        // alternate addresses are synthetic, not inferred from a failed read.
        {
            constexpr uint32_t pcr=0x82a01000, gdt=0x83000000;
            bool validSelf=true;
            uint8_t access=0x93;
            auto read=[&](uint64_t address,size_t count,std::vector<uint8_t>& out){
                if (address==gdt+0x30 && count==8)
                    out={0xff,0x0f,0x00,0x10,0xa0,access,0x40,0x82};
                else if (address==pcr+0x1c && count==4)
                    out={0,0x10,0xa0,static_cast<uint8_t>(validSelf?0x82:0)};
                else if (address==pcr+0x34 && count==4) out=pcrPointer;
                else if (address==0x808973b8 && count==versionBlock.size()) out=versionBlock;
                else return false;
                return true;
            };
            CHECK(!kd::discoverX86VersionBlock(read,version,discoveredBytes));
            CHECK(kd::x86PcrFromGdt(read,gdt,0x3ff)==pcr);
            CHECK(kd::discoverX86VersionBlock(read,version,discoveredBytes,pcr));
            CHECK(version.kernelBase==0x80800000 && discoveredBytes==versionBlock);
            uint32_t actual=kd::X86_PCR_ADDRESS;
            CHECK(kd::discoverRelocatedX86(read,version,discoveredBytes,actual,0x7ffde000,gdt,0x3ff));
            CHECK(actual==pcr);
            actual=kd::X86_PCR_ADDRESS;
            CHECK(kd::discoverRelocatedX86(read,version,discoveredBytes,actual,pcr,0,0));
            CHECK(actual==pcr);
            validSelf=false;
            actual=kd::X86_PCR_ADDRESS;
            CHECK(!kd::discoverRelocatedX86(read,version,discoveredBytes,actual,pcr,gdt,0x3ff));
            CHECK(actual==kd::X86_PCR_ADDRESS);
            CHECK(!kd::discoverX86VersionBlock(read,version,discoveredBytes,pcr));
            CHECK(!kd::discoverX86VersionBlock(read,version,discoveredBytes,0x7ffde000));
            CHECK(!kd::x86PcrFromGdt(read,gdt,0x36));
            access=0xf3;
            CHECK(!kd::x86PcrFromGdt(read,gdt,0x3ff));
        }

        {
            // Descriptor captured in the ReactOS 0.3.31 EXDI trace.
            const uint32_t pcr=0xffdff000u;
            uint8_t access=0x93;
            bool self=true;
            auto read=[&](uint64_t address,size_t n,std::vector<uint8_t>& data){
                if(address==pcr+0x1c && n==0x24){
                    data.assign(n,0);
                    const uint32_t gdt=0x80bae000;
                    if(self)std::memcpy(data.data(),&pcr,4);
                    std::memcpy(data.data()+0x20,&gdt,4);
                }else if(address==0x80bae030 && n==8)
                    data={1,0,0,0xf0,0xdf,access,0xc0,0xff};
                else return false;
                return true;
            };
            kd::PcrDescriptor d;
            CHECK(kd::readPcrDescriptor(read,pcr,d));
            CHECK(d.base==pcr && d.limit==0x1fff && d.flags==0xc093);
            access=0xf3;
            CHECK(!kd::readPcrDescriptor(read,pcr,d));
            access=0x93;self=false;
            CHECK(!kd::readPcrDescriptor(read,pcr,d));
        }

        // KPCR, version, list, signature and size from the x86 ReactOS
        // 2f40c31 trace. Print fields are synthetic (the log truncates KDBG).
        {
            std::map<uint32_t,uint8_t> memory;
            auto store32=[&](uint32_t addr,uint32_t value) {
                for(unsigned i=0;i<4;i++) memory[addr+i]=static_cast<uint8_t>(value>>(i*8));
            };
            auto load=[&](uint32_t addr,void* dest,uint32_t count) {
                for(uint32_t i=0;i<count;i++) {
                    auto item=memory.find(addr+i);
                    if(item==memory.end())return false;
                    static_cast<uint8_t*>(dest)[i]=item->second;
                }
                return true;
            };
            const uint32_t block=0x806014c8;
            store32(0xffdff034,0x806014a0);
            std::vector<uint8_t> recorded;
            CHECK(rsp::decodeHex("0C00CE0E060002004C010C033100000000004080FFFFFFFF00E56080FFFFFFFFB0C86180FFFFFFFF",recorded));
            for(uint32_t i=0;i<recorded.size();++i)memory[0x806014a0+i]=recorded[i];
            store32(0x8061c8b0,block);
            for(unsigned i=0;i<0x318;i++)memory[block+i]=0;
            store32(block+16,0x4742444b);
            store32(block+20,0x318);
            store32(block+24,0x80400000);
            // Crash monitoring must work without KdPrint or symbols.
            exdi::BugCheckWatch crash;
            const auto pcr=kd::X86_PCR_ADDRESS;
            store32(block+0x48,0x8060e500);
            store32(block+0x88,0x80511000);
            store32(block+0x8c,0xffffffff);
            store32(0x80511000,0);
            CHECK(!crash.poll(load,pcr) && crash.address==0x80511000);
            store32(0x80511000,0x7e);
            CHECK(crash.poll(load,pcr)==0x7e);
            CHECK(!crash.poll(load,pcr));
            crash.address=0;
            CHECK(!crash.poll(load,pcr));
            store32(0x80511000,0);
            CHECK(!crash.poll(load,pcr));
            store32(0x80511000,0xdeadbeef);
            store32(block+0x88,0x10000);
            CHECK(!crash.poll(load,pcr) && !crash.address);
            store32(block+0x88,0x80511000);
            store32(block+0x48,0x8060e504);
            CHECK(!crash.poll(load,pcr));
            store32(block+0x48,0x8060e500);
            CHECK(crash.poll(load,pcr)==0xdeadbeef);
            // The live sample may arrive before all four arguments exist.
            CHECK(!crash.stopped(load,pcr).valid());
            store32(0x80511004,0xffff1234);
            store32(0x80511008,2);
            store32(0x8051100c,0);
            store32(0x80511010,0x80401234);
            const auto stoppedCrash=crash.stopped(load,pcr);
            CHECK(stoppedCrash.words[0]==0xdeadbeef && stoppedCrash.words[1]==0xffff1234);
            CHECK(stoppedCrash.words[2]==2 && stoppedCrash.words[3]==0 &&
                  stoppedCrash.words[4]==0x80401234);
            CHECK(!crash.stopped(load,pcr).valid());
            store32(0x80511000,0);
            CHECK(!crash.poll(load,pcr));
            store32(0x80511000,0x7e);
            CHECK(crash.stopped(load,pcr).words[0]==0x7e);
            exdi::BugCheckWatch attach;
            CHECK(attach.stopped(load,pcr).words[0]==0x7e);
            CHECK(!attach.poll(load,pcr));
            // Stack addresses and KDBG pointer from the 0x1a trace.
            // The log did not contain the CONTEXT bytes. Model CaptureRest.
            const uint32_t saved=0xaeeca6c4, liveSp=0xaeec9d78;
            auto snapshot=[&](){
                exdi::BugCheckWatch watch;
                return watch.stopped(load,pcr,liveSp);
            };
            store32(block+0x28,saved);
            CHECK(snapshot().valid() && !snapshot().context);
            for(uint32_t n=0;n<0x2cc;n+=4)store32(saved+n,0);
            store32(saved+0xb4,0xaeeca9b8);
            store32(saved+0xb8,0x804b4648);
            store32(saved+0xbc,8);
            store32(saved+0xc0,0x202);
            store32(saved+0xc4,0xaeeca9a0);
            store32(saved+0xc8,0x10);
            CHECK(snapshot().context==saved && snapshot().contextIp==0x804b4648);
            // 0.3.30 reported the live Cp16550ReadLsr PC after .cxr.
            // Replay the next trace with modeled core registers.
            const uint32_t saved2=0xaee836c4;
            store32(block+0x28,saved2);
            for(uint32_t n=0;n<0x2cc;n+=4)store32(saved2+n,0);
            const char* names[]={"gs","fs","es","ds","edi","esi","ebx","edx",
                                 "ecx","eax","ebp","eip","cs","eflags","esp","ss"};
            uint64_t expected[]={0,0x30,0x23,0x23,4,5,6,7,8,9,0xaee839b8,0x804b4648,8,0x202,0xaee839a0,0x10};
            for(unsigned i=0;i<16;i++)store32(saved2+0x8c+4*i,static_cast<uint32_t>(expected[i]));
            store32(saved2+0xbc,0xcccc0008);
            exdi::BugCheckWatch again;
            const auto view=again.stopped(load,pcr,0xaee82d78);
            CHECK(view.eventPc(0x803bdf91)==0x804b4648 && view.unchanged(names,expected,16));
            expected[14]=0xaee82d78;
            CHECK(!view.unchanged(names,expected,16));
            uint32_t value=0;
            CHECK(view.savedRegister("esp",value) && value==0xaee839a0);
            CHECK(!view.savedRegister("cr3",value));
            CHECK(exdi::BugCheckRecord{}.eventPc(0x803bdf91)==0x803bdf91);
            store32(block+0x28,saved);
            store32(saved+0xbc,0x1b);
            CHECK(snapshot().valid() && !snapshot().context);
            store32(saved+0xbc,8);
            store32(saved+0xc4,liveSp);
            CHECK(!snapshot().context);
            store32(saved+0xc4,0xaeeca9a0);
            store32(block+0x2c,0x12345678);
            CHECK(!snapshot().context);
            store32(block+0x2c,0);
            store32(0x80511000,0);
            CHECK(!snapshot().valid() && !snapshot().context);
            store32(block+480,0x80500000);
            store32(block+488,0x80508000);
            store32(block+496,0x80510000);
            store32(block+500,0xffffffff);
            store32(block+504,0x80510004);
            store32(block+712,0x80510008);
            store32(block+720,0x8051000c);
            store32(0x80510000,0x80520020);
            store32(0x80510004,3);
            store32(0x80510008,0x80520000);
            store32(0x8051000c,4096);
            exdi::PrintCursor c;
            CHECK(!exdi::discoverPrint(load,c));
            CHECK(c.base==0x80520000 && c.size==4096 && c.wraps==3 && c.write==0x80520020);
            exdi::PrintFields fields;
            CHECK(!exdi::discoverPrint(load,c,&fields));
            store32(0x80520020,0x64636261);
            store32(0x80510000,0x80520024);
            std::string delta;
            bool dropped=false;
            CHECK(exdi::samplePrint(fields,load,c,delta,dropped));
            CHECK(delta=="abcd" && !dropped);
            CHECK(exdi::samplePrint(fields,load,c,delta,dropped) && delta.empty());
            store32(0x80520024,0x68676665);
            store32(0x80510000,0x80520028);
            auto overwrite=[&](uint32_t addr,void* dst,uint32_t n){
                if(addr==0x80520024)store32(0x80510004,4);
                return load(addr,dst,n);
            };
            CHECK(!exdi::samplePrint(fields,overwrite,c,delta,dropped));
            CHECK(c.write==0x80520024 && c.wraps==3);
            store32(0x80510004,3);
            exdi::PrintCursor stopped;
            CHECK(!exdi::discoverPrint(load,stopped));
            CHECK(exdi::collectPrint(c,stopped,load,delta,dropped,exdi::PrintHistory::DeltaOnly) && delta=="efgh");
            exdi::PrintPoller emptyPoller;
            exdi::PrintCursor emptyCursor;
            store32(0x80510004,0);
            store32(0x80510000,0x80520000);
            CHECK(emptyPoller.poll(load,emptyCursor,delta,dropped)==exdi::PrintPoller::Result::Publish);
            CHECK(delta.empty() && emptyCursor.valid());
            CHECK(emptyPoller.poll(load,emptyCursor,delta,dropped)==exdi::PrintPoller::Result::Idle);
            // Reboot with the same buffer and cursor. Memory reads fail
            // for longer than the old three-attempt cutoff.
            exdi::PrintPoller poller;
            using Poll=exdi::PrintPoller::Result;
            store32(0x80510004,0);
            store32(0x80510000,0x80520004);
            store32(0x80520000,0x74736574);
            store32(0x82a0101c,0x82a01000);
            store32(0x82a01034,0x806014a0);
            memory.erase(0xffdff034);
            exdi::PrintPoller relocated;
            relocated.pcr=0x82a01000;
            exdi::PrintCursor relocatedCursor;
            CHECK(relocated.poll(load,relocatedCursor,delta,dropped)==exdi::PrintPoller::Result::Publish);
            CHECK(delta=="test");
            store32(0xffdff034,0x806014a0);
            exdi::PrintCursor live;
            CHECK(poller.poll(load,live,delta,dropped)==Poll::Publish && delta=="test");
            unsigned reads=0;
            auto countReads=[&](uint32_t addr,void* dst,uint32_t n){
                ++reads;
                return load(addr,dst,n);
            };
            CHECK(poller.poll(countReads,live,delta,dropped)==Poll::Idle && reads==1);
            auto down=[](uint32_t,void*,uint32_t){return false;};
            // Cached cursor read fails, then two KPCR probes fail. Recovery
            // should neither replay retained data nor drop a new suffix.
            for (unsigned pass=0;pass<2;++pass) {
                for (unsigned i=0;i<3;++i)
                    CHECK(poller.poll(down,live,delta,dropped)==Poll::Retry);
                CHECK(!poller.kernelMissing);
                if (!pass) {
                    CHECK(poller.poll(load,live,delta,dropped)==Poll::Idle && delta.empty());
                } else {
                    store32(0x80520004,0x7478656e);
                    store32(0x80510000,0x80520008);
                    CHECK(poller.poll(load,live,delta,dropped)==Poll::Publish && delta=="next");
                }
            }
            store32(0x80510000,0x80520004);
            live.write=0x80520004;
            for(unsigned attempt=0;attempt<10;++attempt)
                CHECK(poller.poll(down,live,delta,dropped)==Poll::Retry);
            CHECK(poller.kernelMissing && poller.delay==250);
            store32(0x80520000,0x746f6f62);
            CHECK(poller.poll(load,live,delta,dropped)==Poll::Publish && delta=="boot");
            CHECK(!poller.kernelMissing && poller.delay==0);
            CHECK(poller.poll(load,live,delta,dropped)==Poll::Idle && delta.empty());
            // ROSBE: same 4 KiB ring, wrap 21, 0x6b0 -> 0xe5d.
            for(unsigned i=0;i<4096;i++)memory[0x80520000+i]='x';
            for(bool reboot:{false,true}){
                exdi::PrintPoller recovery;
                exdi::PrintCursor pos{0x80520000,4096,0x805206b0,21};
                store32(0x80510000,pos.write);
                store32(0x80510004,pos.wraps);
                CHECK(recovery.poll(load,pos,delta,dropped,200000000)==Poll::Idle);
                for(unsigned i=0;i<5;++i)CHECK(recovery.poll(down,pos,delta,dropped,200000000)==Poll::Retry);
                CHECK(recovery.kernelMissing);
                store32(0xffdf0008,reboot?1000:210000000);
                store32(0xffdf000c,0);store32(0xffdf0010,0);
                store32(0x80510000,0x80520e5d);
                CHECK(recovery.poll(load,pos,delta,dropped,200000000)==Poll::Publish);
                CHECK(delta.size()==(reboot?4096u:0xe5du-0x6b0u));
                CHECK(!recovery.kernelMissing && pos.write==0x80520e5d);
            }
            store32(0x80520000,0x746f6f62);
            store32(0x80520004,0x7478656e);
            // Writer advances two bytes during a full ring snapshot.
            store32(0x8051000c,8);
            store32(0x80510000,0x80520000);
            store32(0x80510004,1);
            store32(0x80520004,0x64636261);
            auto advance=[&](uint32_t addr,void* dst,uint32_t n){
                if(addr==0x80520000)store32(0x80510000,0x80520002);
                return load(addr,dst,n);
            };
            live={};
            CHECK(poller.poll(advance,live,delta,dropped)==Poll::Publish);
            CHECK(dropped && delta=="otabcd");
            // The post-copy cursor already identified two new bytes.
            // The next pass needs only payload + verification.
            reads=0;
            CHECK(poller.poll(countReads,live,delta,dropped)==Poll::Publish);
            CHECK(reads==2 && delta=="bo" && !dropped && poller.delay==0);
            for(unsigned i=0;i<20;++i)CHECK(poller.poll(load,live,delta,dropped)==Poll::Idle);
            CHECK(poller.delay==10);
            // A complete lap during a copy must not publish torn bytes or
            // trigger a new KPCR/KDBG walk. Recover from the newer position.
            store32(0x80510000,0x80520004);
            auto lap=[&](uint32_t addr,void* dst,uint32_t n){
                if(addr==0x80520002)store32(0x80510004,3);
                return load(addr,dst,n);
            };
            CHECK(poller.poll(lap,live,delta,dropped)==Poll::Retry);
            CHECK(live.write==0x80520002 && live.wraps==1 && delta.empty() && poller.delay==1);
            reads=0;
            CHECK(poller.poll(countReads,live,delta,dropped)==Poll::Publish);
            CHECK(reads==2 && dropped && delta=="abcdboot" && live.wraps==3);
            CHECK(poller.poll(load,live,delta,dropped)==Poll::Idle && delta.empty());
            store32(0x8051000c,4096);
            store32(0x80510004,3);
            store32(0x80510000,0x80520028);
            store32(block+20,512);
            CHECK(exdi::discoverPrint(load,c)!=nullptr);
            store32(0x80510000,0x80501234);
            CHECK(!exdi::discoverPrint(load,c));
            CHECK(c.base==0x80500000 && c.size==32768 && c.write==0x80501234);
            store32(block+16,0);
            CHECK(exdi::discoverPrint(load,c)!=nullptr);
            store32(block+16,0x4742444b);
            store32(block+24,0x80000000);
            CHECK(exdi::discoverPrint(load,c)!=nullptr);
            store32(block+24,0x80400000);
            memory.erase(0x80510004);
            CHECK(std::string(exdi::discoverPrint(load,c))=="KdPrintRolloverCount");
        }

        {
            // Sustained production during each payload read, including exact
            // page boundaries. Baseline required 30,234 reader calls.
            constexpr uint32_t base=0x83783000,meta=base+4096;
            exdi::PrintPoller p;
            p.fields={meta,meta+4,meta+8,meta+12,{}};
            exdi::PrintCursor cursor{base,4096,base,0};
            std::string ring(4096,0), expected,actual,delta;
            unsigned pos=0,reads=0;
            auto append=[&](){
                for(unsigned i=0;i<97;++i){
                    auto ch=char('A'+pos%26);
                    expected+=ch;ring[pos++%4096]=ch;
                }
            };
            auto read=[&](uint32_t a,void* out,uint32_t n){
                ++reads;
                if(a==meta){
                    uint32_t m[]={base+pos%4096,pos/4096,base,4096};
                    CHECK(n==16);
                    std::memcpy(out,m,16);
                }else{
                    CHECK(a>=base && a+n<=meta);
                    std::memcpy(out,ring.data()+a-base,n);
                    if((a+n-base)%4096==pos%4096)append();
                }
                return true;
            };
            append();
            for(unsigned i=0;i<10000;++i){
                bool lost=false;
                auto result=p.poll(read,cursor,delta,lost);
                CHECK(result==exdi::PrintPoller::Result::Publish && !lost);
                actual+=delta;
            }
            CHECK(actual==expected.substr(0,970000));
            CHECK(reads<21000);
        }

        auto makeRegs = [](bool x64) {
            std::string s;
            for (unsigned i = 0; i < (x64 ? 24u : 16u); ++i) {
                s += rsp::hex(i / 16) + rsp::hex(i % 16);
                s += std::string(x64 && i < 17 ? 14 : 6, '0');
            }
            return s;
        };
        rsp::Registers regs;
        CHECK(rsp::coreRegisters(makeRegs(false), false, false, regs) && regs.at("eip") == 8 && regs.at("ecx") == 1);
        CHECK(rsp::coreRegisters(makeRegs(true), true, true, regs) && regs.at("rip") == 16 && regs.at("rsp") == 7);
        CHECK(rsp::coreRegisters(makeRegs(true), true, false, regs) && regs.at("eip") == 16);
        CHECK(!rsp::coreRegisters("0", false, false, regs));

        // 6.1.97 trace: P0=b0603080 got only an ACK and broke subsequent Run.
        {
            const char* names[] = {"eax","ebx","ecx","edx","esi","edi","ebp","esp",
                                   "eip","eflags","cs","ss","ds","es","fs","gs"};
            const uint64_t values[] = {0x803060b0,0,0,0x3fe,0xeb18,0xe69c,0xe5d8,0xe5d0,
                                       0x802fafa9,0x200002,8,16,35,35,48,0};
            rsp::RegisterInfo info[16];
            rsp::Registers snapshot;
            std::vector<rsp::PendingRegister> pending;
            for(unsigned i=0;i<16;++i){
                info[i]={names[i],32,i};
                snapshot[names[i]]=values[i];
                pending.push_back({&info[i],names[i],values[i]});
            }
            auto changed=pending;
            CHECK(rsp::discardUnchanged(pending,snapshot)==16 && pending.empty());
            Fake wire;
            rsp::Client session(wire);
            wire.input="+"+rsp::frame("01000000")+"+";
            changed[0].value=1;
            snapshot.erase("gs"); // missing zero must not compare equal
            size_t completed=rsp::discardUnchanged(changed,snapshot);
            CHECK(completed==14 && changed.size()==2);
            int calls=0;
            CHECK(!rsp::applyRegisterChanges(changed,snapshot,completed,
                [&](const rsp::PendingRegister&){return ++calls==1;},
                [&](const rsp::PendingRegister& item,uint64_t& value){
                    return session.readRegister(item.info->regnum,item.info->bitsize,value);
                }));
            CHECK(calls==2 && completed==15 && snapshot.at("eax")==1 && !snapshot.count("gs"));
            CHECK(session.resume("c"));
            CHECK(wire.output==rsp::frame("p0")+"+"+rsp::frame("c"));
            completed=0;
            CHECK(!rsp::applyRegisterChanges(changed,snapshot,completed,
                [](const rsp::PendingRegister&){return true;},
                [](const rsp::PendingRegister&,uint64_t& value){value=2;return true;}));
            CHECK(completed==0 && snapshot.at("eax")==2);
        }

        // The idle-loop POP EBP advances EIP by one and ESP by four.
        {
            using Result=rsp::Client::StepResult;
            std::vector<rsp::RegisterInfo> layout;
            const char* names[]={"eax","ebx","ecx","edx","esi","edi","ebp","esp",
                                 "eip","eflags","cs","ss","ds"};
            for(unsigned i=0;i<13;++i) layout.push_back({names[i],32,i});
            const std::string after=std::string(56,'0')+"248d6080083b2780860200000800000010000000";
            for(bool early : {false,true}){
                Fake wire;
                const auto reply=rsp::frame("T05thread:01;");
                wire.input=(early?reply+"+":"+"+reply)+"+"+rsp::frame(after)+
                    "+"+rsp::frame("S05")+"+"+rsp::frame(makeRegs(false))+"+";
                rsp::Client session(wire);
                rsp::Registers fresh={{"ds",35}};
                std::string stop;
                CHECK(session.singleStep(layout,false,false,fresh,stop)==Result::Stopped);
                CHECK(stop=="T05thread:01;" && fresh.at("eip")==0x80273b08);
                CHECK(fresh.at("esp")==0x80608d24 && !fresh.count("ds"));
                CHECK(fresh.at("rflags")==0x286);
                CHECK(wire.output==rsp::frame("s")+"+"+rsp::frame("g")+"+");
                CHECK(session.singleStep({},false,false,fresh,stop)==Result::Stopped);
                CHECK(stop=="S05" && fresh.at("eip")==8);
                CHECK(session.resume("c"));
            }
            for(const char* rejection : {"","E01"}){
                Fake wire;
                wire.input="+"+rsp::frame(rejection)+"+";
                rsp::Client session(wire);
                std::string stop;
                rsp::Registers fresh;
                CHECK(session.singleStep(layout,false,false,fresh,stop)==Result::Rejected);
                CHECK(wire.output==rsp::frame("s")+"+" && session.resume("c"));
            }
            for(const std::string& input : {std::string("+"),"+"+rsp::frame("T05")+"+"+rsp::frame("00000000")}){
                Fake wire;
                wire.input=input;
                rsp::Client session(wire);
                std::string stop;
                rsp::Registers fresh;
                CHECK(session.singleStep(layout,false,false,fresh,stop)==Result::Failed);
                CHECK(fresh.empty() && wire.output.find(rsp::frame("c"))==std::string::npos);
            }
        }

        // Continue returns after the packet ACK; the stop reply arrives asynchronously.
        Fake running;
        running.input = "+" + rsp::frame("T05thread:01;") +
            "+" + rsp::frame(makeRegs(false));
        rsp::Client runClient(running);
        std::string runStop;
        CHECK(runClient.resume("c"));
        CHECK(runClient.waitStop(runStop));
        CHECK(runStop == "T05thread:01;");
        CHECK(runClient.request("g", decoded) && decoded == makeRegs(false));
        CHECK(running.output.find(rsp::frame("c")) != std::string::npos);

        // VBox Win7 watch stop. The last live ring reply precedes the
        // ACK of g. Keep the stop and consume only the post-ACK g packet.
        {
            const std::string bulk="08000000F9E350834CA7588365000000B0E4400565000000"
                                   "244C7C9B244C7C9B33E45083020201000800000010000000";
            const std::string ring="E5907C830000000000907C8300100000";
            std::vector<rsp::RegisterInfo> layout;
            unsigned index=0;
            for(auto name:{"eax","ebx","ecx","edx","esi","edi","ebp","esp","eip","eflags","cs","ss"})
                layout.push_back({name,32,index++});
            Fake wire;
            wire.input=rsp::frame("O5F")+rsp::frame("O4E4F54")+rsp::frame("T05thread:01;")+
                "+"+rsp::frame(ring)+rsp::frame(ring)+"+"+rsp::frame(bulk)+
                rsp::frame("33E45083")+"+"+rsp::frame("00305A84")+
                rsp::frame("00305A84")+"+"+rsp::frame("244C7C9B");
            rsp::Client session(wire);
            std::string data,halt;
            CHECK(session.request("m837ca000,10",data) && data==ring);
            CHECK(session.waitStop(halt) && halt=="T05thread:01;");
            rsp::Registers state;
            CHECK(session.stoppedRegisters(layout,false,false,state)==rsp::Client::StopRead::Bulk);
            CHECK(state.at("eip")==0x8350e433 && state.at("ebp")==0x9b7c4c24 &&
                  state.at("esp")==0x9b7c4c24 && state.at("eflags")==0x10202);
            CHECK(session.request("m845a301c,4",data) && data=="00305A84");
            uint64_t stack=0;
            CHECK(session.readRegister(7,32,stack) && stack==0x9b7c4c24);
            CHECK(wire.offset==wire.input.size());
            auto shifted=bulk;
            shifted.replace(9*8,8,"00305A84");
            wire.input+="+"+rsp::frame(shifted)+"+"+rsp::frame(bulk);
            CHECK(session.stoppedRegisters(layout,false,false,state)==rsp::Client::StopRead::Retried);
            CHECK(state.at("eflags")==0x10202 && !rsp::validX86Flags(0x845a3000));
        }

        // A very fast target can stop before the continue packet ACK arrives.
        Fake fastStop;
        fastStop.input = rsp::frame("T05thread:01;") + "+" +
            "+" + rsp::frame(makeRegs(false));
        rsp::Client fastStopClient(fastStop);
        CHECK(fastStopClient.resume("c"));
        CHECK(fastStopClient.waitStop(runStop) && runStop == "T05thread:01;");
        CHECK(fastStopClient.request("g", decoded) && decoded == makeRegs(false));

        // GDB interrupt is a raw ETX byte, followed by the normal stop packet.
        Fake interrupted;
        interrupted.input = rsp::frame("T05thread:01;") +
            "+" + rsp::frame(makeRegs(false));
        rsp::Client interruptClient(interrupted);
        CHECK(interruptClient.interrupt());
        CHECK(interruptClient.waitStop(runStop) && runStop == "T05thread:01;");
        CHECK(interrupted.output.size() >= 1 && interrupted.output[0] == '\x03');
        CHECK(interruptClient.request("g", decoded) && decoded == makeRegs(false));

        {
            Fake boot;
            const auto invalid=rsp::frame("O6572726F723A20496E76616C696420435055206D6F646520");
            boot.input=invalid;
            rsp::Client early(boot);
            std::string capabilities,initial;
            unsigned retries=0;
            CHECK(early.attachDuringBoot(capabilities,initial,"i386",[&](unsigned attempt){
                CHECK(boot.closed && attempt==0);
                ++retries;
                boot.closed=false;
                boot.input+="+"+rsp::frame("PacketSize=4000")+"+"+rsp::frame("T05thread:01;");
                return true;
            }));
            CHECK(retries==1 && initial=="T05thread:01;" && early.ok());
            CHECK(boot.output.find(rsp::frame("c"))==std::string::npos);
            Fake broken;
            rsp::Client unrelated(broken);
            CHECK(!unrelated.attachDuringBoot(capabilities,initial,"i386",[&](unsigned){++retries;return false;}));
            CHECK(retries==1);
            Fake silent;
            rsp::Client automatic(silent);
            CHECK(automatic.attachDuringBoot(capabilities,initial,"i386",[&](unsigned attempt){
                CHECK(silent.closed && attempt==0);
                silent.closed=false;
                silent.input="+"+rsp::frame("PacketSize=4000")+"+"+rsp::frame("S05");
                return true;
            },true));
            CHECK(initial=="S05" && automatic.ok());
            for(const auto& reply:{rsp::frame("T05thread:01;"),"+"+rsp::frame("PacketSize=4000")}){
                Fake partial;
                partial.input=reply;
                rsp::Client received(partial);
                CHECK(!received.attachDuringBoot(capabilities,initial,"i386",
                    [&](unsigned){++retries;return false;},true));
                CHECK(retries==1);
            }
            Fake persistent;
            persistent.input=invalid;
            rsp::Client stuck(persistent);
            CHECK(!stuck.attachDuringBoot(capabilities,initial,"i386",[&](unsigned){
                persistent.closed=false;
                persistent.input+=invalid;
                ++retries;
                return true;
            }));
            CHECK(retries==101 && persistent.closed);
        }
        // Standard ACK/response sequence, including chunked virtual-memory reads.
        Fake f;
        f.input = "+" + rsp::frame("PacketSize=40") + "+" + rsp::frame("T05thread:1;") +
            "+" + rsp::frame(std::string(64, 'a')) + "+" + rsp::frame(std::string(16, 'b'));
        rsp::Client c(f);
        std::string features, stop;
        CHECK(c.initialize(features, stop));
        CHECK(f.output.find(rsp::frame("qSupported:multiprocess+;swbreak+;hwbreak+;qRelocInsn+;fork-events+;vfork-events+;exec-events+;vContSupported+;QThreadEvents+;QThreadOptions+;no-resumed+;memory-tagging+;xmlRegisters=i386;error-message+")) != std::string::npos);
        CHECK(c.maxPacket() == 64);
        CHECK(c.read(0x1000, 40, data));
        CHECK(data.size() == 40 && data[0] == 0xaa && data[39] == 0xbb);
        CHECK(f.output.find(rsp::frame("m1000,20")) != std::string::npos);
        CHECK(f.output.find(rsp::frame("m1020,8")) != std::string::npos);

        // Draining trace events allows later requests to be traced after more
        // than the client's per-batch event limit has been logged.
        {
            Fake stream;
            stream.input="+"+rsp::frame("deadcafe")+"+"+rsp::frame("babe");
            rsp::Client reader(stream);
            reader.enableTrace();
            CHECK(reader.readPrint(0x1234,4,data) && data.size()==4);
            for(const auto& event:reader.takeTraceLog())CHECK(event.find("deadcafe")==std::string::npos);
            CHECK(reader.read(0x1234,2,data));
            bool restored=false;
            for(const auto& event:reader.takeTraceLog())restored|=event=="RX packet: babe";
            CHECK(restored);
        }
        Fake traceFake;
        traceFake.input = "+" + rsp::frame("PacketSize=4000") +
            "+" + rsp::frame("T05thread:1;");
        for (unsigned i = 0; i < 200; ++i)
            traceFake.input += "+" + rsp::frame("OK");
        rsp::Client traceClient(traceFake);
        traceClient.enableTrace();
        CHECK(traceClient.initialize(features, stop));
        CHECK(!traceClient.takeTraceLog().empty());
        for (unsigned i = 0; i < 200; ++i) {
            std::string reply;
            CHECK(traceClient.request("m1000,1", reply) && reply == "OK");
            auto events = traceClient.takeTraceLog();
            CHECK(events.size() >= 4);
            CHECK(events.front().find("TX command: m1000,1") != std::string::npos);
            CHECK(events[1] == "RX ACK +");
            CHECK(events[2] == "RX packet: OK");
        }

        // Memory writes use the standard RSP M packet and split to the negotiated
        // packet budget. PacketSize=40 is raised to the client's 64-byte minimum.
        Fake writeFake;
        writeFake.input = "+" + rsp::frame("PacketSize=40") +
            "+" + rsp::frame("T05thread:1;") +
            "+" + rsp::frame("OK") + "+" + rsp::frame("OK");
        rsp::Client writeClient(writeFake);
        CHECK(writeClient.initialize(features, stop));
        std::vector<uint8_t> writeBytes(30);
        for (size_t i = 0; i < writeBytes.size(); ++i) writeBytes[i] = static_cast<uint8_t>(i);
        size_t bytesWritten = 0;
        CHECK(writeClient.write(0x2000, writeBytes.data(), writeBytes.size(), &bytesWritten));
        CHECK(bytesWritten == writeBytes.size());
        std::string firstWrite = "M2000,10:";
        std::string secondWrite = "M2010,e:";
        static const char hexDigits[] = "0123456789abcdef";
        for (size_t i = 0; i < writeBytes.size(); ++i) {
            std::string& packet = i < 16 ? firstWrite : secondWrite;
            packet.push_back(hexDigits[writeBytes[i] >> 4]);
            packet.push_back(hexDigits[writeBytes[i] & 0x0f]);
        }
        CHECK(writeFake.output.find(rsp::frame(firstWrite)) != std::string::npos);
        CHECK(writeFake.output.find(rsp::frame(secondWrite)) != std::string::npos);

        Fake writeError;
        writeError.input = "+" + rsp::frame("PacketSize=4000") +
            "+" + rsp::frame("T05thread:1;") + "+" + rsp::frame("E0e");
        rsp::Client writeErrorClient(writeError);
        CHECK(writeErrorClient.initialize(features, stop));
        bytesWritten = 99;
        CHECK(!writeErrorClient.write(0x3000, writeBytes.data(), 4, &bytesWritten));
        CHECK(bytesWritten == 0);
        CHECK(writeErrorClient.lastError().find("RSP memory write rejected") != std::string::npos);

        Fake partialWrite;
        partialWrite.input = "+" + rsp::frame("PacketSize=40") +
            "+" + rsp::frame("T05thread:1;") +
            "+" + rsp::frame("OK") + "+" + rsp::frame("E0e");
        rsp::Client partialWriteClient(partialWrite);
        CHECK(partialWriteClient.initialize(features, stop));
        bytesWritten = 0;
        CHECK(!partialWriteClient.write(0x4000, writeBytes.data(), writeBytes.size(), &bytesWritten));
        CHECK(bytesWritten == 16);

        // VirtualBox can send the initial stop packet before ACKing qSupported.
        Fake early;
        early.input = rsp::frame("T05thread:01;") + "+" +
            rsp::frame("qXfer:features:read+;PacketSize=4000") + "+" +
            rsp::frame("T05thread:01;");
        rsp::Client ec(early);
        CHECK(ec.initialize(features, stop));
        CHECK(features.find("qXfer:features:read+") != std::string::npos);
        CHECK(rsp::stopReply(stop));
        CHECK(ec.lastStopNotification().empty());
        CHECK(early.output.find("+") != std::string::npos);

        // A stop notification can also race between the command ACK and its reply.
        Fake racing;
        racing.input = "+" + rsp::frame("T05thread:01;") +
            rsp::frame("PacketSize=4000");
        rsp::Client raceClient(racing);
        CHECK(raceClient.request("qSupported", features));
        CHECK(features == "PacketSize=4000");
        CHECK(raceClient.lastStopNotification() == "T05thread:01;");
        {
            Fake sampling;
            sampling.input="++"+rsp::frame("T05thread:01;")+rsp::frame("4142");
            rsp::Client poller(sampling);
            std::vector<uint8_t> data;
            CHECK(poller.resume("c") && poller.read(0x80520020,2,data));
            CHECK(poller.waitStop(runStop) && runStop=="T05thread:01;");
            CHECK(sampling.output==rsp::frame("c")+rsp::frame("m80520020,2")+"++");
        }

        // qXfer target.xml is fetched in bounded chunks and reassembled.
        std::string largeXml = "<target>";
        for (unsigned i = 0; i < 80; ++i) {
            largeXml += "<reg name=\"r" + std::to_string(i) +
                "\" bitsize=\"32\" regnum=\"" + std::to_string(i) + "\"/>";
        }
        largeXml += "</target>";
        CHECK(largeXml.size() > 512);
        Fake xfer;
        xfer.input = "+" + rsp::frame("qXfer:features:read+;PacketSize=4000") +
            "+" + rsp::frame("T05thread:01;") +
            "+" + rsp::frame("m" + largeXml.substr(0, 512)) +
            "+" + rsp::frame("l" + largeXml.substr(512));
        rsp::Client xc(xfer);
        CHECK(xc.initialize(features, stop));
        std::string reassembled;
        CHECK(xc.readTargetXml(reassembled) && reassembled == largeXml);
        CHECK(xfer.output.find(rsp::frame("qXfer:features:read:target.xml:0,200")) != std::string::npos);
        CHECK(xfer.output.find(rsp::frame("qXfer:features:read:target.xml:200,200")) != std::string::npos);

        // A trailing NUL seen in VirtualBox r150532's ASCII replies is padding.
        Fake nul;
        nul.input = "+" + rsp::frame(std::string("OK\0", 3));
        rsp::Client nc(nul);
        CHECK(nc.request("q", decoded) && decoded == "OK");

        // qXfer target.xml defines the register order; VBox's i386 order differs
        // from the conventional GDB order used by the fallback decoder.
        const char* names[] = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
                               "eip", "eflags", "cs", "ss", "ds", "es", "fs", "gs"};
        std::string xml = "<target><architecture>i386</architecture><feature>";
        std::vector<rsp::RegisterInfo> description;
        std::string g;
        for (unsigned i = 0; i < 16; ++i) {
            xml += "<reg name=\"" + std::string(names[i]) + "\" bitsize=\"32\" regnum=\"" +
                std::to_string(i) + "\"/>";
            if (i < 12) g += littleHex(0x100 + i, 4);
        }
        xml += "</feature></target>";
        CHECK(rsp::parseTargetXml(xml, description));
        CHECK(description.size() == 16 && description[1].name == "ebx");
        CHECK(rsp::decodeRegisterPacket(g, description, regs));
        CHECK(regs.at("eax") == 0x100 && regs.at("ebx") == 0x101 &&
              regs.at("ecx") == 0x102 && regs.at("eip") == 0x108 &&
              regs.at("eflags") == 0x109 && regs.at("ss") == 0x10b);
        CHECK(regs.find("ds") == regs.end()); // VBox's bulk g reply ends after SS.

        // Individual p<regnum> reads can recover a register omitted from g.
        Fake single;
        single.input = "+" + rsp::frame("44332211");
        rsp::Client sc(single);
        CHECK(sc.readRegister(12, 32, v) && v == 0x11223344);
        CHECK(single.output.find(rsp::frame("pc")) != std::string::npos);

        // The VirtualBox GDB stub supports standard P-packet writes. Register
        // values are encoded as target-endian bytes, not host-endian integers.
        Fake singleWrite;
        singleWrite.input = "+" + rsp::frame("OK");
        rsp::Client sw(singleWrite);
        CHECK(sw.writeRegister(12, 32, 0x12345678));
        CHECK(singleWrite.output.find(rsp::frame("Pc=78563412")) != std::string::npos);

        Fake narrowWrite;
        narrowWrite.input = "+" + rsp::frame("OK");
        rsp::Client nw(narrowWrite);
        CHECK(nw.writeRegister(7, 16, 0xabcd));
        CHECK(narrowWrite.output.find(rsp::frame("P7=cdab")) != std::string::npos);

        Fake rejectedWrite;
        rejectedWrite.input = "+" + rsp::frame("E01");
        rsp::Client rw(rejectedWrite);
        CHECK(!rw.writeRegister(12, 32, 0x12345678));
        CHECK(rw.lastError().find("reply=\"E01\"") != std::string::npos);

        Fake invalidWidth;
        rsp::Client iw(invalidWidth);
        CHECK(!iw.writeRegister(12, 128, 0));
        CHECK(invalidWidth.output.empty());
        CHECK(!iw.writeRegister(12, 16, 0x10000));
        CHECK(invalidWidth.output.empty());

        const std::string monitorText =
            "cpu0.cr0 = 0x000000008001003b\r\n"
            "cpu0.cr3 = 0x0000000000039000\n"
            "cpu0.cr2 0x0000000006064160 101072224\n"
            "cpu0.cr4 0x0000000000000699\n"
            "cpu0.mxcsr = 0x1fa0\n"
            "cpu0.xmm0 = 0x112233445566778899aabbccddeeff00\n"
            "cpu1.cr0 = 0x1234\n";
        auto consolePacket = [](const std::string& text) {
            static const char digits[] = "0123456789abcdef";
            std::string payload = "O";
            for (unsigned char c : text) {
                payload.push_back(digits[c >> 4]);
                payload.push_back(digits[c & 0x0f]);
            }
            return rsp::frame(payload);
        };
        {
            std::string guest="Guest CPUM (VCPU 0) state:\neip=80364f91 esp=0000e5d0\n"
                "cs={0008 base=0000000000000000 limit=ffffffff flags=0000c09b} dr0=00000000 dr1=00000000\n";
            for(std::string name:{"ds","es","fs","gs","ss"})
                guest+=name+"={0010 base=00000000 limit=ffffffff flags=0000c093}\n";
            guest+="gdtr=0000000080a96000:03ff idtr=0000000080a96400:07ff\n"
                   "ldtr={0000 base=00000000 limit=00000000 flags=00000000}\n"
                   "tr  ={0028 base=80a93000 limit=000020ab flags=0000008b}\n"
                   "SysEnter={cs=0008 eip=00000000 esp=00000000}\n";
            Fake packets;
            packets.input="+";
            for(size_t pos=0;pos<guest.size();pos+=4)
                packets.input+=consolePacket(guest.substr(pos,4));
            packets.input+=rsp::frame("OK")+"+"+rsp::frame("12");
            rsp::Client cpu(packets);
            std::string response;
            CHECK(cpu.monitorCommand("info cpumguest verbose",response));
            rsp::MonitorRegisters recovered;
            auto amdDump=response;
            amdDump.replace(amdDump.find("eip=80364f91"),12,"rip=fffff80080364f91");
            amdDump.replace(amdDump.find("0000000080a96000"),16,"fffff80080a96000");
            const uint64_t stopped=0xfffff80080364f91ULL;
            CHECK(!rsp::parseGuestSnapshot(amdDump,recovered));
            CHECK(rsp::parseGuestSnapshot(amdDump,recovered,&stopped,true));
            CHECK(recovered.at("gdtr_base")=="fffff80080a96000");
            CHECK(rsp::parseGuestSnapshot(response,recovered));
            CHECK(rsp::parseGuestContext(response,0x80364f91,recovered));
            CHECK(recovered.at("cs_attr")=="0000c09b" && recovered.at("tr")=="0028");
            CHECK(recovered.at("gdtr_lim")=="03ff" && recovered.at("idtr_base")=="0000000080a96400");
            CHECK(!rsp::parseGuestContext(response,0x4f91,recovered));
            CHECK(!rsp::parseGuestContext(response.substr(0,response.find("tr  =")),0x80364f91,recovered));
            CHECK(!rsp::parseGuestContext("error: VERR_FILE_NOT_FOUND",0x80364f91,recovered));
            CHECK(cpu.request("m1000,1",response) && response=="12");
        }
        {
            // Windows 7 x86, one byte at an odd address. Require a real
            // readback even when qRcmd returns OK.
            for (int scenario=0;scenario<9;++scenario) {
                Fake wire;
                const uint8_t bytes[]={0,1};
                const auto address=scenario==6?0x1000u:0x8358cb0du;
                wire.input="+"+rsp::frame(scenario==2?"E14":scenario==3?"OK":"E81");
                wire.input+="+"+rsp::frame(scenario==4?"E01":"OK");
                wire.input+="+"+rsp::frame(scenario==1?"01":scenario==8?"E14":"00");
                rsp::Client client(wire);
                size_t completed=99;
                const bool ok=client.writeWithByteFallback(address,bytes,scenario==5?2:1,completed,scenario!=7);
                CHECK(ok==(scenario==0 || scenario==3));
                CHECK(completed==(ok?1u:0u));
                const bool monitorUsed=scenario==0 || scenario==1 || scenario==4 || scenario==8;
                CHECK((wire.output.find("qRcmd,")!=std::string::npos)==monitorUsed);
                if (scenario==0) {
                    CHECK(wire.output==rsp::frame("M8358cb0d,1:00")+"+"+
                          rsp::frame("qRcmd,6562202530783833353863623064203078303020")+"+"+
                          rsp::frame("m8358cb0d,1")+"+");
                }
            }
        }
        Fake monitor;
        monitor.input = "+" + consolePacket(monitorText.substr(0, 24)) +
            consolePacket(monitorText.substr(24)) + rsp::frame("OK");
        rsp::Client monitorClient(monitor);
        monitorClient.enableTrace();
        std::string monitorOutput;
        CHECK(monitorClient.monitorCommand("info registers", monitorOutput));
        CHECK(monitorOutput == monitorText);
        CHECK(monitor.output.find(rsp::frame("qRcmd,696e666f20726567697374657273")) != std::string::npos);
        bool loggedDecodedMonitorOutput = false;
        for (const auto& event : monitorClient.traceLog())
            loggedDecodedMonitorOutput |= event.find("Monitor console output:") != std::string::npos;
        CHECK(loggedDecodedMonitorOutput);
        rsp::MonitorRegisters monitorRegs;
        CHECK(rsp::parseMonitorRegisters(monitorOutput, monitorRegs));
        CHECK(monitorRegs.at("cr0") == "000000008001003b" &&
              monitorRegs.at("cr3") == "0000000000039000" &&
              monitorRegs.at("cr2") == "0000000006064160" &&
              monitorRegs.at("cr4") == "0000000000000699" &&
              monitorRegs.at("mxcsr") == "1fa0" &&
              monitorRegs.at("xmm0") == "112233445566778899aabbccddeeff00");
        CHECK(monitorRegs.find("cpu1.cr0") == monitorRegs.end());
        uint32_t monitorValue = 0;
        std::array<uint32_t, 4> xmm{};
        const std::array<uint32_t, 4> expectedXmm = {0xddeeff00, 0x99aabbcc, 0x55667788, 0x11223344};
        CHECK(rsp::parseMonitorDword(monitorRegs, "cr0", monitorValue) && monitorValue == 0x8001003b);
        CHECK(rsp::parseMonitorDword(monitorRegs, "cr3", monitorValue) && monitorValue == 0x39000);
        CHECK(rsp::parseMonitorDword(monitorRegs, "cr2", monitorValue) && monitorValue == 0x06064160);
        CHECK(rsp::parseMonitorSse(monitorRegs, "xmm0", xmm) &&
              xmm == expectedXmm);

        const std::string debugvmRegisters =
            "cpu0.cs = 0x0008\n"
            "cpu0.cs_attr = 0x0000c09b\n"
            "cpu0.cs_base = 0x0000000000000000\n"
            "cpu0.cs_lim = 0xffffffff\n"
            "cpu0.fs = 0x0030\n"
            "cpu0.fs_attr = 0x0000c093\n"
            "cpu0.fs_base = 0x00000000ffdff000\n"
            "cpu0.fs_lim = 0x00001fff\n"
            "cpu0.mxcsr = 0x00001fa0\n"
            "cpu0.xmm4 = 0xbf2981d2685537fabee467208f64be4a\n"
            "cpu0.gdtr_base = 0x000000008003f000\n"
            "cpu0.gdtr_lim = 0x03ff\n"
            "cpu0.idtr_base = 0x000000008003f400\n"
            "cpu0.idtr_lim = 0x07ff\n"
            "cpu0.ldtr = 0x0000\n"
            "cpu0.ldtr_attr = 0x0001c000\n"
            "cpu0.ldtr_base = 0x0000000000000000\n"
            "cpu0.ldtr_lim = 0xffffffff\n"
            "cpu0.tr = 0x0028\n"
            "cpu0.tr_attr = 0x0000008b\n"
            "cpu0.tr_base = 0x0000000080042000\n"
            "cpu0.tr_lim = 0x000020ab\n"
            "cpu0.cr0 = 0x8001003b\n"
            "cpu0.cr2 = 0x0000000006064160\n"
            "cpu0.cr3 = 0x0000000000039000\n"
            "cpu0.cr4 = 0x00000699\n"
            "cpu0.dr6 = 0xffff0ff0\n"
            "cpu0.dr7 = 0x00000400\n"
            "cpu1.cr0 = 0x1234\n";
        rsp::MonitorRegisters debugvmRegs;
        CHECK(rsp::parseMonitorRegisters(debugvmRegisters, debugvmRegs));
        CHECK(debugvmRegs.at("cs_attr") == "0000c09b" &&
              debugvmRegs.at("fs_base") == "00000000ffdff000" &&
              debugvmRegs.at("gdtr_base") == "000000008003f000" &&
              debugvmRegs.at("tr_base") == "0000000080042000" &&
              debugvmRegs.find("cpu1.cr0") == debugvmRegs.end());
        CHECK(rsp::parseMonitorDword(debugvmRegs, "cr0", monitorValue) &&
              monitorValue == 0x8001003b);
        CHECK(rsp::parseMonitorDword(debugvmRegs, "fs_base", monitorValue) &&
              monitorValue == 0xffdff000);
        CHECK(rsp::parseMonitorSse(debugvmRegs, "xmm4", xmm) &&
              (xmm == std::array<uint32_t, 4>{0x8f64be4a, 0xbee46720, 0x685537fa, 0xbf2981d2}));

        const std::string vboxRegisters =
            "eax=ffdff67c ebx=ffdff000 ecx=ffdffec0 edx=80010031 esi=8089fd80 edi=89bcb020\n"
            "eip=80a76552 esp=8089d604 ebp=808a0000 iopl=0 nv up di pl nz na pe nc\n"
            "cs=0008 ss=0010 ds=0023 es=0023 fs=0030 gs=0000 efl=00000202\n"
            "cr0=80010031 cr2=00000000 cr3=00039000 cr4=000006d9\n";
        rsp::MonitorRegisters vboxMonitorRegs;
        CHECK(rsp::parseMonitorRegisters(vboxRegisters, vboxMonitorRegs));
        CHECK(vboxMonitorRegs.at("eax") == "ffdff67c" &&
              vboxMonitorRegs.at("fs") == "0030" &&
              vboxMonitorRegs.at("cr0") == "80010031" &&
              vboxMonitorRegs.at("cr3") == "00039000");
        CHECK(rsp::parseMonitorDword(vboxMonitorRegs, "cr0", monitorValue) &&
              monitorValue == 0x80010031);
        Fake vboxMonitor;
        vboxMonitor.input = "+" + consolePacket(vboxRegisters) + rsp::frame("OK");
        rsp::Client vboxMonitorClient(vboxMonitor);
        std::string vboxMonitorOutput;
        CHECK(vboxMonitorClient.monitorCommand("info registers", vboxMonitorOutput));
        CHECK(rsp::parseMonitorRegisters(vboxMonitorOutput, monitorRegs));
        CHECK(monitorRegs.at("cr0") == "80010031" && monitorRegs.at("cr3") == "00039000");

        rsp::Registers contextRegs{{"eip", 0x80a76552}};
        rsp::MonitorRegisters contextMonitor;
        bool contextMonitorAttempted = false;
        unsigned monitorReads = 0, registerReads = 0;
        const char* segmentNames[] = {"eip", "ds", "es", "fs", "gs"};
        auto readSegments = [&] {
            std::vector<uint32_t> values;
            bool okay = rsp::readRegisterGroup(
                segmentNames, 5, contextRegs, contextMonitor, contextMonitorAttempted,
                true,
                [&](rsp::MonitorRegisters& result) {
                    ++monitorReads;
                    result = {{"ds", "10"}, {"es", "10"}, {"fs", "30"}, {"gs", "0"}};
                },
                [&](const char*, uint64_t&) {
                    ++registerReads;
                    return false;
                }, values);
            CHECK(okay && values.size() == 5 && values[0] == 0x80a76552 &&
                  values[1] == 0x10 && values[2] == 0x10 &&
                  values[3] == 0x30 && values[4] == 0);
        };
        readSegments();
        readSegments();
        CHECK(monitorReads == 1 && registerReads == 0);
        contextMonitor.clear();
        contextMonitorAttempted = false;
        readSegments();
        CHECK(monitorReads == 2 && registerReads == 0);

        rsp::Registers fallbackRegs;
        rsp::MonitorRegisters partialMonitor;
        bool fallbackMonitorAttempted = false;
        unsigned fallbackMonitorReads = 0, fallbackRegisterReads = 0;
        const char* fallbackNames[] = {"ds", "fs"};
        auto readFallbackSegments = [&] {
            std::vector<uint32_t> values;
            bool okay = rsp::readRegisterGroup(
                fallbackNames, 2, fallbackRegs, partialMonitor, fallbackMonitorAttempted,
                true,
                [&](rsp::MonitorRegisters& result) {
                    ++fallbackMonitorReads;
                    result = {{"ds", "10"}};
                },
                [&](const char* name, uint64_t& value) {
                    ++fallbackRegisterReads;
                    if (std::string(name) != "fs") return false;
                    value = 0x30;
                    return true;
                }, values);
            CHECK(okay && values.size() == 2 && values[0] == 0x10 && values[1] == 0x30);
        };
        readFallbackSegments();
        readFallbackSegments();
        CHECK(fallbackMonitorReads == 1 && fallbackRegisterReads == 1);

        rsp::Registers basicContextRegs{{"eip", 0x80a76552}};
        rsp::MonitorRegisters unusedMonitor;
        bool unusedMonitorAttempted = false;
        unsigned basicMonitorReads = 0, basicRegisterReads = 0;
        auto readBasicSegments = [&] {
            std::vector<uint32_t> values;
            bool okay = rsp::readRegisterGroup(
                segmentNames, 5, basicContextRegs, unusedMonitor, unusedMonitorAttempted,
                false,
                [&](rsp::MonitorRegisters&) { ++basicMonitorReads; },
                [&](const char* name, uint64_t& value) {
                    ++basicRegisterReads;
                    if (std::string(name) == "ds") value = 0x23;
                    else if (std::string(name) == "es") value = 0x23;
                    else if (std::string(name) == "fs") value = 0x30;
                    else if (std::string(name) == "gs") value = 0;
                    else return false;
                    return true;
                }, values);
            CHECK(okay && values.size() == 5 && values[0] == 0x80a76552 &&
                  values[1] == 0x23 && values[2] == 0x23 &&
                  values[3] == 0x30 && values[4] == 0);
        };
        readBasicSegments();
        readBasicSegments();
        CHECK(basicMonitorReads == 0 && basicRegisterReads == 4);

        Fake retry;
        retry.input = "-+" + std::string("$xx#00") + rsp::frame("OK");
        rsp::Client rc(retry);
        CHECK(rc.request("q", decoded) && decoded == "OK");
        CHECK(retry.output == rsp::frame("q") + rsp::frame("q") + "-+");

        Fake dead;
        dead.input = "+";
        rsp::Client dc(dead);
        CHECK(!dc.request("g", decoded) && dead.closed && !dc.ok());

        rsp::PageCache cache;
        unsigned count = 0;
        auto reader = [&](uint64_t a, size_t n, std::vector<uint8_t>& b) {
            ++count; b.resize(n);
            for (size_t i = 0; i < n; ++i) b[i] = uint8_t(a + i);
            return true;
        };
        CHECK(cache.read(0x1ff8, 16, data, reader) && data.size() == 16 && data[0] == 248 && data[8] == 0 && count == 2);
        CHECK(cache.read(0x2002, 8, data, reader) && count == 2);
        cache.clear();
        CHECK(cache.read(0x2002, 8, data, reader) && count == 3);

        unsigned fallback = 0;
        cache.clear();
        CHECK(cache.read(0x4001, 8, data, [&](uint64_t, size_t n, std::vector<uint8_t>& b) {
            ++fallback;
            if (n == 4096) return false;
            b.assign(n, 7);
            return true;
        }) && fallback == 2 && data[0] == 7);

        std::cout << "PASS: legacy AMD64 EXDI, x86 DR contexts, data watchpoints, KdPrint capture, EXDI proxy startup control, x86 EXDI address normalization, RSP framing, async stop notifications, continue/interrupt, NUL padding, target.xml/register decoding, p-register fallback, P-register writes and errors, checksum retry, chunked reads, cache, chunked M writes, write errors and partial-write accounting\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << "\n";
        return 1;
    }
}
