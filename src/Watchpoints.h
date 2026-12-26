#pragma once
#include "Rsp.h"

namespace exdi {
struct WatchSpec {
    uint32_t address=0;
    unsigned bytes=0;
    bool access=false;
    bool valid() const {
        return (bytes==1 || bytes==2 || bytes==4) && !(address&(bytes-1));
    }
    bool same(const WatchSpec& other) const {
        return address==other.address && bytes==other.bytes && access==other.access;
    }
    std::string packet(bool insert) const {
        return std::string(insert?"Z":"z")+(access?"4,":"2,")+rsp::hex(address)+","+rsp::hex(bytes);
    }
};

class Watchpoints {
    std::array<WatchSpec,4> active{};
public:
    unsigned available() const {
        unsigned count=0;
        for(const auto& w:active)if(!w.bytes)++count;
        return count;
    }
    bool armed() const {return available()!=active.size();}
    enum class Result { Ok, Invalid, Duplicate, Full, Rejected, Transport };
    Result change(rsp::Client& client,WatchSpec spec,bool insert) {
        if(!spec.valid())return Result::Invalid;
        WatchSpec* slot=nullptr;
        for(auto& w:active){
            if(w.same(spec)){
                if(insert)return Result::Duplicate;
                slot=&w;
                break;
            }
            if(insert && !w.bytes && !slot)slot=&w;
        }
        if(!slot)return insert?Result::Full:Result::Invalid;
        std::string reply;
        if(!client.request(spec.packet(insert),reply))return Result::Transport;
        if(reply!="OK")return Result::Rejected;
        *slot=insert?spec:WatchSpec{};
        return Result::Ok;
    }
    void clear(rsp::Client& client) {
        for(auto& w:active)if(w.bytes && client.ok())change(client,w,false);
    }
    bool hit(const std::string& stop,bool interrupted) const {
        if(!armed() || (stop.compare(0,3,"T05") && stop!="S05"))return false;
        // Some stubs identify the watched address. VirtualBox also sends
        // plain T05thread:... traps with no breakpoint ID.
        for(size_t i=3;i<stop.size();){
            const auto end=stop.find(';',i);
            const auto field=stop.substr(i,end-i);
            if(field.compare(0,8,"swbreak:")==0 || field.compare(0,8,"hwbreak:")==0)return false;
            if(field.compare(0,6,"watch:")==0 || field.compare(0,7,"awatch:")==0 ||
               field.compare(0,7,"rwatch:")==0){
                const auto start=field.find(':')+1;
                if(start==field.size())return false;
                uint64_t address=0;
                for(size_t j=start;j<field.size();++j){
                    int digit=rsp::nibble(field[j]);
                    if(digit<0 || address>0xfffffff)return false;
                    address=address*16+digit;
                }
                for(const auto& w:active)
                    if(w.bytes && address>=w.address && address-w.address<w.bytes)return true;
                return false;
            }
            if(end==std::string::npos)break;
            i=end+1;
        }
        return !interrupted;
    }
};
}
