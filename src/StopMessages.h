#pragma once
#include <cstdint>
#include <string>

namespace exdi {
// Display metadata only. A requested halt is already in progress and must
// never cause the proxy to send a second interrupt.
enum class StopNotice { None, Kernel, Manual, BugCheck, InlineAssert, Assert };
inline bool needsInterrupt(StopNotice notice){
    return notice==StopNotice::Kernel || notice==StopNotice::InlineAssert ||
           notice==StopNotice::Assert;
}

inline constexpr char manualBreakBanner[] =
    "\n*******************************************************************************\n"
    "*                                                                             *\n"
    "*                 THIS IS NOT A BUG OR A SYSTEM CRASH                         *\n"
    "*                                                                             *\n"
    "*   The debugger requested a manual break.                                    *\n"
    "*   In WinDbg, CTRL+BREAK or Debug > Break interrupts the target.             *\n"
    "*   In the console kernel debugger, use CTRL+C.                               *\n"
    "*                                                                             *\n"
    "*   To continue execution, type g and press Enter.                            *\n"
    "*                                                                             *\n"
    "*******************************************************************************";

template<class Word>
inline std::string bugCheckBanner(uint32_t code,const Word (&args)[4],bool wide){
    auto hex=[](uint64_t value,unsigned digits){
        std::string result(digits,'0');
        while(digits){
            result[--digits]="0123456789ABCDEF"[value&15];
            value>>=4;
        }
        return "0x"+result;
    };
    std::string text="\n*** Fatal System Error: "+hex(code,8)+"\n                       (";
    for(unsigned i=0;i<4;++i){
        if(i)text+=", ";
        text+=hex(args[i],wide?16:8);
    }
    return text+")";
}
inline std::string bugCheckBanner(const uint32_t (&words)[5]){
    const uint32_t args[]={words[1],words[2],words[3],words[4]};
    return bugCheckBanner(words[0],args,false);
}
}
