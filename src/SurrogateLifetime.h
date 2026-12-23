#pragma once
#include <cstddef>

namespace exdi {
// Access under the server lifetime lock. COM can release the object before
// the debugger exits, or keep its RPC references long after process death.
class SurrogateLifetime {
    std::size_t clients=0, locks=0;
    bool closing=false;
public:
    struct Client { bool active=false; };
    bool enter(Client& client) {
        if (closing || client.active) return false;
        client.active=true;
        ++clients;
        return true;
    }
    void leave(Client& client) {
        if (!client.active) return;
        client.active=false;
        --clients;
    }
    bool lockServer(bool acquire) {
        if (acquire) {
            if (closing) return false;
            ++locks;
        } else if (locks) --locks;
        return true;
    }
    bool locked() const { return locks!=0; }
    bool beginShutdown() {
        if (closing || clients || locks) return false;
        closing=true;
        return true;
    }
    void failedShutdown() { closing=false; }
};

inline bool imageNamed(const wchar_t* path,const wchar_t* expected) {
    const wchar_t* leaf=path;
    for (auto p=path;*p;++p) if (*p==L'\\' || *p==L'/') leaf=p+1;
    while (*leaf) {
        wchar_t c=*leaf++;
        if (c>=L'A' && c<=L'Z') c+=L'a'-L'A';
        if (c!=*expected++) return false;
    }
    return !*expected;
}
} // namespace exdi
