#pragma once
// IPv4 loopback only; no remote unauthenticated debugging endpoints.
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <iphlpapi.h>
#ifdef _MSC_VER
#pragma comment(lib, "iphlpapi.lib")
#endif
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <poll.h>
#include <sys/time.h>
#include <cerrno>
#endif
#include "Rsp.h"
#include <atomic>
#include <cstddef>
#include <mutex>
namespace rsp {
class TcpStream final:public Stream {
#ifdef _WIN32
    using Sock=SOCKET; static constexpr Sock invalid=INVALID_SOCKET;
    bool started=false;
    bool quickAck=false;
#else
    using Sock=int; static constexpr Sock invalid=-1;
#endif
    std::mutex sendMutex;
    std::atomic<Sock> sock{invalid};
    char buffer[8192]{};size_t pos=0,end=0;
public:
    TcpStream()=default;
    TcpStream(const TcpStream&)=delete;TcpStream& operator=(const TcpStream&)=delete;
    ~TcpStream(){close();
#ifdef _WIN32
        if(started)WSACleanup();
#endif
    }
#ifdef _WIN32
    // Include bytes already read ahead while accepting the continue ACK.
    int pollRun(long milliseconds) const {
        if(pos<end)return 1;
        const SOCKET active=sock.load();
        if(active==invalid)return -1;
        fd_set ready;
        FD_ZERO(&ready);
        FD_SET(active,&ready);
        timeval timeout{milliseconds/1000,(milliseconds%1000)*1000};
        return select(0,&ready,nullptr,nullptr,&timeout);
    }
    bool immediateAck() const {return quickAck;}
    // Match the server half of this exact connection, including our ephemeral port.
    DWORD peerPid() const {
        const SOCKET active = sock.load();
        sockaddr_in local{}, peer{};
        int length = sizeof(local);
        if (active == invalid ||
            getsockname(active, reinterpret_cast<sockaddr*>(&local), &length) ||
            getpeername(active, reinterpret_cast<sockaddr*>(&peer), &length)) return 0;

        // Supply a real first row even on the sizing call. Connections can
        // change between attempts, so keep the bounded resize loop.
        std::vector<DWORD> rows(256);
        DWORD bytes = static_cast<DWORD>(rows.size()*sizeof(DWORD));
        for (int attempt = 0; attempt < 4; ++attempt) {
            if (bytes < sizeof(MIB_TCPTABLE) || bytes < sizeof(MIB_TCPTABLE_OWNER_PID)) return 0;
            const DWORD status = GetExtendedTcpTable(rows.data(),
                &bytes, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
            if (status == ERROR_INSUFFICIENT_BUFFER) {
                rows.resize(bytes / sizeof(DWORD) + 1);
                continue;
            }
            if (status != NO_ERROR) return 0;
            auto table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(rows.data());
            const auto capacity = rows.size()*sizeof(DWORD);
            if (table->dwNumEntries > (capacity - offsetof(MIB_TCPTABLE_OWNER_PID,table)) /
                                      sizeof(MIB_TCPROW_OWNER_PID)) return 0;
            for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                const auto& row = table->table[i];
                if (row.dwState == MIB_TCP_STATE_ESTAB &&
                    row.dwLocalAddr == peer.sin_addr.s_addr && row.dwLocalPort == peer.sin_port &&
                    row.dwRemoteAddr == local.sin_addr.s_addr && row.dwRemotePort == local.sin_port)
                    return row.dwOwningPid;
            }
            break;
        }
        return 0;
    }
#endif
    bool open(unsigned port){close();pos=end=0;if(!port||port>65535)return false;
#ifdef _WIN32
        if(!started){WSADATA w;if(WSAStartup(MAKEWORD(2,2),&w))return false;started=true;}
#endif
        Sock connected=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);if(connected==invalid)return false;
        sock.store(connected);
        int yes=1;setsockopt(sock,IPPROTO_TCP,TCP_NODELAY,reinterpret_cast<const char*>(&yes),sizeof(yes));
#ifdef _WIN32
        DWORD ms=5000;setsockopt(sock,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&ms),sizeof(ms));setsockopt(sock,SOL_SOCKET,SO_SNDTIMEO,reinterpret_cast<const char*>(&ms),sizeof(ms));
#else
        timeval tv{5,0};setsockopt(sock,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));setsockopt(sock,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
#endif
        sockaddr_in a{};a.sin_family=AF_INET;a.sin_port=htons(static_cast<unsigned short>(port));a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
        if(connect(connected,reinterpret_cast<sockaddr*>(&a),sizeof(a))!=0){close();return false;}
#if defined(_WIN32) && defined(SIO_TCP_SET_ACK_FREQUENCY)
        // VBox can send the RSP '+' and its reply in separate small writes.
        // TCP_NODELAY on our end only controls our own outgoing packets.
        DWORD frequency=1,returned=0;
        quickAck=WSAIoctl(connected,SIO_TCP_SET_ACK_FREQUENCY,&frequency,sizeof(frequency),
                         nullptr,0,&returned,nullptr,nullptr)==0;
#endif
        return true;
    }
    void close() override {Sock closing=sock.exchange(invalid);if(closing!=invalid){
#ifdef _WIN32
        shutdown(closing,SD_BOTH);closesocket(closing);
#else
        shutdown(closing,SHUT_RDWR);::close(closing);
#endif
        }
    }
    bool sendAll(const std::string& s) override {std::lock_guard<std::mutex> lock(sendMutex);Sock active=sock.load();if(active==invalid)return false;size_t sent=0;while(sent<s.size()){
#ifdef _WIN32
        int n=send(active,s.data()+sent,static_cast<int>(s.size()-sent),0);
#else
        auto n=send(active,s.data()+sent,s.size()-sent,MSG_NOSIGNAL);
#endif
        if(n<=0)return false;
        sent+=static_cast<size_t>(n);}return true;
    }
    bool receive(char& c) override {Sock active=sock.load();if(active==invalid)return false;if(pos==end){auto n=recv(active,buffer,sizeof(buffer),0);if(n<=0)return false;pos=0;end=static_cast<size_t>(n);}c=buffer[pos++];return true;}
    bool idle(unsigned ms) {
        Sock active=sock.load();
        if(active==invalid || pos!=end)return false;
#ifdef _WIN32
        WSAPOLLFD fd{active,POLLRDNORM,0};
        return WSAPoll(&fd,1,static_cast<int>(ms))==0;
#else
        pollfd fd{active,POLLIN,0};
        return poll(&fd,1,static_cast<int>(ms))==0;
#endif
    }
    bool receiveRun(char& c) override {
        for(;;){
            if(receive(c))return true;
            if(sock.load()==invalid)return false;
#ifdef _WIN32
            int error=WSAGetLastError();
            if(error==WSAETIMEDOUT||error==WSAEWOULDBLOCK||error==WSAEINTR)continue;
#else
            if(errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR)continue;
#endif
            return false;
        }
    }
};
}
