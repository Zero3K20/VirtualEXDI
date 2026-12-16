#pragma once
// IPv4 loopback only; no remote unauthenticated debugging endpoints.
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <sys/time.h>
#endif
#include "Rsp.h"
namespace rsp {
class TcpStream final:public Stream {
#ifdef _WIN32
    using Sock=SOCKET; static constexpr Sock invalid=INVALID_SOCKET;
    bool started=false;
#else
    using Sock=int; static constexpr Sock invalid=-1;
#endif
    Sock sock=invalid;
    char buffer[8192];size_t pos=0,end=0;
public:
    TcpStream()=default;
    TcpStream(const TcpStream&)=delete;TcpStream& operator=(const TcpStream&)=delete;
    ~TcpStream(){close();
#ifdef _WIN32
        if(started)WSACleanup();
#endif
    }
    bool open(unsigned port){close();if(!port||port>65535)return false;
#ifdef _WIN32
        if(!started){WSADATA w;if(WSAStartup(MAKEWORD(2,2),&w))return false;started=true;}
#endif
        sock=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);if(sock==invalid)return false;
        int yes=1;setsockopt(sock,IPPROTO_TCP,TCP_NODELAY,reinterpret_cast<const char*>(&yes),sizeof(yes));
#ifdef _WIN32
        DWORD ms=5000;setsockopt(sock,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&ms),sizeof(ms));setsockopt(sock,SOL_SOCKET,SO_SNDTIMEO,reinterpret_cast<const char*>(&ms),sizeof(ms));
#else
        timeval tv{5,0};setsockopt(sock,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));setsockopt(sock,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
#endif
        sockaddr_in a{};a.sin_family=AF_INET;a.sin_port=htons(static_cast<unsigned short>(port));a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
        if(connect(sock,reinterpret_cast<sockaddr*>(&a),sizeof(a))!=0){close();return false;}return true;
    }
    void close() override {if(sock!=invalid){
#ifdef _WIN32
        closesocket(sock);
#else
        ::close(sock);
#endif
        sock=invalid;}pos=end=0;
    }
    bool sendAll(const std::string& s) override {if(sock==invalid)return false;size_t sent=0;while(sent<s.size()){
#ifdef _WIN32
        int n=send(sock,s.data()+sent,static_cast<int>(s.size()-sent),0);
#else
        auto n=send(sock,s.data()+sent,s.size()-sent,MSG_NOSIGNAL);
#endif
        if(n<=0)return false;
        sent+=static_cast<size_t>(n);}return true;
    }
    bool receive(char& c) override {if(sock==invalid)return false;if(pos==end){auto n=recv(sock,buffer,sizeof(buffer),0);if(n<=0)return false;pos=0;end=static_cast<size_t>(n);}c=buffer[pos++];return true;}
};
}
