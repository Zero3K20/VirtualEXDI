#ifdef NDEBUG
#undef NDEBUG
#endif
#include "../src/Paging.h"
#include "../src/ElfCore.h"
#include <cassert>
#include <iostream>
#include <map>
int main(){
  using namespace exdivbox;
  std::vector<unsigned char> ram(0x10000);
  auto put=[&](size_t a,uint64_t v,unsigned n){for(unsigned i=0;i<n;++i)ram[a+i]=static_cast<unsigned char>(v>>(8*i));};
  auto read=[&](uint64_t a,void* d,size_t n){if(a>ram.size()||n>ram.size()-a)return false;memcpy(d,ram.data()+a,n);return true;};
  uint64_t pa=0;
  assert(translate(Paging{0,0,0,false},0x1234,pa,read)&&pa==0x1234);
  put(0x1000,0x2001,4);put(0x2004,0x9001,4);
  assert(translate(Paging{1ULL<<31,0x1000,0,false},0x1234,pa,read)&&pa==0x9234);
  assert(!translate(Paging{1ULL<<31,0x1000,0,false},0x2234,pa,read));
  put(0x1000,0x2001,8);put(0x2000,0x3001,8);put(0x3008,0x9001,8);
  assert(translate(Paging{1ULL<<31,0x1000,32,false},0x1234,pa,read)&&pa==0x9234);
  put(0x3000,0x4001,8);put(0x4008,0x9001,8);
  assert(translate(Paging{1ULL<<31,0x1000,32,true},0x1234,pa,read)&&pa==0x9234);
  assert(!translate(Paging{1ULL<<31,0x1000,32,true},0x0000800000001234ULL,pa,read));
  put(0x3000,0x200081,8);
  assert(translate(Paging{1ULL<<31,0x1000,32,true},0x1234,pa,read)&&pa==0x201234);
  std::fill(ram.begin(),ram.end(),0);memcpy(ram.data(),"\x7f" "ELF",4);ram[4]=2;ram[5]=1;ram[6]=1;
  put(16,4,2);put(32,64,8);put(54,56,2);put(56,1,2);put(64,1,4);put(72,0x1000,8);put(88,0x8000,8);put(96,4096,8);put(104,4096,8);ram[0x1000]=42;
  std::vector<Segment> s;assert(parseCore(ram.size(),read,s));unsigned char b=0;assert(readCore(s,0x8000,&b,1,read)&&b==42);assert(!readCore(s,0x9000,&b,1,read));
  put(96,0xffffffffffffffffULL,8);assert(!parseCore(ram.size(),read,s));
  std::cout<<"Paging and ELF core tests passed\n";
}
