#pragma once
// Included by the legacy server after its ABI declarations and COM helpers.
class DataBreakpoint final : public IeXdiDataBreakpoint {
    volatile LONG refs=1;
    std::weak_ptr<GdbBackend> owner;
    std::mutex gate;
    bool enabled=false,deleted=false;
public:
    const exdi::WatchSpec spec;
    const ADDRESS_TYPE address,mask;
    const BYTE width;
    const DWORD data,dataMask;
    DataBreakpoint(const std::shared_ptr<GdbBackend>& backend,exdi::WatchSpec watch,
                   ADDRESS_TYPE addr,ADDRESS_TYPE addrMask,BYTE bits,DWORD value,DWORD valueMask)
        :owner(backend),spec(watch),address(addr),mask(addrMask),width(bits),data(value),dataMask(valueMask){
        InterlockedIncrement(&objects);
    }
    ~DataBreakpoint(){InterlockedDecrement(&objects);}
    API QueryInterface(REFIID iid,void** out) override {
        if(!out)return E_POINTER;
        *out=nullptr;
        if(iid!=IID_IUnknown && iid!=__uuidof(IeXdiDataBreakpoint))return E_NOINTERFACE;
        *out=static_cast<IeXdiDataBreakpoint*>(this);AddRef();return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override {return InterlockedIncrement(&refs);}
    ULONG STDMETHODCALLTYPE Release() override {auto n=InterlockedDecrement(&refs);if(!n)delete this;return n;}
    API GetAttributes(ADDRESS_TYPE* addr,ADDRESS_TYPE* addrMask,DWORD* value,DWORD* valueMask,
        BYTE* bits,MEM_TYPE* type,BYTE* space,DATA_ACCESS_TYPE* access,DWORD* bypass,DWORD* skipped,BOOL* on) override {GUARDED(
        if(!addr||!addrMask||!value||!valueMask||!bits||!type||!space||!access||!bypass||!skipped||!on)return E_POINTER;
        std::lock_guard<std::mutex> lock(gate);
        *addr=address;*addrMask=mask;*value=data;*valueMask=dataMask;*bits=width;
        *type=mtVirtual;*space=0;*access=spec.access?daBoth:daWrite;
        *bypass=*skipped=0;*on=enabled && !owner.expired();
        return S_OK;
    )}
    HRESULT change(bool on,bool remove){
        std::lock_guard<std::mutex> lock(gate);
        auto backend=owner.lock();
        if(deleted || !backend)return E_UNEXPECTED;
        if(on!=enabled){
            auto hr=backend->changeWatch(spec,on);
            if(FAILED(hr))return hr;
            enabled=on;
        }
        deleted=remove;
        return S_OK;
    }
    API SetState(BOOL on,BOOL) override {GUARDED(return change(on!=FALSE,false);)}
};

using DataList=std::vector<std::shared_ptr<DataBreakpoint>>;
class DataEnumerator final : public IeXdiEnumDataBreakpoint {
    volatile LONG refs=1;
    DataList entries;
    size_t index=0;
    std::mutex gate;
public:
    explicit DataEnumerator(DataList list):entries(std::move(list)){InterlockedIncrement(&objects);}
    ~DataEnumerator(){InterlockedDecrement(&objects);}
    API QueryInterface(REFIID iid,void** out) override {
        if(!out)return E_POINTER;
        *out=nullptr;
        if(iid!=IID_IUnknown && iid!=__uuidof(IeXdiEnumDataBreakpoint))return E_NOINTERFACE;
        *out=static_cast<IeXdiEnumDataBreakpoint*>(this);AddRef();return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override {return InterlockedIncrement(&refs);}
    ULONG STDMETHODCALLTYPE Release() override {auto n=InterlockedDecrement(&refs);if(!n)delete this;return n;}
    API Next(DWORD count,IeXdiDataBreakpoint** out,DWORD* got) override {GUARDED(
        if(!got || (count && !out))return E_POINTER;
        std::lock_guard<std::mutex> lock(gate);
        *got=0;
        while(*got<count && index<entries.size()){
            auto item=entries[index++].get();
            item->AddRef();
            out[(*got)++]=item;
        }
        return *got==count?S_OK:S_FALSE;
    )}
    API Skip(DWORD count) override {GUARDED(
        std::lock_guard<std::mutex> lock(gate);
        const auto n=(std::min)(size_t(count),entries.size()-index);
        index+=n;return n==count?S_OK:S_FALSE;
    )}
    API Reset() override {GUARDED(std::lock_guard<std::mutex> lock(gate);index=0;return S_OK;)}
    API GetCount(DWORD* count) override {
        if(!count)return E_POINTER;
        *count=static_cast<DWORD>(entries.size());return S_OK;
    }
    API GetNext(IeXdiDataBreakpoint** out) override {
        if(!out)return E_POINTER;
        *out=nullptr;DWORD got=0;return Next(1,out,&got);
    }
    HRESULT setAll(BOOL enabled){
        for(auto& item:entries){
            auto hr=item->SetState(enabled,FALSE);
            if(FAILED(hr))return hr;
        }
        return S_OK;
    }
    API DisableAll() override {return setAll(FALSE);}
    API EnableAll() override {return setAll(TRUE);}
};
