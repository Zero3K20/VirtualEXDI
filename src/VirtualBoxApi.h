#pragma once

// Thin late-bound client for the VirtualBox 6.1 Main COM API.
// Using IDispatch avoids depending on a particular VBox SDK header version.
#include <windows.h>
#include <oleauto.h>
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <cstdint>
#include <cwctype>
#include <cctype>
#include <utility>

namespace vboxapi {

static const CLSID CLSID_VirtualBoxClient =
    {0xdd3fc71d, 0x26c0, 0x4fe1, {0xbf, 0x6f, 0x67, 0xf6, 0x33, 0x26, 0x5b, 0xba}};

class DispatchRef {
    IDispatch* value_ = nullptr;
public:
    DispatchRef() = default;
    ~DispatchRef() { reset(); }
    DispatchRef(const DispatchRef&) = delete;
    DispatchRef& operator=(const DispatchRef&) = delete;
    void reset(IDispatch* value = nullptr) {
        if (value_) value_->Release();
        value_ = value;
    }
    IDispatch* get() const { return value_; }
    IDispatch* operator->() const { return value_; }
    explicit operator bool() const { return value_ != nullptr; }
};

class ComApartment {
    bool uninitialize_ = false;
public:
    HRESULT initialize() {
        const HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        if (SUCCEEDED(hr)) {
            uninitialize_ = true;
            return S_OK;
        }
        // RPC_E_CHANGED_MODE means the caller already initialized this thread
        // in another apartment. COM is still initialized and usable here.
        return hr == RPC_E_CHANGED_MODE ? S_OK : hr;
    }
    ~ComApartment() { if (uninitialize_) CoUninitialize(); }
};

// Retain the first Automation error across unlock and COM teardown.
struct ConfigError {
    const wchar_t* operation = L"initialize COM";
    const wchar_t* key = nullptr;
    HRESULT code = S_OK;
    BSTR description = nullptr;
    ConfigError() = default;
    ConfigError(const ConfigError&) = delete;
    ConfigError& operator=(const ConfigError&) = delete;
    ~ConfigError() { SysFreeString(description); }
};

inline HRESULT invoke(IDispatch* object, const wchar_t* member, WORD flags,
                      VARIANT* result, VARIANTARG* arguments = nullptr,
                      UINT argumentCount = 0, ConfigError* error = nullptr) {
    if (error) error->operation = member;
    if (!object || !member) return E_POINTER;
    LPOLESTR names[1] = { const_cast<LPOLESTR>(member) };
    DISPID id = DISPID_UNKNOWN;
    HRESULT hr = object->GetIDsOfNames(IID_NULL, names, 1, LOCALE_USER_DEFAULT, &id);
    if (FAILED(hr)) return hr;

    DISPPARAMS parameters{};
    parameters.rgvarg = arguments;
    parameters.cArgs = argumentCount;
    EXCEPINFO exception{};
    UINT argumentError = 0;
    VARIANT localResult;
    VARIANT* output = result ? result : &localResult;
    VariantInit(output);
    hr = object->Invoke(id, IID_NULL, LOCALE_USER_DEFAULT, flags, &parameters,
                        output, &exception, &argumentError);
    if (error && hr == DISP_E_EXCEPTION) {
        if (exception.pfnDeferredFillIn) exception.pfnDeferredFillIn(&exception);
        error->code = exception.scode;
        error->description = exception.bstrDescription;
        exception.bstrDescription = nullptr;
    }
    if (exception.bstrSource) SysFreeString(exception.bstrSource);
    if (exception.bstrDescription) SysFreeString(exception.bstrDescription);
    if (exception.bstrHelpFile) SysFreeString(exception.bstrHelpFile);
    if (!result) VariantClear(&localResult);
    return hr;
}

inline HRESULT dispatchFromVariant(const VARIANT& value, DispatchRef& output) {
    IDispatch* dispatch = nullptr;
    HRESULT hr = E_NOINTERFACE;
    if (value.vt == VT_DISPATCH && value.pdispVal) {
        dispatch = value.pdispVal;
        dispatch->AddRef();
        hr = S_OK;
    } else if (value.vt == VT_UNKNOWN && value.punkVal) {
        hr = value.punkVal->QueryInterface(IID_IDispatch,
                                           reinterpret_cast<void**>(&dispatch));
    }
    if (SUCCEEDED(hr)) output.reset(dispatch);
    return hr;
}

inline HRESULT getDispatchProperty(IDispatch* object, const wchar_t* name,
                                   DispatchRef& output, ConfigError* error = nullptr) {
    VARIANT result{};
    HRESULT hr = invoke(object, name, DISPATCH_PROPERTYGET, &result, nullptr, 0, error);
    if (SUCCEEDED(hr)) hr = dispatchFromVariant(result, output);
    VariantClear(&result);
    return hr;
}

inline HRESULT createClient(DispatchRef& client, DispatchRef& virtualBox,
                            ConfigError* error = nullptr) {
    if (error) error->operation = L"create VirtualBoxClient";
    IDispatch* raw = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_VirtualBoxClient, nullptr,
                                  CLSCTX_INPROC_SERVER, IID_IDispatch,
                                  reinterpret_cast<void**>(&raw));
    if (FAILED(hr)) return hr;
    client.reset(raw);
    return getDispatchProperty(client.get(), L"virtualBox", virtualBox, error);
}

inline HRESULT findMachine(IDispatch* virtualBox, const std::wstring& name,
                           DispatchRef& machine, ConfigError* error = nullptr) {
    VARIANTARG argument;
    VariantInit(&argument);
    argument.vt = VT_BSTR;
    argument.bstrVal = SysAllocStringLen(name.data(), static_cast<UINT>(name.size()));
    if (!argument.bstrVal) return E_OUTOFMEMORY;
    VARIANT result{};
    HRESULT hr = invoke(virtualBox, L"findMachine", DISPATCH_METHOD, &result,
                        &argument, 1, error);
    VariantClear(&argument);
    if (SUCCEEDED(hr)) hr = dispatchFromVariant(result, machine);
    VariantClear(&result);
    return hr;
}

inline HRESULT setExtraData(IDispatch* machine, const wchar_t* key,
                            const std::wstring& value, ConfigError* error = nullptr) {
    VARIANTARG arguments[2];
    VariantInit(&arguments[0]);
    VariantInit(&arguments[1]);
    // IDispatch arguments are supplied in reverse declaration order.
    arguments[0].vt = VT_BSTR;
    arguments[0].bstrVal = SysAllocStringLen(value.data(),
                                             static_cast<UINT>(value.size()));
    arguments[1].vt = VT_BSTR;
    arguments[1].bstrVal = SysAllocString(key);
    if (!arguments[0].bstrVal || !arguments[1].bstrVal) {
        VariantClear(&arguments[0]);
        VariantClear(&arguments[1]);
        return E_OUTOFMEMORY;
    }
    HRESULT hr = invoke(machine, L"setExtraData", DISPATCH_METHOD, nullptr,
                        arguments, 2, error);
    VariantClear(&arguments[0]);
    VariantClear(&arguments[1]);
    return hr;
}

inline bool toUtf8(BSTR input, std::string& output) {
    output.clear();
    if (!input) return false;
    const UINT length = SysStringLen(input);
    if (!length) return false;
    const int required = WideCharToMultiByte(CP_UTF8, 0, input,
                                              static_cast<int>(length),
                                              nullptr, 0, nullptr, nullptr);
    if (required <= 0) return false;
    output.resize(static_cast<size_t>(required));
    return WideCharToMultiByte(CP_UTF8, 0, input, static_cast<int>(length),
                               &output[0], required, nullptr, nullptr) == required;
}

// Read a standalone CPU snapshot when getRegisters omits segment fields.
inline bool guestInfo(IDispatch* debugger,std::string& text,bool terse=false) {
    VARIANTARG args[2]{};
    args[0].vt=args[1].vt=VT_BSTR;
    args[0].bstrVal=SysAllocString(terse?L"terse":L"verbose");
    args[1].bstrVal=SysAllocString(L"cpumguest");
    VARIANT result{};
    const bool ok=args[0].bstrVal && args[1].bstrVal &&
        SUCCEEDED(invoke(debugger,L"info",DISPATCH_METHOD,&result,args,2)) &&
        result.vt==VT_BSTR && toUtf8(result.bstrVal,text);
    VariantClear(&result);
    for(auto& arg:args)VariantClear(&arg);
    return ok;
}

inline HRESULT getRegisters(IDispatch* debugger, ULONG cpuId,
                            std::map<std::string, std::string>& registers) {
    registers.clear();
    SAFEARRAY* names = nullptr;
    SAFEARRAY* values = nullptr;

    VARIANTARG arguments[3];
    for (auto& argument : arguments) VariantInit(&argument);
    // IMachineDebugger::getRegisters(cpuId, names, values), with reversed
    // IDispatch argument order and SAFEARRAY** output arguments.
    arguments[0].vt = VT_ARRAY | VT_BSTR | VT_BYREF;
    arguments[0].pparray = &values;
    arguments[1].vt = VT_ARRAY | VT_BSTR | VT_BYREF;
    arguments[1].pparray = &names;
    arguments[2].vt = VT_UI4;
    arguments[2].ulVal = cpuId;

    HRESULT hr = invoke(debugger, L"getRegisters", DISPATCH_METHOD, nullptr,
                        arguments, 3);
    for (auto& argument : arguments) VariantClear(&argument);
    if (FAILED(hr)) {
        if (names) SafeArrayDestroy(names);
        if (values) SafeArrayDestroy(values);
        return hr;
    }
    VARTYPE namesType = VT_EMPTY, valuesType = VT_EMPTY;
    if (!names || !values || SafeArrayGetDim(names) != 1 ||
        SafeArrayGetDim(values) != 1 ||
        FAILED(SafeArrayGetVartype(names, &namesType)) ||
        FAILED(SafeArrayGetVartype(values, &valuesType)) ||
        namesType != VT_BSTR || valuesType != VT_BSTR) {
        if (names) SafeArrayDestroy(names);
        if (values) SafeArrayDestroy(values);
        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    }

    LONG nameLower = 0, nameUpper = -1, valueLower = 0, valueUpper = -1;
    hr = SafeArrayGetLBound(names, 1, &nameLower);
    if (SUCCEEDED(hr)) hr = SafeArrayGetUBound(names, 1, &nameUpper);
    if (SUCCEEDED(hr)) hr = SafeArrayGetLBound(values, 1, &valueLower);
    if (SUCCEEDED(hr)) hr = SafeArrayGetUBound(values, 1, &valueUpper);
    if (FAILED(hr) || nameUpper - nameLower != valueUpper - valueLower) {
        SafeArrayDestroy(names);
        SafeArrayDestroy(values);
        return FAILED(hr) ? hr : HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    }

    for (LONG offset = 0; offset <= nameUpper - nameLower; ++offset) {
        LONG nameIndex = nameLower + offset;
        LONG valueIndex = valueLower + offset;
        BSTR nameBstr = nullptr, valueBstr = nullptr;
        HRESULT nameHr = SafeArrayGetElement(names, &nameIndex, &nameBstr);
        HRESULT valueHr = SafeArrayGetElement(values, &valueIndex, &valueBstr);
        if (SUCCEEDED(nameHr) && SUCCEEDED(valueHr)) {
            std::string rawName, rawValue;
            if (toUtf8(nameBstr, rawName) && toUtf8(valueBstr, rawValue)) {
                std::string name = rawName;
                std::transform(name.begin(), name.end(), name.begin(),
                    [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                if (name.compare(0, 5, "cpu0.") == 0) name.erase(0, 5);

                const size_t first = rawValue.find_first_not_of(" \t\r\n");
                const size_t last = rawValue.find_last_not_of(" \t\r\n");
                if (first != std::string::npos) {
                    std::string value = rawValue.substr(first, last - first + 1);
                    if (value.compare(0, 2, "0x") == 0 ||
                        value.compare(0, 2, "0X") == 0)
                        value.erase(0, 2);
                    std::transform(value.begin(), value.end(), value.begin(),
                        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                    const bool hexadecimal = !value.empty() && value.size() <= 32 &&
                        std::all_of(value.begin(), value.end(), [](unsigned char c) {
                            return (c >= '0' && c <= '9') ||
                                   (c >= 'a' && c <= 'f');
                        });
                    if (hexadecimal && !name.empty()) registers[name] = value;
                }
            }
        }
        if (nameBstr) SysFreeString(nameBstr);
        if (valueBstr) SysFreeString(valueBstr);
        if (FAILED(nameHr)) { hr = nameHr; break; }
        if (FAILED(valueHr)) { hr = valueHr; break; }
    }
    SafeArrayDestroy(names);
    SafeArrayDestroy(values);
    if (FAILED(hr)) registers.clear();
    return SUCCEEDED(hr) && !registers.empty()
        ? S_OK : (FAILED(hr) ? hr : HRESULT_FROM_WIN32(ERROR_NOT_FOUND));
}

inline bool ownsConnection(IDispatch* machine, DWORD pid, DWORD* observed=nullptr) {
    VARIANT value{};
    HRESULT hr = invoke(machine, L"sessionPID", DISPATCH_PROPERTYGET, &value);
    if (SUCCEEDED(hr)) hr = VariantChangeType(&value, &value, 0, VT_UI4);
    if (observed) *observed=SUCCEEDED(hr)?value.ulVal:0;
    const bool match = SUCCEEDED(hr) && pid && value.ulVal == pid;
    VariantClear(&value);
    return match;
}

inline HRESULT machineByPid(IDispatch* box, DWORD pid, DispatchRef& machine) {
    if (!pid) return HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
    VARIANT list{};
    HRESULT hr = invoke(box, L"machines", DISPATCH_PROPERTYGET, &list);
    if (SUCCEEDED(hr)) {
        SAFEARRAY* array = (list.vt & (VT_ARRAY | VT_BYREF)) == VT_ARRAY ? list.parray : nullptr;
        const VARTYPE type = list.vt & VT_TYPEMASK;
        LONG first = 0, last = -1;
        if (!array || SafeArrayGetDim(array) != 1 ||
            (type != VT_DISPATCH && type != VT_UNKNOWN && type != VT_VARIANT))
            hr = DISP_E_TYPEMISMATCH;
        if (SUCCEEDED(hr)) hr = SafeArrayGetLBound(array, 1, &first);
        if (SUCCEEDED(hr)) hr = SafeArrayGetUBound(array, 1, &last);
        for (LONG i = first; SUCCEEDED(hr) && i <= last; ++i) {
            VARIANT entry{};
            entry.vt = type == VT_VARIANT ? VT_EMPTY : type;
            void* dest = type == VT_VARIANT ? static_cast<void*>(&entry)
                : type == VT_DISPATCH ? static_cast<void*>(&entry.pdispVal)
                                      : static_cast<void*>(&entry.punkVal);
            hr = SafeArrayGetElement(array, &i, dest);
            DispatchRef candidate;
            if (SUCCEEDED(hr)) hr = dispatchFromVariant(entry, candidate);
            VariantClear(&entry);
            if (SUCCEEDED(hr) && ownsConnection(candidate.get(), pid)) {
                if (machine) { hr = HRESULT_FROM_WIN32(ERROR_DUP_NAME); break; }
                candidate->AddRef();
                machine.reset(candidate.get());
            }
        }
    }
    VariantClear(&list);
    if (FAILED(hr)) return hr;
    return machine ? S_OK : HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
}

inline HRESULT setRegister(IDispatch* debugger, const std::string& name, uint64_t value) {
    const std::wstring wideName(name.begin(), name.end());
    wchar_t data[24]{};
    _snwprintf_s(data, _countof(data), _TRUNCATE, L"0x%llx",
                 static_cast<unsigned long long>(value));
    VARIANTARG args[3]{};
    args[0].vt = args[1].vt = VT_BSTR;
    args[0].bstrVal = SysAllocString(data);
    args[1].bstrVal = SysAllocString(wideName.c_str());
    args[2].vt = VT_UI4;
    args[2].ulVal = 0; // CPU 0, as for getRegisters.
    HRESULT hr = args[0].bstrVal && args[1].bstrVal
        ? invoke(debugger, L"setRegister", DISPATCH_METHOD, nullptr, args, 3)
        : E_OUTOFMEMORY;
    VariantClear(&args[0]);
    VariantClear(&args[1]);
    return hr;
}

inline HRESULT lockShared(IDispatch* machine, IDispatch* session, ConfigError* error = nullptr) {
    VARIANTARG lockArguments[2];
    VariantInit(&lockArguments[0]);
    VariantInit(&lockArguments[1]);
    lockArguments[0].vt = VT_I4;
    lockArguments[0].lVal = 1; // LockType_Shared: also valid for powered-off VMs.
    lockArguments[1].vt = VT_DISPATCH;
    lockArguments[1].pdispVal = session;
    session->AddRef();
    HRESULT hr = invoke(machine, L"lockMachine", DISPATCH_METHOD, nullptr,
                lockArguments, 2, error);
    VariantClear(&lockArguments[0]);
    VariantClear(&lockArguments[1]);
    return hr;
}

template<class Operation>
inline HRESULT withDebugger(const std::wstring& machineName, DWORD pid, Operation operation,
                            DWORD* mismatch=nullptr) {
    if (!pid) return HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
    ComApartment apartment;
    HRESULT hr = apartment.initialize();
    if (FAILED(hr)) return hr;

    DispatchRef client, virtualBox, machine, session, console, debugger;
    hr = createClient(client, virtualBox);
    if (FAILED(hr)) return hr;
    hr = machineName.empty() ? machineByPid(virtualBox.get(), pid, machine)
                             : findMachine(virtualBox.get(), machineName, machine);
    DWORD observed=0;
    if (SUCCEEDED(hr) && !ownsConnection(machine.get(), pid, &observed)) {
        if (mismatch) *mismatch=observed;
        return E_ACCESSDENIED;
    }
    if (FAILED(hr)) return hr;
    hr = getDispatchProperty(client.get(), L"session", session);
    if (FAILED(hr)) return hr;

    hr = lockShared(machine.get(), session.get());
    if (FAILED(hr)) return hr;

    HRESULT result = getDispatchProperty(session.get(), L"console", console);
    if (SUCCEEDED(result))
        result = getDispatchProperty(console.get(), L"debugger", debugger);
    if (SUCCEEDED(result) && !ownsConnection(machine.get(), pid)) result = E_ACCESSDENIED;
    try {
        if (SUCCEEDED(result)) result = operation(debugger.get());
    } catch (...) {
        invoke(session.get(), L"unlockMachine", DISPATCH_METHOD, nullptr);
        throw;
    }

    const HRESULT unlockHr = invoke(session.get(), L"unlockMachine",
                                    DISPATCH_METHOD, nullptr);
    if (FAILED(unlockHr) && SUCCEEDED(result)) result = unlockHr;
    return result;
}

inline HRESULT configureMachine(const std::wstring& machineName, ULONG port,
                                ConfigError* error = nullptr) {
    if (machineName.empty() || port == 0 || port > 65535) return E_INVALIDARG;
    ComApartment apartment;
    HRESULT hr = apartment.initialize();
    if (FAILED(hr)) return hr;

    DispatchRef client, virtualBox, machine, session, writable;
    hr = createClient(client, virtualBox, error);
    if (FAILED(hr)) return hr;
    hr = findMachine(virtualBox.get(), machineName, machine, error);
    if (FAILED(hr)) return hr;

    // These are the VM-specific ExtraData entries equivalent to the old
    // setextradata setup instructions. GDB settings are consumed at VM startup.
    const std::pair<const wchar_t*, std::wstring> settings[] = {
        {L"VBoxInternal/DBGC/gdb/Provider", L"TCP"},
        {L"VBoxInternal/DBGC/gdb/StubType", L"Gdb"},
        {L"VBoxInternal/DBGC/gdb/Port", std::to_wstring(port)},
        {L"GUI/Dbg/Enabled", L"true"}
    };
    // findMachine returns the immutable registered machine. VBoxManage
    // setextradata uses the session machine obtained after a shared lock.
    hr = getDispatchProperty(client.get(), L"session", session, error);
    if (FAILED(hr)) return hr;
    hr = lockShared(machine.get(), session.get(), error);
    if (FAILED(hr)) return hr;

    hr = getDispatchProperty(session.get(), L"machine", writable, error);
    if (SUCCEEDED(hr)) {
        for (const auto& setting : settings) {
            if (error) error->key = setting.first;
            hr = setExtraData(writable.get(), setting.first, setting.second, error);
            if (FAILED(hr)) break;
            if (error) error->key = nullptr;
        }
    }
    writable.reset();
    const HRESULT unlock = invoke(session.get(), L"unlockMachine", DISPATCH_METHOD,
                                  nullptr, nullptr, 0, SUCCEEDED(hr) ? error : nullptr);
    return FAILED(hr) ? hr : unlock;
}

} // namespace vboxapi
