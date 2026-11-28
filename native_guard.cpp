// Windows Filtering Platform guard. Persistent filters are scoped to FreeVPN's own sublayer.
// Copyright Wiktor Laskowski. Experimental; validate enforcement on real Windows before use.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <fwpmu.h>
#include <rpc.h>
#include <cstdio>
#include <vector>
#include <string>
#include <stdexcept>
#pragma comment(lib,"fwpuclnt.lib")
#pragma comment(lib,"iphlpapi.lib")
#pragma comment(lib,"ws2_32.lib")
#pragma comment(lib,"rpcrt4.lib")
static const GUID sub={0x4bd4bc65,0x5221,0x4e9d,{0xa1,0x2c,0x1d,0x69,0x82,0x46,0x56,0x01}};
static HANDLE engine=nullptr;
static void ck(DWORD code,const char* op){if(code){char s[128];sprintf_s(s,"%s failed (0x%08lx)",op,code);throw std::runtime_error(s);}}
static FWPM_FILTER_CONDITION0 u32(const GUID& field,UINT32 value){FWPM_FILTER_CONDITION0 c{};c.fieldKey=field;c.matchType=FWP_MATCH_EQUAL;c.conditionValue.type=FWP_UINT32;c.conditionValue.uint32=value;return c;}
static FWPM_FILTER_CONDITION0 u16(const GUID& field,UINT16 value){FWPM_FILTER_CONDITION0 c{};c.fieldKey=field;c.matchType=FWP_MATCH_EQUAL;c.conditionValue.type=FWP_UINT16;c.conditionValue.uint16=value;return c;}
static FWPM_FILTER_CONDITION0 u8(const GUID& field,UINT8 value){FWPM_FILTER_CONDITION0 c{};c.fieldKey=field;c.matchType=FWP_MATCH_EQUAL;c.conditionValue.type=FWP_UINT8;c.conditionValue.uint8=value;return c;}
static FWPM_FILTER_CONDITION0 iface(UINT64* value){FWPM_FILTER_CONDITION0 c{};c.fieldKey=FWPM_CONDITION_IP_LOCAL_INTERFACE;c.matchType=FWP_MATCH_EQUAL;c.conditionValue.type=FWP_UINT64;c.conditionValue.uint64=value;return c;}
static FWPM_FILTER_CONDITION0 loopback(){auto c=u32(FWPM_CONDITION_FLAGS,FWP_CONDITION_FLAG_IS_LOOPBACK);c.matchType=FWP_MATCH_FLAGS_ALL_SET;return c;}
static FWPM_FILTER_CONDITION0 appid(FWP_BYTE_BLOB* v){FWPM_FILTER_CONDITION0 c{};c.fieldKey=FWPM_CONDITION_ALE_APP_ID;c.matchType=FWP_MATCH_EQUAL;c.conditionValue.type=FWP_BYTE_BLOB_TYPE;c.conditionValue.byteBlob=v;return c;}
static void add(const GUID& layer, bool allow, UINT8 weight,std::vector<FWPM_FILTER_CONDITION0> cond){FWPM_FILTER0 f{};f.displayData.name=const_cast<wchar_t*>(allow?L"FreeVPN tunnel exception":L"FreeVPN fail-closed block");f.layerKey=layer;f.subLayerKey=sub;f.flags=FWPM_FILTER_FLAG_PERSISTENT;f.weight.type=FWP_UINT8;f.weight.uint8=weight;f.action.type=allow?FWP_ACTION_PERMIT:FWP_ACTION_BLOCK;f.numFilterConditions=(UINT32)cond.size();f.filterCondition=cond.data();ck(FwpmFilterAdd0(engine,&f,nullptr,nullptr),"FwpmFilterAdd");}
static unsigned count(bool erase){HANDLE en=nullptr;FWPM_FILTER_ENUM_TEMPLATE0 t{};t.enumType=FWP_FILTER_ENUM_FULLY_CONTAINED;t.actionMask=0xffffffff;ck(FwpmFilterCreateEnumHandle0(engine,nullptr,&en),"EnumHandle");unsigned n=0;std::vector<UINT64> ids;for(;;){FWPM_FILTER0** rows=nullptr;UINT32 got=0;DWORD rc=FwpmFilterEnum0(engine,en,256,&rows,&got);if(rc){FwpmFilterDestroyEnumHandle0(engine,en);ck(rc,"FilterEnum");}for(UINT32 i=0;i<got;i++)if(IsEqualGUID(rows[i]->subLayerKey,sub)){n++;ids.push_back(rows[i]->filterId);}if(rows)FwpmFreeMemory0((void**)&rows);if(!got)break;}FwpmFilterDestroyEnumHandle0(engine,en);if(erase)for(auto id:ids)ck(FwpmFilterDeleteById0(engine,id),"Delete filter");return n;}
int wmain(int argc,wchar_t**argv){bool txn=false;FWP_BYTE_BLOB* app=nullptr;try{ck(FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,nullptr,&engine),"WFP engine");if(argc==2&&(std::wstring(argv[1])==L"status"||std::wstring(argv[1])==L"check-clear")){auto n=count(false);printf("%u\n",n);FwpmEngineClose0(engine);return std::wstring(argv[1])==L"check-clear"&&n?2:0;}ck(FwpmTransactionBegin0(engine,0),"WFP transaction");txn=true;if(argc==2&&std::wstring(argv[1])==L"unlock"){count(true);DWORD rc=FwpmSubLayerDeleteByKey0(engine,&sub);if(rc!=FWP_E_SUBLAYER_NOT_FOUND)ck(rc,"Delete sublayer");}else if(argc==7&&std::wstring(argv[1])==L"lock"){
 if(count(false))throw std::runtime_error("Existing FreeVPN guard; unlock explicitly first");
 IN_ADDR ip{};if(InetPtonW(AF_INET,argv[2],&ip)!=1)throw std::runtime_error("Invalid endpoint");UINT32 addr=ntohl(ip.S_un.S_addr);unsigned long port=wcstoul(argv[3],nullptr,10);if(!port||port>65535)throw std::runtime_error("Invalid port");std::wstring proto=argv[4];if(proto!=L"tcp"&&proto!=L"udp")throw std::runtime_error("Invalid protocol");UINT8 pr=proto==L"tcp"?IPPROTO_TCP:IPPROTO_UDP;
 NET_LUID luid{};ck(ConvertInterfaceAliasToLuid(argv[5],&luid),"Resolve dedicated TAP interface");UINT64 lv=luid.Value;
 ck(FwpmGetAppIdFromFileName0(argv[6],&app),"OpenVPN application ID");
 FWPM_SUBLAYER0 sl{};sl.subLayerKey=sub;sl.displayData.name=const_cast<wchar_t*>(L"FreeVPN network lock");sl.flags=FWPM_SUBLAYER_FLAG_PERSISTENT;sl.weight=0xfffe;DWORD rc=FwpmSubLayerAdd0(engine,&sl,nullptr);if(rc!=FWP_E_ALREADY_EXISTS)ck(rc,"Sublayer");
 for(const GUID* layer:{&FWPM_LAYER_ALE_AUTH_CONNECT_V4,&FWPM_LAYER_OUTBOUND_TRANSPORT_V4}){add(*layer,true,15,{loopback()});add(*layer,true,14,{iface(&lv)});std::vector<FWPM_FILTER_CONDITION0> endpoint={u32(FWPM_CONDITION_IP_REMOTE_ADDRESS,addr),u16(FWPM_CONDITION_IP_REMOTE_PORT,(UINT16)port),u8(FWPM_CONDITION_IP_PROTOCOL,pr)};if(IsEqualGUID(*layer,FWPM_LAYER_ALE_AUTH_CONNECT_V4))endpoint.push_back(appid(app));add(*layer,true,13,endpoint);add(*layer,false,1,{});}
 for(const GUID* layer:{&FWPM_LAYER_ALE_AUTH_CONNECT_V6,&FWPM_LAYER_OUTBOUND_TRANSPORT_V6}){add(*layer,true,15,{loopback()});add(*layer,false,1,{});}
 add(FWPM_LAYER_IPFORWARD_V4,false,1,{});add(FWPM_LAYER_IPFORWARD_V6,false,1,{});
 }else throw std::runtime_error("Usage: native_guard lock IP PORT tcp|udp TAP_ALIAS OPENVPN_EXE | unlock | status");ck(FwpmTransactionCommit0(engine),"Commit guard");txn=false;if(app)FwpmFreeMemory0((void**)&app);FwpmEngineClose0(engine);return 0;}catch(const std::exception&e){if(txn)FwpmTransactionAbort0(engine);if(app)FwpmFreeMemory0((void**)&app);if(engine)FwpmEngineClose0(engine);fprintf(stderr,"%s\n",e.what());return 1;}}
