#!/usr/bin/env python3
"""Elevated native OpenVPN controller. Never execute directives from remote profiles."""
import ctypes, json, os, platform, re, secrets, shutil, socket, subprocess, sys, tempfile, time
from pathlib import Path
from contextlib import contextmanager
from core import openvpn_attempts,openvpn_failure,RelayError,retry_relay_failure
WIN=platform.system()=='Windows'; MAC=platform.system()=='Darwin'; BASE=Path(sys.executable).parent if getattr(sys,'frozen',False) else Path(__file__).parent
ANCHOR='com.apple/000-freevpn'; TAP='FreeVPN'; EXPECTED_FILTERS=14
WINDOWS_MSI_SHA256='d050efadc6cabc4e304eb810dd7fedfc54b859d34730ab9cdcb22d61eb86ab7a'

def home():
    if WIN:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders') as k: base=Path(winreg.QueryValueEx(k,'Common AppData')[0])
        return base/'FreeVPN'
    return Path('/var/run/freevpn-desktop')
ROOT=home(); PRIVATE=ROOT/'private'; STATUS=ROOT/'status.json'; SESSION=PRIVATE/'session.json'

def clean_child_env(source, bundle=None):
    """Do not propagate the frozen app's DLL/module paths into Windows system programs."""
    env=dict(source)
    for k in list(env):
        if k.upper() in ('PSMODULEPATH','PYTHONHOME','PYTHONPATH'):
            env.pop(k)
        elif bundle and k.upper()=='PATH':
            root=os.path.normcase(os.path.abspath(bundle))
            paths=[]
            for item in env[k].split(os.pathsep):
                p=os.path.normcase(os.path.abspath(item))
                if p!=root and not p.startswith(root+os.sep): paths.append(item)
            env[k]=os.pathsep.join(paths)
    return env

@contextmanager
def child_environment():
    # PyInstaller sets SetDllDirectoryW for its bundled Python DLLs. Windows
    # children can inherit that search directory; restore the OS default while
    # creating a child, then restore Python's own search directory.
    bundle=getattr(sys,'_MEIPASS',None) if WIN else None
    if not WIN:
        yield None; return
    k=ctypes.WinDLL('kernel32.dll',use_last_error=True,winmode=0x800)
    k.SetDllDirectoryW.argtypes=[ctypes.c_wchar_p]; k.SetDllDirectoryW.restype=ctypes.c_int
    if bundle and not k.SetDllDirectoryW(None): raise ctypes.WinError(ctypes.get_last_error())
    try: yield clean_child_env(os.environ,bundle)
    finally:
        if bundle and not k.SetDllDirectoryW(str(bundle)): raise ctypes.WinError(ctypes.get_last_error())

def cmd(args,timeout=25,check=True,input=None):
    with child_environment() as env:
        r=subprocess.run([str(x) for x in args],input=input,text=True,errors='replace',capture_output=True,timeout=timeout,env=env,creationflags=subprocess.CREATE_NO_WINDOW if WIN else 0)
    if check and r.returncode: raise RuntimeError((r.stderr or r.stdout or ('Command failed ('+str(r.returncode)+'): '+str(args[0]))).strip()[-500:])
    return r

def verify_engine_signature(path):
    """Authenticode verification via WinVerifyTrust, without any PowerShell modules."""
    from ctypes import wintypes as w
    class GUID(ctypes.Structure):
        _fields_=[('Data1',w.DWORD),('Data2',w.WORD),('Data3',w.WORD),('Data4',ctypes.c_ubyte*8)]
    class FileInfo(ctypes.Structure):
        _fields_=[('cbStruct',w.DWORD),('pcwszFilePath',w.LPCWSTR),('hFile',w.HANDLE),('pgKnownSubject',ctypes.POINTER(GUID))]
    class TrustData(ctypes.Structure):
        _fields_=[('cbStruct',w.DWORD),('pPolicyCallbackData',ctypes.c_void_p),('pSIPClientData',ctypes.c_void_p),
                  ('dwUIChoice',w.DWORD),('fdwRevocationChecks',w.DWORD),('dwUnionChoice',w.DWORD),
                  ('pFile',ctypes.POINTER(FileInfo)),('dwStateAction',w.DWORD),('hWVTStateData',w.HANDLE),
                  ('pwszURLReference',w.LPWSTR),('dwProvFlags',w.DWORD),('dwUIContext',w.DWORD),
                  ('pSignatureSettings',ctypes.c_void_p)]
    action=GUID(0x00AAC56B,0xCD44,0x11D0,(ctypes.c_ubyte*8)(0x8C,0xC2,0x00,0xC0,0x4F,0xC2,0x95,0xEE))
    info=FileInfo(); info.cbStruct=ctypes.sizeof(info); info.pcwszFilePath=str(Path(path).resolve())
    data=TrustData(); data.cbStruct=ctypes.sizeof(data); data.dwUIChoice=2; data.dwUnionChoice=1
    data.pFile=ctypes.pointer(info); data.dwStateAction=1
    # Generic Authenticode trust policy, no user dialogs. The exact publisher-
    # verified MSI is independently pinned by SHA-256, not accepted on trust alone.
    trust=ctypes.WinDLL('wintrust.dll',use_last_error=True,winmode=0x800)
    verify=trust.WinVerifyTrust; verify.argtypes=[w.HWND,ctypes.POINTER(GUID),ctypes.POINTER(TrustData)]; verify.restype=w.LONG
    try:
        result=verify(w.HWND(-1),ctypes.byref(action),ctypes.byref(data))
        if result!=0: raise RuntimeError('OpenVPN MSI Authenticode verification failed (0x%08X)'%(result&0xffffffff))
    finally:
        data.dwStateAction=2
        verify(w.HWND(-1),ctypes.byref(action),ctypes.byref(data))

def tap_alias(listing):
    matches=[]
    for line in listing.splitlines():
        fields=line.split('\t')
        if len(fields)!=3: continue
        _,name,hwid=fields
        if name.casefold()!=TAP.casefold(): continue
        if hwid.strip().casefold() not in ('tap0901',r'root\tap0901'):
            raise RuntimeError('FreeVPN adapter is not a TAP-Windows6 adapter')
        matches.append(name)
    if len(matches)>1: raise RuntimeError('Multiple FreeVPN adapters found')
    return matches[0] if matches else None

def windows_route_alias():
    from ctypes import wintypes as w
    api=ctypes.WinDLL('iphlpapi.dll',use_last_error=True,winmode=0x800)
    index=w.DWORD(); luid=ctypes.c_ulonglong(); alias=ctypes.create_unicode_buffer(257)
    api.GetBestInterface.argtypes=[w.DWORD,ctypes.POINTER(w.DWORD)]; api.GetBestInterface.restype=w.DWORD
    api.ConvertInterfaceIndexToLuid.argtypes=[w.DWORD,ctypes.POINTER(ctypes.c_ulonglong)]; api.ConvertInterfaceIndexToLuid.restype=w.DWORD
    api.ConvertInterfaceLuidToAlias.argtypes=[ctypes.POINTER(ctypes.c_ulonglong),w.LPWSTR,ctypes.c_size_t]; api.ConvertInterfaceLuidToAlias.restype=w.DWORD
    for result in (api.GetBestInterface(0x01010101,ctypes.byref(index)),):
        if result: raise RuntimeError('GetBestInterface failed: '+str(result))
    result=api.ConvertInterfaceIndexToLuid(index,ctypes.byref(luid))
    if result: raise RuntimeError('ConvertInterfaceIndexToLuid failed: '+str(result))
    result=api.ConvertInterfaceLuidToAlias(ctypes.byref(luid),alias,len(alias))
    if result: raise RuntimeError('ConvertInterfaceLuidToAlias failed: '+str(result))
    return alias.value

def windows_process_matches(pid,expected):
    from ctypes import wintypes as w
    k=ctypes.WinDLL('kernel32.dll',use_last_error=True,winmode=0x800)
    k.OpenProcess.argtypes=[w.DWORD,w.BOOL,w.DWORD]; k.OpenProcess.restype=w.HANDLE
    k.WaitForSingleObject.argtypes=[w.HANDLE,w.DWORD]; k.WaitForSingleObject.restype=w.DWORD
    k.QueryFullProcessImageNameW.argtypes=[w.HANDLE,w.DWORD,w.LPWSTR,ctypes.POINTER(w.DWORD)]; k.QueryFullProcessImageNameW.restype=w.BOOL
    k.CloseHandle.argtypes=[w.HANDLE]; k.CloseHandle.restype=w.BOOL
    handle=k.OpenProcess(0x101000,False,pid) # SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        code=ctypes.get_last_error()
        if code==87: return False
        raise ctypes.WinError(code)
    try:
        wait=k.WaitForSingleObject(handle,0)
        if wait==0: return False
        if wait!=258: raise RuntimeError('Could not inspect VPN process state')
        buf=ctypes.create_unicode_buffer(32768); size=w.DWORD(len(buf))
        if not k.QueryFullProcessImageNameW(handle,0,buf,ctypes.byref(size)):
            code=ctypes.get_last_error()
            if k.WaitForSingleObject(handle,0)==0: return False
            raise ctypes.WinError(code)
        return os.path.normcase(os.path.normpath(buf.value))==os.path.normcase(os.path.normpath(expected))
    finally: k.CloseHandle(handle)

def safe_dir():
    if WIN:
        import win32file,win32security,ntsecuritycon,pywintypes
        admins=win32security.ConvertStringSidToSid('S-1-5-32-544'); system=win32security.ConvertStringSidToSid('S-1-5-18'); users=win32security.ConvertStringSidToSid('S-1-5-32-545')
        def secure(p,readable):
            sddl='O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)'+('(A;OICI;FRFX;;;BU)' if readable else '')
            if not p.exists():
                sd=win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(sddl,win32security.SDDL_REVISION_1)
                attrs=pywintypes.SECURITY_ATTRIBUTES(); attrs.SECURITY_DESCRIPTOR=sd
                try: win32file.CreateDirectory(str(p),attrs)
                except pywintypes.error as e:
                    if e.winerror!=183: raise
            if not p.is_dir() or p.is_symlink() or getattr(p.stat(follow_symlinks=False),'st_file_attributes',0)&0x400: raise RuntimeError('Unsafe FreeVPN data directory')
            sd=win32security.GetNamedSecurityInfo(str(p),win32security.SE_FILE_OBJECT,win32security.OWNER_SECURITY_INFORMATION|win32security.DACL_SECURITY_INFORMATION)
            if sd.GetSecurityDescriptorOwner() not in (admins,system): raise RuntimeError('FreeVPN state directory is not administrator-owned; inspect it before removing it')
            acl=sd.GetSecurityDescriptorDacl()
            if acl is None: raise RuntimeError('FreeVPN directory has an unrestricted ACL')
            for i in range(acl.GetAceCount()):
                ace=acl.GetAce(i); typ=ace[0][0]; mask=ace[1]; sid=ace[-1]
                if typ!=win32security.ACCESS_ALLOWED_ACE_TYPE or not (sid in (admins,system) or readable and sid==users and not mask & (0x40000000|0x10000000|ntsecuritycon.FILE_GENERIC_WRITE & ~ntsecuritycon.FILE_GENERIC_READ|ntsecuritycon.WRITE_DAC|ntsecuritycon.WRITE_OWNER|ntsecuritycon.DELETE|0x40)):
                    raise RuntimeError('Unexpected permissions on FreeVPN state directory; inspect it before removing it')
        secure(ROOT,True); secure(PRIVATE,False)
    else:
        for p,mode in ((ROOT,0o755),(PRIVATE,0o700)):
            if p.exists() and (p.is_symlink() or p.stat().st_uid!=0): raise RuntimeError('Unsafe FreeVPN state directory')
            p.mkdir(exist_ok=True,mode=mode); p.chmod(mode)

def write(path,content,mode=0o600):
    # All paths are inside admin-owned directories. Atomic replacement of state.
    fd,n=tempfile.mkstemp(dir=path.parent,prefix='.freevpn-')
    with os.fdopen(fd,'w',encoding='utf-8') as f: f.write(content)
    if not WIN: os.chmod(n,mode)
    os.replace(n,path)

def status(state,**kw): write(STATUS,json.dumps(dict(state=state,**kw)),0o644)
def save(s): write(SESSION,json.dumps(s))
def load():
    try: return json.loads(SESSION.read_text())
    except FileNotFoundError: return {}

def engine_version(exe):
    if not exe.is_file(): return False
    try:
        v=cmd([exe,'--version']).stdout
        return bool(re.search(r'OpenVPN (?:2\.(?:[6-9]|\d{2,})\.|[3-9]\.)',v))
    except (OSError,RuntimeError,subprocess.TimeoutExpired): return False

def windows_engine_path():
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r'SOFTWARE\Microsoft\Windows\CurrentVersion') as k: pf=Path(winreg.QueryValueEx(k,'ProgramFilesDir')[0])
    return pf/'OpenVPN'/'bin'/'openvpn.exe'

def provision_windows():
    """Install the signed, bundled upstream MSI when engine/TAP is absent."""
    import hashlib
    if wfp_status() or load(): raise RuntimeError('Disconnect and unlock FreeVPN before installing its networking engine.')
    exe=windows_engine_path()
    if engine_version(exe):
        try:
            tap(str(exe)); return str(exe)
        except (RuntimeError,OSError,subprocess.TimeoutExpired):
            pass
    msi=BASE/'engine'/'OpenVPN.msi'; metadata=BASE/'engine'/'engine.json'
    if not msi.is_file() or not metadata.is_file(): raise RuntimeError('Bundled networking engine is missing. Reinstall FreeVPN or extract the entire release ZIP.')
    info=json.loads(metadata.read_text(encoding='utf-8')); digest=hashlib.sha256()
    with msi.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''): digest.update(chunk)
    actual=digest.hexdigest().lower()
    if not secrets.compare_digest(actual,WINDOWS_MSI_SHA256) or not secrets.compare_digest(actual,str(info.get('sha256','')).lower()):
        raise RuntimeError('Bundled OpenVPN installer checksum mismatch.')
    verify_engine_signature(msi)
    print('Bundled MSI checksum and native Authenticode trust verified.',flush=True)
    installer=Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32'/'msiexec.exe'
    install_log=PRIVATE/'engine-install.log'
    result=cmd([installer,'/i',msi,'ADDLOCAL=ALL','/qn','/norestart','/L*v',install_log],timeout=300,check=False)
    if result.returncode not in (0,3010,1641):
        raise RuntimeError('Bundled OpenVPN setup failed (Windows Installer code '+str(result.returncode)+'). Installer diagnostics: '+str(install_log))
    if not engine_version(exe): raise RuntimeError('Networking engine is not available after installation. Restart Windows and retry FreeVPN.')
    try: tap(str(exe))
    except (RuntimeError,OSError,subprocess.TimeoutExpired) as e:
        if result.returncode in (3010,1641): raise RuntimeError('Windows requires a restart to finish installing the VPN driver.') from e
        raise
    return str(exe)

def openvpn():
    if WIN: return provision_windows()
    exe=BASE.parent/'Frameworks'/'freevpn-engine'/'openvpn'
    if not engine_version(exe): raise RuntimeError('The bundled FreeVPN OpenVPN engine is missing or damaged. Reinstall the app.')
    return str(exe)

def guard_bin():
    p=BASE/'native_guard.exe'
    if not p.is_file(): raise RuntimeError('Windows WFP helper is missing')
    return p

def wfp_status(): return int(cmd([guard_bin(),'status']).stdout.strip())
def tap(exe):
    tool=Path(exe).with_name('tapctl.exe')
    if not tool.is_file(): raise RuntimeError('The bundled TAP-Windows6 management utility is missing.')
    def find(): return tap_alias(cmd([tool,'list'],30).stdout)
    name=find()
    if not name:
        cmd([tool,'create','--name',TAP,'--hwid','tap0901'],60)
        for _ in range(20):
            name=find()
            if name: break
            time.sleep(.5)
    if not name: raise RuntimeError('The dedicated FreeVPN TAP-Windows6 adapter was not found.')
    return name

def pf_rules(profile,iface=None):
    ip=profile['ip']; port=profile['port']; proto=profile['proto']
    assert proto in ('tcp','udp') and re.fullmatch(r'[0-9.]+',ip) and 1<=port<=65535
    lines=['pass quick on lo0 all no state']
    if iface:
        if not re.fullmatch(r'utun\d+',iface): raise ValueError('Invalid utun')
        lines+=['pass quick on '+iface+' inet all keep state (if-bound)']
    lines += [f'pass out quick inet proto {proto} from any to {ip} port {port} keep state (if-bound)','block drop quick all']
    return '\n'.join(lines)+'\n'

def pf_set(profile,iface=None):
    rules=pf_rules(profile,iface); cmd(['/sbin/pfctl','-a',ANCHOR,'-n','-f','-'],input=rules); cmd(['/sbin/pfctl','-a',ANCHOR,'-f','-'],input=rules)
    active=cmd(['/sbin/pfctl','-a',ANCHOR,'-sr']).stdout
    if 'block drop quick all' not in active: raise RuntimeError('PF guard rules not found')

def pf_preflight():
    rules=[x.strip() for x in cmd(['/sbin/pfctl','-sr']).stdout.splitlines() if x.strip()]
    if not rules or not re.fullmatch(r'anchor "com\.apple/\*"(?: all)?',rules[0]): raise RuntimeError('Unsupported macOS PF root rules. FreeVPN will not replace your firewall.')
    if any(' quick ' in ' '+x+' ' for x in rules[:1]): raise RuntimeError('Unexpected PF root filter')
    # The wildcard anchor must be first, and our anchor must precede existing sibling anchors.
    others=cmd(['/sbin/pfctl','-a','com.apple','-s','Anchors'],check=False).stdout.splitlines()
    for x in others:
        name=x.strip().strip('"').split('/')[-1]
        if name and name!='000-freevpn' and name<'000-freevpn': raise RuntimeError('An earlier PF anchor might bypass protection')
    if cmd(['/sbin/pfctl','-a',ANCHOR,'-sr'],check=False).stdout.strip(): raise RuntimeError('Existing FreeVPN guard; unlock first')

def pf_lock(profile,s):
    pf_preflight(); pf_set(profile); r=cmd(['/sbin/pfctl','-E']); m=re.search(r'Token\s*:\s*(\d+)',r.stdout+r.stderr,re.I)
    if not m: raise RuntimeError('PF was enabled but its reference token could not be read; use recovery instructions.')
    s['pf_token']=m.group(1); save(s)
    cmd(['/sbin/pfctl','-F','states'])
    if 'Status: Enabled' not in cmd(['/sbin/pfctl','-s','info']).stdout: raise RuntimeError('PF is not enabled')

def dns_mac(s):
    services=cmd(['/usr/sbin/networksetup','-listallnetworkservices']).stdout.splitlines()[1:]; saved=[]
    for name in services:
        if not name or name.startswith('*'): continue
        dns=cmd(['/usr/sbin/networksetup','-getdnsservers',name]).stdout.strip().splitlines(); ips=[]
        import ipaddress
        for x in dns:
            try: ips.append(str(ipaddress.ip_address(x.strip())))
            except ValueError: pass
        saved.append([name,ips])
    s['dns']=saved; save(s)
    for name,_ in saved: cmd(['/usr/sbin/networksetup','-setdnsservers',name,'1.1.1.1','1.0.0.1'])

def restore_dns(s):
    if MAC:
        for name,ips in s.get('dns',[]): cmd(['/usr/sbin/networksetup','-setdnsservers',name,*(ips or ['Empty'])])

def management(s,action):
    with socket.create_connection(('127.0.0.1',s['mgmt_port']),timeout=2) as sock:
        sock.settimeout(3); buf=b''
        while b'ENTER PASSWORD:' not in buf and len(buf)<4096:
            p=sock.recv(512)
            if not p: raise RuntimeError('Management socket closed')
            buf+=p
        if b'ENTER PASSWORD:' not in buf: raise RuntimeError('Management authentication unavailable')
        sock.sendall((s['mgmt_secret']+'\n').encode()); buf=b''
        while b'SUCCESS: password is correct' not in buf and len(buf)<4096:
            p=sock.recv(512)
            if not p: raise RuntimeError('Management authentication failed')
            buf+=p
        if b'SUCCESS: password is correct' not in buf: raise RuntimeError('Management authentication failed')
        sock.sendall((action+'\n').encode())
        if action.startswith('signal'): return ''
        buf=b''
        while b'END' not in buf and len(buf)<64000:
            p=sock.recv(8192)
            if not p: break
            buf+=p
        return buf.decode(errors='replace')

def pid_alive(s):
    pid=s.get('pid')
    if not isinstance(pid,int) or pid<1:return False
    if WIN: return windows_process_matches(pid,s.get('exe',''))
    r=cmd(['/bin/ps','-p',str(pid),'-o','comm='],check=False)
    return r.returncode==0 and Path(r.stdout.strip()).name=='openvpn'

def stop(s):
    if not s.get('pid') and (PRIVATE/'pid').is_file():
        try: s['pid']=int((PRIVATE/'pid').read_text().strip())
        except ValueError: pass
    if pid_alive(s):
        try: management(s,'signal SIGTERM')
        except Exception:
            if MAC: os.kill(s['pid'],15)
            else: raise RuntimeError('OpenVPN management unavailable. Stop OpenVPN before unlocking.')
        end=time.monotonic()+15
        while time.monotonic()<end and pid_alive(s): time.sleep(.5)
        if pid_alive(s): raise RuntimeError('OpenVPN is still running; firewall remains locked')
    restore_dns(s)

def connect(req):
    if load(): raise RuntimeError('Existing session; disconnect or unlock first')
    if req.get('kind')!='openvpn': raise ValueError('WireGuard import is supported on Linux only in this preview')
    attempts=openvpn_attempts(req['raw'],req['ip'],req.get('legacy') is True); profile=attempts[0]; exe=openvpn()
    if WIN:
        if wfp_status(): raise RuntimeError('An existing FreeVPN WFP guard is installed; unlock first')
        iface=tap(exe)
    else:
        used=cmd(['/sbin/ifconfig','-l']).stdout.split(); iface=next((f'utun{i}' for i in range(20,99) if f'utun{i}' not in used),None)
        if not iface: raise RuntimeError('No available utun interface')
        pf_preflight()
    with socket.socket() as sock: sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
    s=dict(exe=exe,iface=iface,country=str(req.get('country','Relay'))[:80],endpoint=profile['ip'],mgmt_port=port,mgmt_secret=secrets.token_hex(24)); save(s)
    status('connecting',locked=False,country=s['country'],endpoint=s['endpoint'],preview=True)
    guard=False
    try:
        if WIN:
            cmd([guard_bin(),'lock',profile['ip'],profile['port'],profile['proto'],iface,exe]); guard=True
            if wfp_status()!=EXPECTED_FILTERS: raise RuntimeError('Incomplete WFP guard')
        else:
            guard=True; pf_lock(profile,s)
        for number,profile in enumerate(attempts,1):
            status('connecting',locked=True,country=s['country'],endpoint=s['endpoint'],preview=True,attempt=number,attempts=len(attempts),cipher=profile['cipher'],auth_method=profile['auth_method'])
            conf=profile['config'].replace('dev freevpn0','dev tun' if WIN else 'dev '+iface).replace('auth-user-pass /run/freevpn/credentials','auth-user-pass "'+str(PRIVATE/'credentials').replace('\\','/')+'"')
            if WIN: conf+='windows-driver tap-windows6\ndev-node FreeVPN\ndhcp-option DNS 1.1.1.1\ndhcp-option DNS 1.0.0.1\nblock-outside-dns\n'
            write(PRIVATE/'profile.ovpn',conf); write(PRIVATE/'credentials','vpn\nvpn\n'); write(PRIVATE/'management',s['mgmt_secret']+'\n'); write(PRIVATE/'log',''); (PRIVATE/'pid').unlink(missing_ok=True)
            args=[exe,'--config',str(PRIVATE/'profile.ovpn'),'--log',str(PRIVATE/'log'),'--writepid',str(PRIVATE/'pid'),'--management','127.0.0.1',str(port),str(PRIVATE/'management')]
            proc=None
            try:
                if WIN:
                    with child_environment() as env:
                        proc=subprocess.Popen(args,creationflags=subprocess.DETACHED_PROCESS|subprocess.CREATE_NEW_PROCESS_GROUP,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,stdin=subprocess.DEVNULL,env=env)
                    s['pid']=proc.pid; save(s)
                else:
                    cmd(args+['--daemon'],20)
                    for i in range(20):
                        if (PRIVATE/'pid').is_file(): break
                        time.sleep(.1)
                    s['pid']=int((PRIVATE/'pid').read_text()); save(s)
                deadline=time.monotonic()+40
                while time.monotonic()<deadline:
                    log=(PRIVATE/'log').read_text(errors='replace')[-10000:]
                    if 'Initialization Sequence Completed' in log: break
                    failure=openvpn_failure(log)
                    if failure: raise failure
                    if not pid_alive(s):
                        # Read once more after process exit, so a final AUTH_FAILED
                        # line cannot be missed by a racing log read.
                        failure=openvpn_failure((PRIVATE/'log').read_text(errors='replace')[-10000:])
                        if failure: raise failure
                        raise RelayError('exited','The VPN engine stopped before the tunnel was established. Unlock and try another relay.')
                    time.sleep(.35)
                else: raise RelayError('timeout','The relay did not finish connecting. Unlock and try another location.')
                break
            except RelayError as error:
                if not retry_relay_failure(error) or number==len(attempts): raise
                # Never change endpoint or remove the kill switch between attempts.
                # Wait for the failed process to terminate; if it will not, abort
                # rather than running a second VPN on the same adapter.
                if proc is not None:
                    try: proc.wait(timeout=6)
                    except subprocess.TimeoutExpired: stop(s)
                else:
                    deadline=time.monotonic()+6
                    while pid_alive(s) and time.monotonic()<deadline: time.sleep(.2)
                    if pid_alive(s): stop(s)
                if pid_alive(s): raise RuntimeError('Previous VPN attempt is still running; guard remains locked')
                if WIN and wfp_status()!=EXPECTED_FILTERS: raise RuntimeError('WFP guard changed during retry')
                if MAC and 'block drop quick all' not in cmd(['/sbin/pfctl','-a',ANCHOR,'-sr']).stdout: raise RuntimeError('PF guard changed during retry')
                s.pop('pid',None); save(s); (PRIVATE/'pid').unlink(missing_ok=True)
                time.sleep(.5)
        if MAC:
            route=cmd(['/sbin/route','-n','get','1.1.1.1']).stdout
            if not re.search(r'interface:\s*'+re.escape(iface)+r'\s*$',route,re.M): raise RuntimeError('Full-tunnel route not found')
            pf_set(profile,iface); dns_mac(s)
        else:
            if windows_route_alias().casefold()!=iface.casefold() or wfp_status()!=EXPECTED_FILTERS: raise RuntimeError('Full-tunnel route or WFP guard missing')
        m=re.findall(r"Data Channel: cipher '([^']+)'",log)
        status('connected',locked=True,country=s['country'],endpoint=s['endpoint'],kind='openvpn',iface=iface,legacy=profile['legacy'],cipher=m[-1] if m else profile['cipher'],auth_method=profile['auth_method'],preview=True)
    except Exception as e:
        try: stop(s)
        except Exception: pass
        # A guard that may have been partly installed must remain available for explicit recovery.
        if not guard:
            try: guard=bool(wfp_status()) if WIN else bool(cmd(['/sbin/pfctl','-a',ANCHOR,'-sr'],check=False).stdout.strip())
            except Exception: guard=True
        if not guard:
            for p in PRIVATE.iterdir():
                if p.is_file(): p.unlink()
        status('locked' if guard else 'idle',locked=guard,error=str(e)[:500],failure=getattr(e,'code',''),country=s['country'],endpoint=s['endpoint'],legacy=profile['legacy'],attempt=number if 'number' in locals() else 0,attempts=len(attempts),preview=True); raise

def disconnect():
    s=load(); status('disconnecting',locked=True,preview=True)
    try:
        if s: stop(s)
        if WIN:
            cmd([guard_bin(),'unlock']);
            if wfp_status(): raise RuntimeError('WFP guard remains installed')
        else:
            cmd(['/sbin/pfctl','-a',ANCHOR,'-F','rules'])
            if s.get('pf_token'): cmd(['/sbin/pfctl','-X',s['pf_token']])
        for p in PRIVATE.iterdir():
            if p.is_file(): p.unlink()
        status('idle',locked=False,preview=True)
    except Exception as e: status('locked',locked=True,error=str(e)[:500],preview=True); raise

def main():
    if not (WIN or MAC): raise RuntimeError('Unsupported platform')
    if WIN:
        if not ctypes.windll.shell32.IsUserAnAdmin(): raise RuntimeError('Administrator required')
    elif os.geteuid()!=0: raise RuntimeError('Administrator required')
    safe_dir(); global INITIALIZED; INITIALIZED=True; action=sys.argv[1]
    # Interprocess guard against overlapping elevated requests.
    if WIN:
        import win32event
        mutex=win32event.CreateMutex(None,False,'Global\\FreeVPNNativeController')
        if win32event.WaitForSingleObject(mutex,0) not in (0,0x80): raise RuntimeError('Operation already active')
    else:
        import fcntl
        lock=open(ROOT/'lock','a'); fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    if action=='connect':
        p=Path(sys.argv[2])
        with p.open('rb') as f: data=f.read(200001)
        if len(data)>200000: raise ValueError('Profile too large')
        connect(json.loads(data))
    elif action=='disconnect': disconnect()
    elif action=='provision' and WIN:
        exe=provision_windows(); status('idle',locked=False,engine_ready=True,preview=True)
        print('FreeVPN engine and TAP adapter ready:',exe)
    else: raise ValueError('Unknown action')
INITIALIZED=False
if __name__=='__main__':
    try: main()
    except Exception as e:
        if INITIALIZED:
            try:
                current=json.loads(STATUS.read_text()) if STATUS.is_file() else {'state':'idle','locked':False,'preview':True}
                current['error']=str(e)[:500]; write(STATUS,json.dumps(current),0o644)
            except Exception: pass
        if sys.stderr: print(str(e),file=sys.stderr)
        sys.exit(1)
