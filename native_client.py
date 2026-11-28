"""Unprivileged launcher for the platform-specific administrative helper."""
import json,os,platform,re,shlex,subprocess,sys,tempfile
from pathlib import Path
WIN=platform.system()=='Windows'; MAC=platform.system()=='Darwin'
def status_path():
    if WIN:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders') as k: base=Path(winreg.QueryValueEx(k,'Common AppData')[0])
        return base/'FreeVPN'/'status.json'
    return Path('/var/run/freevpn-desktop/status.json')
def command():
    if getattr(sys,'frozen',False):
        p=(Path(sys.executable).parent/'helper'/'FreeVPN-helper.exe' if WIN else Path(sys.executable).parent/'FreeVPN-helper')
        if not p.is_file(): raise RuntimeError('The FreeVPN native helper is missing. Extract the entire release archive.')
        return [str(p)]
    return [sys.executable,str(Path(__file__).with_name('native_helper.py'))]
def invoke(action,request):
    with tempfile.TemporaryDirectory(prefix='freevpn-request-') as d:
        p=Path(d)/'request.json'; p.write_text(json.dumps(request or {}),encoding='utf-8'); args=command()+[action]+([str(p)] if action=='connect' else [])
        if WIN:
            import win32event,win32process,win32api
            from win32com.shell import shell,shellcon
            h=shell.ShellExecuteEx(fMask=shellcon.SEE_MASK_NOCLOSEPROCESS,lpVerb='runas',lpFile=args[0],lpParameters=subprocess.list2cmdline(args[1:]),nShow=0)['hProcess']
            try:
                # Wait until the helper exits; do not terminate a privileged firewall transaction.
                win32event.WaitForSingleObject(h,win32event.INFINITE)
                if win32process.GetExitCodeProcess(h): raise RuntimeError('Native helper failed. Check the VPN status or unlock the guard.')
            finally: win32api.CloseHandle(h)
        else:
            # The password dialog is the system authorization prompt, not our webview.
            script='on run argv\n do shell script (item 1 of argv) with administrator privileges\nend run'
            p=subprocess.run(['/usr/bin/osascript','-e',script,shlex.join(args)],capture_output=True,text=True)
            if p.returncode: raise RuntimeError((p.stderr or 'Native helper failed')[-500:])
def state():
    try: data=json.loads(status_path().read_text())
    except (OSError,ValueError): return {'state':'idle','locked':False,'preview':True}
    # Route check is a status hint, not an independent firewall audit.
    if data.get('state')=='connected':
        try:
            if WIN:
                import ctypes
                from ctypes import wintypes
                api=ctypes.windll.iphlpapi; index=wintypes.DWORD(); luid=ctypes.c_ulonglong(); alias=ctypes.create_unicode_buffer(257)
                if api.GetBestInterface(0x01010101,ctypes.byref(index)) or api.ConvertInterfaceIndexToLuid(index,ctypes.byref(luid)) or api.ConvertInterfaceLuidToAlias(ctypes.byref(luid),alias,len(alias)) or alias.value!=data.get('iface'):
                    data.update(state='reconnecting',error='Tunnel route not present. Explicitly unlock if needed.')
                return data
            r=subprocess.run(['/sbin/route','-n','get','1.1.1.1'],capture_output=True,text=True,timeout=2)
            if not re.search(r'interface:\s*'+re.escape(data.get('iface','?'))+r'\s*$',r.stdout,re.M): data.update(state='reconnecting',error='Tunnel route not present. Explicitly unlock if needed.')
        except (OSError,subprocess.TimeoutExpired,AttributeError): pass
    return data
