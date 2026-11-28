"""Per-user background password-check scheduling. No credentials in task definitions."""
import os,platform,plistlib,subprocess,sys
from pathlib import Path
SYSTEM=platform.system(); WIN=SYSTEM=='Windows'; MAC=SYSTEM=='Darwin'; TASK='FreeVPN Password Watch'; LABEL='com.freevpn.desktop.watch'
def args():
    if getattr(sys,'frozen',False): return [sys.executable,'--watch-once']
    return [sys.executable,str(Path(__file__).with_name('app.py')),'--watch-once']
def launch_agent(): return Path.home()/'Library'/'LaunchAgents'/(LABEL+'.plist')
def run(cmd,check=True):
    p=subprocess.run(cmd,capture_output=True,text=True,timeout=20,creationflags=subprocess.CREATE_NO_WINDOW if WIN else 0)
    if check and p.returncode: raise RuntimeError((p.stderr or p.stdout or 'Scheduler command failed').strip()[-350:])
    return p
def enabled():
    try:
        if WIN: return run(['schtasks.exe','/Query','/TN',TASK],False).returncode==0
        if MAC: return run(['/bin/launchctl','print',f'gui/{os.getuid()}/{LABEL}'],False).returncode==0
    except (OSError,subprocess.TimeoutExpired): pass
    return False
def change(on):
    if WIN:
        if on: run(['schtasks.exe','/Create','/TN',TASK,'/SC','MINUTE','/MO','15','/TR',subprocess.list2cmdline(args()),'/IT','/F'])
        elif enabled(): run(['schtasks.exe','/Delete','/TN',TASK,'/F'])
    elif MAC:
        p=launch_agent(); domain=f'gui/{os.getuid()}'
        if enabled(): run(['/bin/launchctl','bootout',domain+'/'+LABEL])
        if on:
            p.parent.mkdir(parents=True,exist_ok=True); p.write_bytes(plistlib.dumps({'Label':LABEL,'ProgramArguments':args(),'StartInterval':900,'RunAtLoad':True,'ProcessType':'Background','LimitLoadToSessionType':'Aqua'})); p.chmod(0o600)
            run(['/bin/launchctl','bootstrap',domain,str(p)])
        else: p.unlink(missing_ok=True)
    else: raise RuntimeError('Unsupported scheduler')
    if enabled()!=on: raise RuntimeError('Could not verify scheduler state')
