#!/usr/bin/env python3
import argparse,contextlib,hmac,html,json,os,platform,re,secrets,shutil,subprocess,sys,tempfile,threading,time,uuid,webbrowser
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from core import API,VERSION,get_url,parse_feed,parse_wg,resolve_wireguard,password_digest,breach_count,check_exit
import updater
BASE=Path(__file__).resolve().parent
UI=(BASE/'ui'/'index.html').read_bytes()
CSS=(BASE/'ui'/'style.css').read_bytes()
JS=(BASE/'ui'/'app.js').read_bytes()
SYSTEM=platform.system(); LINUX=SYSTEM=='Linux'; NATIVE=SYSTEM in ('Windows','Darwin')
if NATIVE:
    import native_client,background
HELPER=BASE/'freevpn-helper'
STATUS=Path('/run/freevpn-status.json')
INTERVAL=6*3600
CONFIG=(Path(os.environ.get('LOCALAPPDATA',Path.home()/'AppData'/'Local'))/'FreeVPN' if SYSTEM=='Windows' else Path.home()/'Library'/'Application Support'/'FreeVPN' if SYSTEM=='Darwin' else Path(os.environ.get('XDG_CONFIG_HOME',Path.home()/'.config'))/'freevpn')

@contextlib.contextmanager
def file_lock(path,nonblocking=False):
    with open(path,'a+b') as f:
        if SYSTEM=='Windows':
            import msvcrt
            if f.seek(0,2)==0: f.write(b'0'); f.flush()
            f.seek(0)
            try: msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK if nonblocking else msvcrt.LK_LOCK,1)
            except OSError:
                if nonblocking: yield False; return
                raise
            try: yield True
            finally: f.seek(0); msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1)
        else:
            import fcntl
            try: fcntl.flock(f,fcntl.LOCK_EX|(fcntl.LOCK_NB if nonblocking else 0))
            except BlockingIOError: yield False; return
            try: yield True
            finally: fcntl.flock(f,fcntl.LOCK_UN)

def save_json(path,data):
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    fd,n=tempfile.mkstemp(dir=path.parent,prefix='.watch-')
    with os.fdopen(fd,'w') as f: json.dump(data,f); os.fchmod(f.fileno(),0o600) if hasattr(os,'fchmod') else None
    os.replace(n,path)

class Vault:
    def __init__(self):
        self.path=CONFIG/'password-watch.json'; self.items=[]; self.lock=threading.RLock()
    def load(self):
        try:
            data=json.loads(self.path.read_text()); return [x for x in data if isinstance(x,dict) and re.fullmatch(r'[a-f0-9]{32}',x.get('id','')) and isinstance(x.get('label'),str)]
        except (OSError,ValueError,TypeError): return []
    @contextlib.contextmanager
    def locked(self):
        with self.lock:
            CONFIG.mkdir(parents=True,exist_ok=True,mode=0o700)
            with file_lock(CONFIG/'vault.lock'):
                self.items=self.load()
                yield
    def secret(self,action,id,value=None):
        if LINUX:
            if not shutil.which('secret-tool'): raise RuntimeError('Install libsecret-tools and unlock your desktop keyring')
            args=['secret-tool',action]
            if action=='store': args+=['--label=FreeVPN password fingerprint']
            p=subprocess.run(args+['application','FreeVPN','watch-id',id],input=value,text=True,capture_output=True,timeout=25)
            if p.returncode: raise RuntimeError('Desktop keyring is unavailable or locked. No fingerprint was stored in a file.')
            return p.stdout.strip()
        try:
            import keyring
            if SYSTEM=='Windows':
                from keyring.backends.Windows import WinVaultKeyring
                keyring.set_keyring(WinVaultKeyring())
            elif SYSTEM=='Darwin':
                from keyring.backends.macOS import Keyring
                keyring.set_keyring(Keyring())
            else: raise RuntimeError('Unsupported credential vault')
        except ImportError: raise RuntimeError('Operating system credential vault is unavailable')
        if action=='store': keyring.set_password('FreeVPN password fingerprints',id,value)
        elif action=='lookup': return keyring.get_password('FreeVPN password fingerprints',id) or ''
        else: keyring.delete_password('FreeVPN password fingerprints',id)
    def snapshot(self):
        with self.locked(): return [dict(x) for x in self.items]
    def add(self,label,digest):
        if not isinstance(digest,str) or not re.fullmatch(r'[A-F0-9]{40}',digest): raise ValueError('Invalid password fingerprint')
        label=label.strip()[:65] or 'Untitled password'; id=uuid.uuid4().hex
        with self.locked():
            if len(self.items)>=50: raise ValueError('Up to 50 passwords can be watched')
            self.secret('store',id,digest)
            try:
                self.items.append({'id':id,'label':label,'count':None,'checked':0,'attempt':0,'error':''}); save_json(self.path,self.items)
            except Exception:
                self.secret('clear',id); raise
        return id
    def remove(self,id):
        with self.locked():
            if not any(x['id']==id for x in self.items): return
            self.secret('clear',id); self.items=[x for x in self.items if x['id']!=id]; save_json(self.path,self.items)
    def check(self,id):
        with self.locked():
            if not any(x['id']==id for x in self.items): return
        try:
            digest=self.secret('lookup',id); count=breach_count(digest); err=''
        except Exception as e: count=None; err='Breach check unavailable: '+str(e)[:160]
        with self.locked():
            for x in self.items:
                if x['id']==id:
                    x['attempt']=int(time.time()); x['error']=err
                    if not err:
                        old=x.get('count'); x['count']=count; x['checked']=int(time.time())
                        if count and (old is None or count>old): self.notify(count)
                    save_json(self.path,self.items); break
    def check_many(self,ids=None,stop=None):
        CONFIG.mkdir(parents=True,exist_ok=True,mode=0o700)
        with file_lock(CONFIG/'check.lock',True) as acquired:
            if not acquired: return
            for id in (self.due() if ids is None else ids):
                if stop and stop.is_set(): break
                self.check(id)
    def notify(self,count):
        if LINUX and shutil.which('notify-send'):
            subprocess.Popen(['notify-send','FreeVPN password alert',f'{count:,} breach-database occurrences detected for a watched password. Open FreeVPN to review.'])
        elif SYSTEM=='Darwin':
            subprocess.Popen(['/usr/bin/osascript','-e',f'display notification "{count} breach-database occurrences detected. Open FreeVPN to review." with title "FreeVPN password alert"'])
        elif SYSTEM=='Windows':
            try:
                from winotify import Notification
                Notification(app_id='FreeVPN',title='Password alert',msg=f'{count:,} breach-database occurrences detected. Open FreeVPN to review.').show()
            except Exception: pass
    def due(self):
        now=time.time()
        return [x['id'] for x in self.snapshot() if now-x.get('attempt',0)> (INTERVAL if not x.get('error') else 900)]

def timer_enabled():
    if NATIVE: return background.enabled()
    if not LINUX or not shutil.which('systemctl'): return False
    try: return subprocess.run(['systemctl','--user','is-active','--quiet','freevpn-watch.timer'],timeout=3,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
    except (OSError,subprocess.TimeoutExpired): return False

class State:
    def __init__(self,offline=False):
        self.offline=offline; self.relays=[]; self.feed='idle'; self.error=''; self.action_error=''; self.busy=False; self.imported=None; self.ip=''; self.exit={}; self.exit_checked=0; self.exit_generation=0; self.ip_busy=False; self.vault=Vault(); self.watch_busy=False; self.background=False if offline else timer_enabled(); self.lock=threading.RLock(); self.stopped=threading.Event()
        self.policy_path=CONFIG/'vpn-policy.json'
        self.policy='modern'
        if not offline:
            try:
                value=json.loads(self.policy_path.read_text(encoding='utf-8')).get('policy')
                if value in ('modern','compatibility','automatic'): self.policy=value
            except (OSError,ValueError,TypeError,AttributeError): pass
        self.update_cache=CONFIG/'required-update.json'
        self.update_offer=None if offline else updater.cached_offer(self.update_cache)
        self.update_checking=False; self.update_checked=0; self.update_busy=False; self.update_phase='available' if self.update_offer else 'idle'
        self.update_message=''; self.update_progress=0; self.update_file=''; self.shutdown_requested=threading.Event()
        if not offline:
            self.check_updates(); self.refresh(); threading.Thread(target=self.monitor,daemon=True).start()
    def vpn(self):
        if self.offline: return {'state':'idle','locked':False}
        if NATIVE: return native_client.state()
        if not LINUX: return {'state':'idle','locked':False}
        try:
            data=json.loads(STATUS.read_text())
            if data.get('state')=='connected' and not Path('/sys/class/net/freevpn0').exists(): data.update(state='locked',error='Tunnel interface disappeared. Internet remains locked until you disconnect.')
            return data
        except (OSError,ValueError): return {'state':'idle','locked':False}
    def snapshot(self):
        with self.lock:
            return dict(version=VERSION,platform=platform.system(),supported=LINUX or NATIVE,wireguard_supported=LINUX,native_preview=NATIVE,relays=[{k:v for k,v in x.items() if k!='raw'} for x in self.relays],feed=self.feed,error=self.error,action_error=self.action_error,busy=self.busy,vpn=self.vpn(),imported=bool(self.imported),ip=self.ip,exit=self.exit,update=self.update_snapshot(),policy=self.policy,watch=self.vault.snapshot(),watch_busy=self.watch_busy,background=self.background,offline=self.offline)
    def update_snapshot(self):
        offer=self.update_offer
        return dict(required=bool(offer),version=offer['tag'][1:] if offer else '',preview=offer['preview'] if offer else False,
                    size=offer['size'] if offer else 0,phase=self.update_phase,busy=self.update_busy,progress=self.update_progress,message=self.update_message,file=self.update_file)
    def remember_update(self,offer):
        self.update_offer=offer
        try:
            if offer: save_json(self.update_cache,offer)
            else: self.update_cache.unlink(missing_ok=True)
        except OSError:
            # Cache failure must not invalidate an in-memory confirmed offer.
            pass
    def check_updates(self):
        with self.lock:
            if self.offline or self.update_busy or self.update_checking: return
            self.update_checking=True
        def task():
            try:
                offer=updater.latest_release()
                with self.lock:
                    if not self.update_busy:
                        self.remember_update(offer); self.update_phase='available' if offer else 'idle'; self.update_message=''; self.update_progress=0
            except Exception:
                # A failed check is not evidence that a new release exists or
                # that a previously confirmed mandatory update was withdrawn.
                pass
            finally:
                with self.lock: self.update_checked=time.monotonic(); self.update_checking=False
        threading.Thread(target=task,daemon=True).start()
    def perform_vpn_action(self,action,request=None):
        if NATIVE: native_client.invoke(action,request)
        else:
            p=subprocess.run(['/usr/bin/pkexec',str(HELPER),action],input=json.dumps(request or {}),capture_output=True,text=True,timeout=420)
            if p.returncode: raise RuntimeError((p.stderr or 'Authorization cancelled or operation failed').strip()[-500:])
    def begin_update(self):
        with self.lock:
            if self.offline or not self.update_offer: raise RuntimeError('No confirmed update available')
            if self.busy or self.update_busy: raise RuntimeError('Wait for the current operation to finish')
            self.update_busy=True; self.update_phase='preparing'; self.update_message=''; self.update_progress=0; self.update_file=''
        def progress(done,total):
            with self.lock: self.update_progress=min(100,int(100*done/total))
        def task():
            try:
                vpn=self.vpn()
                if vpn.get('locked') or vpn.get('state')!='idle':
                    with self.lock: self.update_phase='disconnecting'
                    # Only the user's explicit Disconnect & update action may unlock.
                    self.perform_vpn_action('disconnect')
                    vpn=self.vpn()
                    if vpn.get('locked') or vpn.get('state')!='idle': raise RuntimeError('VPN is not fully disconnected. Unlock before updating.')
                with self.lock: self.update_phase='checking'
                offer=updater.latest_release()
                with self.lock:
                    self.remember_update(offer)
                    if not offer:
                        self.update_phase='idle'; return
                    self.update_phase='downloading'
                path=updater.download_update(offer,progress)
                with self.lock:
                    self.update_phase='installing'; self.update_file=str(path)
                vpn=self.vpn()
                if vpn.get('locked') or vpn.get('state')!='idle': raise RuntimeError('Verified installer saved, but VPN is no longer disconnected. Unlock before installation.')
                updater.launch_installer(path)
                with self.lock:
                    self.update_phase='opened'; self.update_message='Installer opened. Complete the installation and reopen FreeVPN.'
                    self.shutdown_requested.set()
            except Exception as e:
                with self.lock:
                    self.update_phase='error'; self.update_message=str(e)[:700]
            finally:
                with self.lock: self.update_busy=False
        threading.Thread(target=task,daemon=True).start()
    def refresh(self):
        with self.lock:
            if self.offline or self.feed=='loading': return
            self.feed='loading'; self.error=''
        def task():
            try:
                rows=parse_feed(get_url(API,25000000)); self.relays=rows; self.feed='ready'
            except Exception as e: self.feed='error'; self.error=str(e)[:250]
        threading.Thread(target=task,daemon=True).start()
    def import_profile(self,raw):
        if self.offline: raise RuntimeError('Profile import is disabled in offline preview')
        if not LINUX: raise RuntimeError('WireGuard profile import is Linux-only in 1.4; use a VPN Gate relay.')
        if self.vpn().get('locked') or self.busy: raise RuntimeError('Disconnect before importing a profile')
        raw=resolve_wireguard(raw); parse_wg(raw); self.imported=raw
    def invoke(self,action,request=None):
        if self.offline: raise RuntimeError('Network operations disabled in screenshot/test mode')
        if not (LINUX or NATIVE): raise RuntimeError('Unsupported platform')
        with self.lock:
            if self.update_busy: raise RuntimeError('An update is already in progress')
            if action=='connect' and self.update_offer: raise RuntimeError('FreeVPN must be updated before connecting')
            if self.busy: raise RuntimeError('A VPN operation is already in progress')
            self.busy=True; self.action_error=''; self.ip=''; self.exit={}; self.exit_checked=0; self.exit_generation+=1
        def task():
            try:
                self.perform_vpn_action(action,request)
            except Exception as e: self.action_error=str(e)[:500]
            finally: self.busy=False
        threading.Thread(target=task,daemon=True).start()
    def set_policy(self,policy):
        if self.offline: raise RuntimeError('Offline preview cannot change preferences')
        if policy not in ('modern','compatibility','automatic'): raise ValueError('Unknown encryption policy')
        with self.lock:
            if self.busy or self.update_busy or self.update_offer: raise RuntimeError('Wait for the current operation to finish')
            # This changes the next connection only, never a running tunnel.
            save_json(self.policy_path,{'policy':policy})
            self.policy=policy
    def connect(self,data):
        if data.get('wireguard'):
            if not self.imported: raise ValueError('Import a WireGuard profile first')
            req=dict(kind='wireguard',raw=self.imported,country='Imported WireGuard')
        else:
            r=next((x for x in self.relays if x['ip']==data.get('ip')),None)
            if not r: raise ValueError('Select a relay first')
            req=dict(kind='openvpn',raw=r['raw'],ip=r['ip'],country=r['country'],legacy=self.policy=='compatibility',automatic=self.policy=='automatic')
        self.invoke('connect',req)
    def watch(self,ids=None):
        with self.lock:
            if self.offline: raise RuntimeError('Breach checks are disabled in screenshot/test mode')
            if self.watch_busy: return
            ids=ids if ids is not None else [x['id'] for x in self.vault.snapshot()]; self.watch_busy=True
        def task():
            try:
                self.vault.check_many(ids,self.stopped)
            finally: self.watch_busy=False
        threading.Thread(target=task,daemon=True).start()
    def set_background(self,on):
        if self.offline: raise RuntimeError('Background monitoring is unavailable')
        if NATIVE:
            background.change(on); self.background=background.enabled(); return
        if not LINUX: raise RuntimeError('Background monitoring is unavailable')
        subprocess.run(['systemctl','--user','daemon-reload'],capture_output=True,timeout=10)
        p=subprocess.run(['systemctl','--user','enable' if on else 'disable','--now','freevpn-watch.timer'],capture_output=True,text=True,timeout=20)
        if p.returncode: raise RuntimeError((p.stderr or 'Could not change background timer')[-300:])
        self.background=timer_enabled()
        if on and not self.background: raise RuntimeError('The background timer did not activate')
    def monitor(self):
        while not self.stopped.wait(5):
            if not self.update_checked or time.monotonic()-self.update_checked>=updater.CHECK_INTERVAL: self.check_updates()
            vpn=self.vpn()
            with self.lock:
                connected=vpn.get('state')=='connected'
                if not connected:
                    if self.exit or self.ip:
                        self.exit_generation+=1
                    self.ip=''; self.exit={}; self.exit_checked=0
                elif not self.busy and not self.ip_busy and (not self.exit_checked or time.monotonic()-self.exit_checked>=60):
                    self.ip_busy=True
                    generation=self.exit_generation
                    endpoint=vpn.get('endpoint','')
                    expected=next((r['code'] for r in self.relays if r['ip']==endpoint),'')
                    def checkip(generation=generation,endpoint=endpoint,expected=expected):
                        try:
                            result=check_exit(expected)
                            current=self.vpn()
                            with self.lock:
                                if generation==self.exit_generation and current.get('state')=='connected' and current.get('endpoint','')==endpoint and not self.busy:
                                    self.exit=result; self.ip=result['ip'] or result['trace_ip']; self.exit_checked=time.monotonic()
                        finally:
                            with self.lock: self.ip_busy=False
                    threading.Thread(target=checkip,daemon=True).start()
            if not self.watch_busy:
                due=self.vault.due()
                if due: self.watch(due)

class Server(ThreadingHTTPServer):
    daemon_threads=True
    def __init__(self,state):
        super().__init__(('127.0.0.1',0),Handler); self.state=state; self.token=secrets.token_urlsafe(32); self.origin=f'http://127.0.0.1:{self.server_port}'; self.url=self.origin+'/'+self.token+'/'

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def send(self,status,data,mime='application/json; charset=utf-8'):
        if not isinstance(data,bytes): data=json.dumps(data,ensure_ascii=False).encode()
        self.send_response(status); self.send_header('Content-Type',mime); self.send_header('Content-Length',str(len(data))); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Referrer-Policy','no-referrer'); self.send_header('X-Frame-Options','DENY'); self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"); self.end_headers(); self.wfile.write(data)
    def route(self):
        if self.headers.get('Host')!=f'127.0.0.1:{self.server.server_port}': return None
        p='/'+self.server.token+'/'
        if not self.path.startswith(p): return None
        return self.path[len(p):]
    def do_GET(self):
        path=self.route()
        if path=='': self.send(200,UI,'text/html; charset=utf-8')
        elif path=='style.css': self.send(200,CSS,'text/css; charset=utf-8')
        elif path=='app.js': self.send(200,JS,'text/javascript; charset=utf-8')
        elif path=='api/state' and hmac.compare_digest(self.headers.get('X-FreeVPN',''),self.server.token): self.send(200,self.server.state.snapshot())
        else: self.send(404,{'error':'Not found'})
    def do_POST(self):
        path=self.route(); token=self.headers.get('X-FreeVPN','')
        if path is None or not hmac.compare_digest(token,self.server.token) or self.headers.get('Origin')!=self.server.origin or self.headers.get('Content-Type','').split(';')[0]!='application/json': self.send(403,{'error':'Forbidden'}); return
        try:
            length=int(self.headers.get('Content-Length','0'))
            if not 0<=length<=100000: raise ValueError('Request too large')
            data=json.loads(self.rfile.read(length)); s=self.server.state
            if s.update_offer and path not in ('api/update/start','api/disconnect'):
                self.send(409,{'error':'A mandatory FreeVPN update is available'}); return
            if path=='api/update/start': s.begin_update()
            elif path=='api/refresh': s.refresh()
            elif path=='api/connect': s.connect(data)
            elif path=='api/policy': s.set_policy(data.get('policy'))
            elif path=='api/disconnect': s.invoke('disconnect')
            elif path=='api/import': s.import_profile(data['profile'])
            elif path=='api/password/add':
                if s.offline: raise RuntimeError('Password storage is disabled in screenshot/test mode')
                id=s.vault.add(data.get('label',''),data['digest']); data.clear(); s.watch([id])
            elif path=='api/password/remove':
                if s.offline: raise RuntimeError('Password storage is disabled in offline preview')
                s.vault.remove(data['id'])
            elif path=='api/password/check': s.watch()
            elif path=='api/password/background': s.set_background(data.get('enabled') is True)
            else: self.send(404,{'error':'Not found'}); return
            self.send(200,{'ok':True})
        except Exception as e: self.send(400,{'error':str(e)[:500]})

def find_browser():
    if LINUX:
        return next((p for p in (shutil.which(x) for x in ['chromium','chromium-browser','google-chrome-stable','google-chrome','microsoft-edge-stable','microsoft-edge','brave-browser']) if p),None)
    if platform.system()=='Windows':
        paths=[Path(os.environ.get(k,''))/r'Microsoft\Edge\Application\msedge.exe' for k in ('ProgramFiles(x86)','ProgramFiles')]+[Path(os.environ.get(k,''))/r'Google\Chrome\Application\chrome.exe' for k in ('ProgramFiles','LOCALAPPDATA')]
        return next((str(x) for x in paths if x.is_file()),None)
    return next((x for x in ('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome','/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge','/Applications/Chromium.app/Contents/MacOS/Chromium') if Path(x).is_file()),None)
def geometry():
    try:
        if LINUX:
            r=subprocess.run(['xrandr','--current'],capture_output=True,text=True,timeout=3)
            # Prefer the primary display's work area over the combined multi-monitor canvas.
            m=re.search(r' connected primary (\d+)x(\d+)\+(-?\d+)\+(-?\d+)',r.stdout)
            if m:
                w,h,x,y=map(int,m.groups()); height=min(890,max(560,h-90)); return max(x,x+w-460),max(y,y+h-height-56),height
            m=re.search(r'current (\d+) x (\d+)',r.stdout)
            if m:
                w,h=map(int,m.groups()); height=min(890,max(560,h-90)); return max(0,w-460),max(0,h-height-56),height
        if SYSTEM=='Windows':
            import ctypes
            from ctypes import wintypes
            work=wintypes.RECT(); ctypes.windll.user32.SystemParametersInfoW(48,0,ctypes.byref(work),0)
            if work.right>work.left:
                height=min(890,max(500,work.bottom-work.top-30)); return work.right-460,work.bottom-height-16,height
        elif SYSTEM=='Darwin':
            from AppKit import NSScreen
            screen=NSScreen.mainScreen(); frame=screen.frame(); visible=screen.visibleFrame(); height=min(890,max(500,int(visible.size.height)-30)); return int(visible.origin.x+visible.size.width)-460,int(frame.size.height-visible.origin.y)-height-16,height
        import tkinter as tk
        r=tk.Tk(); r.withdraw(); x,y=r.winfo_screenwidth(),r.winfo_screenheight(); r.destroy(); h=min(890,max(560,y-90)); return max(0,x-460),max(0,y-h-56),h
    except Exception: return 1000,120,840

def main():
    p=argparse.ArgumentParser(); p.add_argument('--smoke-test',action='store_true'); p.add_argument('--serve',action='store_true'); p.add_argument('--offline',action='store_true'); p.add_argument('--port-file'); p.add_argument('--watch-once',action='store_true'); a=p.parse_args()
    if a.smoke_test:
        assert b'FreeVPN' in UI and b'--accent' in CSS and b'api/' in JS
        from core import password_digest
        assert password_digest('test')=='A94A8FE5CCB19BA61C4C0873D391E987982FBBD3'
        return
    if a.watch_once: Vault().check_many(); return
    state=State(a.offline); server=Server(state)
    if a.port_file: Path(a.port_file).write_text(server.url)
    if a.serve:
        print(server.url,flush=True); server.serve_forever(); return
    thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
    if NATIVE:
        try:
            import webview
            x,y,h=geometry(); window=webview.create_window('FreeVPN',server.url,width=440,height=h,x=x,y=y,resizable=False,on_top=True,text_select=True)
            def close_for_update():
                while not state.stopped.wait(.25):
                    if state.shutdown_requested.is_set():
                        window.destroy(); return
            webview.start(close_for_update,gui='edgechromium' if SYSTEM=='Windows' else 'cocoa',private_mode=True,debug=False)
        finally: state.stopped.set(); server.shutdown()
        return
    browser=find_browser()
    if not browser:
        msg='FreeVPN requires Chromium, Chrome or Microsoft Edge to render its local interface.'
        if LINUX and shutil.which('zenity'): subprocess.run(['zenity','--error','--text='+msg])
        else: print(msg,file=sys.stderr)
        return
    x,y,h=geometry()
    with tempfile.TemporaryDirectory(prefix='freevpn-ui-') as profile:
        proc=subprocess.Popen([browser,'--app='+server.url,'--user-data-dir='+profile,f'--window-size=440,{h}',f'--window-position={x},{y}','--no-first-run','--no-default-browser-check','--disable-background-networking','--disable-sync','--disable-extensions','--no-proxy-server','--disable-features=PasswordManagerOnboarding,PasswordLeakDetection','--disable-save-password-bubble'])
        try:
            while proc.poll() is None:
                if state.shutdown_requested.wait(.25):
                    proc.terminate()
                    try: proc.wait(timeout=8)
                    except subprocess.TimeoutExpired: proc.kill(); proc.wait()
                    break
        finally: state.stopped.set(); server.shutdown()
if __name__=='__main__': main()
