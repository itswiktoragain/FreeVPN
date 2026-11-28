"""FreeVPN's unprivileged, mandatory GitHub release updater."""
import hashlib,hmac,json,os,platform,re,shutil,ssl,subprocess,sys,tempfile,time
import urllib.parse,urllib.request
from pathlib import Path
from core import VERSION,get_url

REPO='itswiktoragain/FreeVPN'
API='https://api.github.com/repos/'+REPO+'/releases?per_page=50'
DOWNLOAD='https://github.com/'+REPO+'/releases/download/'
CDN={'github.com','release-assets.githubusercontent.com','objects.githubusercontent.com','github-releases.githubusercontent.com'}
MAX_PACKAGE=512*1024*1024
MAX_SUMS=65536
CHECK_INTERVAL=15*60

def version(value):
    m=re.fullmatch(r'v?([0-9]{1,5})\.([0-9]{1,5})(?:\.([0-9]{1,5}))?',value or '')
    if not m: raise ValueError('Unsupported version tag')
    return tuple(int(x or '0') for x in m.groups())

def package_name(tag,system=None,machine=None):
    if not re.fullmatch(r'v[0-9]{1,5}\.[0-9]{1,5}(?:\.[0-9]{1,5})?',tag or ''): raise ValueError('Invalid release tag')
    v=tag[1:]; system=system or platform.system(); machine=(machine or platform.machine()).lower()
    if system=='Windows' and machine in ('amd64','x86_64','x64'): return 'FreeVPN-'+v+'-Windows-x64-Setup.exe'
    if system=='Linux' and machine in ('amd64','x86_64','x64'): return 'freevpn_'+v+'_amd64.deb'
    if system=='Darwin' and machine in ('arm64','aarch64'): return 'FreeVPN-'+v+'-macOS-arm64.dmg'
    if system=='Darwin' and machine in ('amd64','x86_64','x64'): return 'FreeVPN-'+v+'-macOS-x64.dmg'
    raise ValueError('No update package for this platform')

def asset_url(tag,name):
    return DOWNLOAD+tag+'/'+name

def validate_offer(offer,installed=VERSION,system=None,machine=None):
    if not isinstance(offer,dict): raise ValueError('Invalid update metadata')
    tag=offer.get('tag','')
    if version(tag)<=version(installed): raise ValueError('Update is not newer')
    name=package_name(tag,system,machine)
    size=offer.get('size')
    if offer.get('name')!=name or type(size) is not int or not 1<=size<=MAX_PACKAGE: raise ValueError('Invalid update package')
    digest=offer.get('digest','')
    if not isinstance(digest,str) or (digest and not re.fullmatch(r'sha256:[a-f0-9]{64}',digest)): raise ValueError('Invalid release digest')
    return {'tag':tag,'name':name,'size':size,'digest':digest,'preview':offer.get('preview') is True}

def choose_release(rows,installed=VERSION,system=None,machine=None):
    if not isinstance(rows,list): raise ValueError('Invalid GitHub release list')
    candidates=[]
    for release in rows:
        try:
            if not isinstance(release,dict) or release.get('draft') or not release.get('published_at'): continue
            tag=release.get('tag_name','')
            if version(tag)<=version(installed): continue
            name=package_name(tag,system,machine)
            assets=release.get('assets',[])
            packages=[a for a in assets if a.get('name')==name and a.get('state')=='uploaded']
            sums=[a for a in assets if a.get('name')=='SHA256SUMS.txt' and a.get('state')=='uploaded']
            if len(packages)!=1 or len(sums)!=1: continue
            package=packages[0]; checksum=sums[0]
            if package.get('browser_download_url')!=asset_url(tag,name) or checksum.get('browser_download_url')!=asset_url(tag,'SHA256SUMS.txt'): continue
            if type(checksum.get('size')) is not int or not 1<=checksum['size']<=MAX_SUMS: continue
            offer=validate_offer({'tag':tag,'name':name,'size':package.get('size'),'digest':package.get('digest') or '','preview':bool(release.get('prerelease'))},installed,system,machine)
            candidates.append(offer)
        except (ValueError,TypeError,AttributeError): continue
    return max(candidates,key=lambda x:version(x['tag']),default=None)

def latest_release(fetch=get_url):
    data=fetch(API,4*1024*1024,{'Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'})
    return choose_release(json.loads(data))

def cached_offer(path):
    try:
        if path.stat().st_size>8192: return None
        return validate_offer(json.loads(path.read_text(encoding='utf-8')))
    except (OSError,ValueError,TypeError): return None

def expected_hash(raw,name):
    found=[]
    for line in raw.decode('utf-8').splitlines():
        m=re.fullmatch(r'([A-Fa-f0-9]{64}) [ *](.+)',line)
        if m and m.group(2)==name: found.append(m.group(1).lower())
    if len(found)!=1: raise ValueError('Release checksum missing or ambiguous')
    return found[0]

def safe_download_url(url):
    p=urllib.parse.urlsplit(url)
    return p.scheme=='https' and p.hostname in CDN and p.port in (None,443) and p.username is None and p.password is None

class AssetRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        if not safe_download_url(newurl): raise ValueError('Untrusted release download redirect')
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def open_asset(url):
    if not safe_download_url(url) or not url.startswith(DOWNLOAD): raise ValueError('Untrusted release asset')
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),AssetRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    r=opener.open(urllib.request.Request(url,headers={'User-Agent':'FreeVPN/'+VERSION,'Accept-Encoding':'identity'}),timeout=30)
    if not safe_download_url(r.geturl()):
        r.close(); raise ValueError('Untrusted release download destination')
    return r

def download_update(offer,progress=lambda done,total:None,opener=open_asset):
    offer=validate_offer(offer)
    tag=offer['tag']; name=offer['name']; total=offer['size']
    with opener(asset_url(tag,'SHA256SUMS.txt')) as response: raw=response.read(MAX_SUMS+1)
    if len(raw)>MAX_SUMS: raise ValueError('Release checksum file too large')
    expected=expected_hash(raw,name)
    if offer['digest'] and not hmac.compare_digest(offer['digest'],'sha256:'+expected): raise ValueError('GitHub asset digest and release checksum disagree')
    directory=Path(tempfile.mkdtemp(prefix='FreeVPN-update-'))
    partial=directory/(name+'.part'); target=directory/name
    try:
        sha=hashlib.sha256(); done=0; last=0; deadline=time.monotonic()+1800
        with opener(asset_url(tag,name)) as response,partial.open('xb') as f:
            while True:
                if time.monotonic()>deadline: raise TimeoutError('Update download timed out')
                chunk=response.read(128*1024)
                if not chunk: break
                done+=len(chunk)
                if done>total or done>MAX_PACKAGE: raise ValueError('Update is larger than published size')
                sha.update(chunk); f.write(chunk)
                if time.monotonic()-last>.2:
                    progress(done,total); last=time.monotonic()
            f.flush(); os.fsync(f.fileno())
        if done!=total or not hmac.compare_digest(sha.hexdigest(),expected): raise ValueError('Update checksum or file size mismatch; nothing was installed')
        os.replace(partial,target); progress(done,total)
        return target
    except Exception:
        shutil.rmtree(directory,ignore_errors=True)
        raise

def launch_installer(path):
    """Use the ordinary OS installation flow. No silent privileged installer."""
    path=Path(path).resolve()
    system=platform.system()
    if system=='Windows':
        import ctypes
        # Avoid passing PyInstaller's private DLL search directory to the installer.
        k=ctypes.WinDLL('kernel32.dll',use_last_error=True,winmode=0x800)
        k.SetDllDirectoryW.argtypes=[ctypes.c_wchar_p]; k.SetDllDirectoryW.restype=ctypes.c_int
        bundle=getattr(sys,'_MEIPASS',None)
        if bundle and not k.SetDllDirectoryW(None): raise ctypes.WinError(ctypes.get_last_error())
        try: os.startfile(str(path))
        finally:
            if bundle: k.SetDllDirectoryW(str(bundle))
    elif system=='Darwin':
        subprocess.run(['/usr/bin/open',str(path)],check=True,timeout=20)
    elif system=='Linux':
        terminal=shutil.which('x-terminal-emulator')
        if terminal:
            subprocess.Popen([terminal,'-e','sudo','/usr/bin/apt','install',str(path)],start_new_session=True)
        else:
            gdebi=shutil.which('gdebi-gtk')
            if not gdebi: raise RuntimeError('No package installer or terminal available. Install the verified DEB with sudo apt install "'+str(path)+'".')
            subprocess.Popen([gdebi,str(path)],start_new_session=True)
    else: raise RuntimeError('No installer for this platform')
