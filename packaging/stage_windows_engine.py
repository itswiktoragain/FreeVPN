"""Build-time download of the official, hash-verified OpenVPN Community MSI."""
import hashlib,json,re,shutil,sys,urllib.request,urllib.parse
from pathlib import Path
import yaml

DEST=Path(sys.argv[1]); RELEASE=Path(sys.argv[2])
DEST.mkdir(parents=True,exist_ok=True); RELEASE.mkdir(parents=True,exist_ok=True)
RAW='https://raw.githubusercontent.com/microsoft/winget-pkgs/master/manifests/o/OpenVPNTechnologies/OpenVPN'
class SecureRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        if urllib.parse.urlsplit(newurl).scheme!='https': raise RuntimeError('Refusing non-HTTPS redirect')
        return super().redirect_request(req,fp,code,msg,headers,newurl)
opener=urllib.request.build_opener(SecureRedirect())
def request(url):
    return opener.open(urllib.request.Request(url,headers={'User-Agent':'FreeVPN-release-builder'}),timeout=120)
def version_key(v):
    m=re.fullmatch(r'2\.(\d+)\.(\d+)(?:-I(\d+))?',v,re.I)
    return tuple(map(int,(m.group(1),m.group(2),m.group(3) or '0'))) if m and int(m.group(1))>=6 else None
def download(url,p,expected=None,official=True):
    allowed={'swupdate.openvpn.org','swupdate.openvpn.net','build.openvpn.net','openvpn.net','www.openvpn.net','github.com'}
    if official and (urllib.parse.urlsplit(url).scheme!='https' or urllib.parse.urlsplit(url).hostname not in allowed): raise RuntimeError('Unapproved engine download: '+url)
    with request(url) as r:
        if urllib.parse.urlsplit(r.geturl()).scheme!='https': raise RuntimeError('Refusing non-HTTPS engine download')
        # Official origins can redirect to a CDN. The MSI is additionally verified
        # against the trusted winget manifest SHA-256 and Authenticode signature.
        print('Resolved download:',r.geturl())
        with p.open('wb') as f: shutil.copyfileobj(r,f)
    h=hashlib.sha256(p.read_bytes()).hexdigest()
    if expected and h.lower()!=expected.lower(): p.unlink(); raise RuntimeError('Installer SHA-256 mismatch')
    return h
version='2.7.9-I002' # Known installer paired with the verified v2.7.9 source release.
manifest_url=RAW+'/'+version+'/OpenVPNTechnologies.OpenVPN.installer.yaml'
with request(manifest_url) as r: manifest=yaml.safe_load(r.read())
entry=next(x for x in manifest['Installers'] if x['Architecture']=='x64' and x['InstallerUrl'].lower().endswith('.msi'))
url=entry['InstallerUrl']; expected=entry['InstallerSha256']
if not re.fullmatch(r'[0-9a-fA-F]{64}',expected): raise ValueError('Missing trusted SHA-256')
digest=download(url,DEST/'OpenVPN.msi',expected)
base='2.'+str(version_key(version)[0])+'.'+str(version_key(version)[1])
source=RELEASE/'FreeVPN-OpenVPN-Windows-source.tar.gz'
# Official upstream release asset, not a guessed mirror URL.
source_url='https://github.com/OpenVPN/openvpn/releases/download/v2.7.9/openvpn-2.7.9.tar.gz'
source_expected='c42a6ed892ddfe2d6e3317a5040f19bec5827564affb2fe3f2b3904a94daacb1'
if base!='2.7.9': raise RuntimeError('Source version does not match the pinned installer')
source_digest=download(source_url,source,source_expected)
info={'version':version,'sha256':digest,'url':url,'winget_manifest':manifest_url,'source_url':source_url,'source_sha256':source_digest,'upstream':'https://github.com/OpenVPN/openvpn','driver_source':'https://github.com/OpenVPN/tap-windows6'}
(DEST/'engine.json').write_text(json.dumps(info,indent=2)+'\n',encoding='utf-8')
(RELEASE/'FreeVPN-OpenVPN-Windows-provenance.json').write_text(json.dumps(info,indent=2)+'\n',encoding='utf-8')
print('Staged verified OpenVPN',version)
