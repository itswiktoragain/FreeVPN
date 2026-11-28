"""Bundle the Homebrew OpenVPN engine and its full non-system Mach-O dependency closure."""
import json,os,re,shutil,subprocess,sys,tarfile,tempfile
from pathlib import Path
APP=Path(sys.argv[1]).resolve(); RELEASE=Path(sys.argv[2]).resolve(); ARCH=sys.argv[3]
DEST=APP/'Contents'/'Frameworks'/'freevpn-engine'
LICENSES=APP/'Contents'/'Resources'/'OpenVPN-licenses'
DEST.mkdir(parents=True,exist_ok=True); LICENSES.mkdir(parents=True,exist_ok=True); RELEASE.mkdir(parents=True,exist_ok=True)
def run(*a): return subprocess.check_output([str(x) for x in a],text=True).strip()
def system(p): return p.startswith(('/usr/lib/','/System/Library/','/Library/Apple/System/Library/'))
prefix=Path(run('brew','--prefix'))
origin=Path(run('brew','--prefix','openvpn'))/'sbin'/'openvpn'
def deps(p):
    return [m.group(1) for line in run('otool','-L',p).splitlines()[1:] if (m:=re.match(r'\s*(.*?) \(compatibility version ',line))]
def rpaths(p):
    return re.findall(r'cmd LC_RPATH\s+cmdsize \d+\s+path (.*?) \(offset \d+\)',run('otool','-l',p))
def resolve(ref,owner):
    if ref.startswith('@loader_path/'): choices=[owner.parent/ref[len('@loader_path/'):]]
    elif ref.startswith('@executable_path/'): choices=[origin.parent/ref[len('@executable_path/'):]]
    elif ref.startswith('@rpath/'):
        suffix=ref[len('@rpath/'):]
        roots=[owner.parent,origin.parent,prefix/'lib']
        for rp in rpaths(owner)+rpaths(origin):
            rp=rp.replace('@loader_path',str(owner.parent)).replace('@executable_path',str(origin.parent))
            if rp.startswith('/'): roots.append(Path(rp))
        choices=[root/suffix for root in roots]
    elif ref.startswith('/'): choices=[Path(ref)]
    else: raise RuntimeError('Unexpected Mach-O reference '+ref)
    for p in choices:
        if p.is_file(): return p.resolve()
    raise RuntimeError('Missing non-system dependency '+ref+' from '+str(owner))
files={}; names={}; changes={}
def copy(src,exe=False):
    src=src.resolve()
    if src in files:return files[src]
    name='openvpn' if exe else src.name
    if name in names and names[name]!=src: raise RuntimeError('Mach-O filename collision: '+name)
    names[name]=src; dst=DEST/name; files[src]=dst; shutil.copy2(src,dst); dst.chmod(0o755)
    changes[src]=[]
    for ref in deps(src):
        if system(ref):continue
        dep=resolve(ref,src)
        if dep==src:continue
        target=copy(dep)
        changes[src].append((ref,'@loader_path/'+target.name))
    return dst
binary=copy(origin,True)
for src,dst in files.items():
    if dst!=binary: subprocess.run(['install_name_tool','-id','@loader_path/'+dst.name,str(dst)],check=True)
    for old,new in changes[src]: subprocess.run(['install_name_tool','-change',old,new,str(dst)],check=True)
    subprocess.run(['codesign','--force','--sign','-','--timestamp=none',str(dst)],check=True)
    for ref in deps(dst):
        if not system(ref) and not (ref.startswith('@loader_path/') and (DEST/ref[len('@loader_path/'):]).is_file()):
            raise RuntimeError('Non-bundled dependency remains: '+ref)
    subprocess.run(['codesign','--verify','--strict',str(dst)],check=True)
print(run(binary,'--version'))
owners=set()
cellar=Path(run('brew','--cellar'))
for src in files:
    try: owners.add(src.relative_to(cellar).parts[0])
    except ValueError: raise RuntimeError('Unexpected non-system library origin: '+str(src))
with tempfile.TemporaryDirectory() as td:
    sources=Path(td)
    for formula in sorted(owners):
        keg=Path(run('brew','--prefix',formula))
        d=LICENSES/formula; d.mkdir(exist_ok=True)
        for p in keg.iterdir():
            if p.is_file() and re.match(r'^(COPYING|LICENSE|LICENCE|NOTICE|COPYRIGHT)',p.name,re.I): shutil.copy2(p,d/p.name)
        info=run('brew','info','--json=v2',formula)
        (d/'formula.json').write_text(info+'\n')
        (sources/(formula.replace('/','_')+'-formula.json')).write_text(info+'\n')
        subprocess.run(['brew','fetch','--build-from-source',formula],check=True)
        cache=Path(run('brew','--cache','--build-from-source',formula))
        if not cache.is_file(): raise RuntimeError('Corresponding source archive missing for '+formula)
        shutil.copy2(cache,sources/(formula.replace('/','_')+'-'+cache.name))
    with tarfile.open(RELEASE/('FreeVPN-OpenVPN-macOS-'+ARCH+'-sources.tar.gz'),'w:gz') as tar:
        tar.add(sources,arcname='sources')
print('Bundled engine and',len(files)-1,'non-system libraries')
