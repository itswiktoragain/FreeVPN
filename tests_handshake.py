#!/usr/bin/env python3
"""Integration test: isolated local OpenVPN peer, real TLS/AEAD and CBC, guest and cert auth.
This is not a VPN Gate or Windows firewall test. Run inside a private network namespace.
"""
import os,re,socket,subprocess,sys,tempfile,time
from pathlib import Path
from core import parse_ovpn,openvpn_failure,openvpn_attempts

def command(*args):
    subprocess.run([str(a) for a in args],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def stop(p):
    if p.poll() is None:
        p.terminate()
        try: p.wait(timeout=5)
        except subprocess.TimeoutExpired: p.kill(); p.wait()

def wait_log(p,log,marker,timeout=20):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        text=log.read_text(errors='replace') if log.exists() else ''
        if marker in text: return text
        if p.poll() is not None: raise AssertionError('OpenVPN exited before '+marker+'\n'+text[-6000:])
        time.sleep(.2)
    raise AssertionError('OpenVPN timed out waiting for '+marker+'\n'+text[-6000:])

engine=Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(prefix='freevpn-handshake-') as d:
    root=Path(d); os.chdir(root)
    command('ip','link','set','lo','up')
    command('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-sha256','-subj','/CN=FreeVPN Test CA','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout','ca.key','-out','ca.crt')
    for role in ('server','client'):
        command('openssl','req','-newkey','rsa:2048','-nodes','-subj','/CN=FreeVPN Test '+role,'-keyout',role+'.key','-out',role+'.csr')
        (root/(role+'.ext')).write_text('basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage='+('serverAuth' if role=='server' else 'clientAuth')+'\n')
        command('openssl','x509','-req','-in',role+'.csr','-CA','ca.crt','-CAkey','ca.key','-CAcreateserial','-days','1','-sha256','-extfile',role+'.ext','-out',role+'.crt')
    (root/'auth.sh').write_text('#!/bin/sh\n{ IFS= read -r user; IFS= read -r pass; } < "$1"\n[ "$user" = vpn ] && [ "$pass" = vpn ]\n')
    (root/'auth.sh').chmod(0o700)
    (root/'credentials').write_text('vpn\nvpn\n')
    (root/'credentials').chmod(0o600)
    def inline(name,file): return '<'+name+'>\n'+(root/file).read_text()+'</'+name+'>\n'
    for number,(method,legacy) in enumerate((('certificate',False),('guest',False),('certificate',True),('guest',True))):
        mode='compatibility' if legacy else 'modern'
        cipher='AES-128-CBC' if legacy else 'AES-128-GCM:AES-256-GCM'
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s: s.bind(('127.0.0.1',0)); port=s.getsockname()[1]
        server_config='local 127.0.0.1\nport '+str(port)+'\nproto udp4\ndev fvtestserver\ndev-type tun\nserver 10.77.0.0 255.255.255.0\nca ca.crt\ncert server.crt\nkey server.key\ndh none\nkeepalive 5 20\ndata-ciphers '+cipher+'\ndisable-dco\nallow-compression no\ntls-version-min 1.2\nverb 3\n'
        if legacy: server_config+='cipher AES-128-CBC\ndata-ciphers-fallback AES-128-CBC\nauth SHA1\n'
        if method=='guest': server_config+='verify-client-cert none\nscript-security 2\nauth-user-pass-verify '+str(root/'auth.sh')+' via-file\n'
        else: server_config+='verify-client-cert require\n'
        (root/'server.conf').write_text(server_config)
        slog=root/('server-'+method+'-'+mode+'.log')
        server=subprocess.Popen([str(engine),'--config','server.conf','--log',str(slog)])
        try:
            wait_log(server,slog,'Initialization Sequence Completed')
            raw='client\nremote 8.8.8.8 '+str(port)+'\nproto udp\ncipher AES-128-CBC\nauth SHA1\n'+inline('ca','ca.crt')
            if method=='certificate': raw+=inline('cert','client.crt')+inline('key','client.key')
            else: raw+='auth-user-pass\n'
            profile=parse_ovpn(raw,'8.8.8.8',legacy)
            assert profile['auth_method']==method,profile['auth_method']
            # Production profiles refuse private endpoints. The test alone redirects
            # to loopback inside an isolated network namespace.
            config=profile['config'].replace('remote 8.8.8.8 ','remote 127.0.0.1 ').replace('dev freevpn0','dev fvtestclient').replace('redirect-gateway def1\n','').replace('/run/freevpn/credentials',str(root/'credentials'))
            (root/'client.conf').write_text(config)
            clog=root/('client-'+method+'-'+mode+'.log')
            client=subprocess.Popen([str(engine),'--config','client.conf','--log',str(clog)])
            try:
                try: log=wait_log(client,clog,'Initialization Sequence Completed')
                except Exception:
                    print('Server diagnostics:\n'+slog.read_text(errors='replace')[-6000:],flush=True); raise
                assert openvpn_failure(log) is None,log
                expected=r"Data Channel: cipher 'AES-128-CBC'" if legacy else r"Data Channel: cipher 'AES-(?:128|256)-GCM'"
                assert re.search(expected,log),log
                print('Real OpenVPN '+method+' '+mode+' handshake passed',flush=True)
            finally: stop(client)
        finally: stop(server)
    # A CBC-only server must reject a strict Modern client, then accept the
    # explicit Automatic plan's compatible attempt. Use the same endpoint.
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
    server_config='local 127.0.0.1\nport '+str(port)+'\nproto udp4\ndev fvtestserver\ndev-type tun\nserver 10.77.0.0 255.255.255.0\nca ca.crt\ncert server.crt\nkey server.key\ndh none\nkeepalive 5 20\ncipher AES-128-CBC\ndata-ciphers AES-128-CBC\ndata-ciphers-fallback AES-128-CBC\nauth SHA1\ndisable-dco\nallow-compression no\ntls-version-min 1.2\nverify-client-cert none\nscript-security 2\nauth-user-pass-verify '+str(root/'auth.sh')+' via-file\nverb 3\n'
    (root/'server.conf').write_text(server_config)
    slog=root/'server-automatic.log'
    server=subprocess.Popen([str(engine),'--config','server.conf','--log',str(slog)])
    try:
        wait_log(server,slog,'Initialization Sequence Completed')
        raw='client\nremote 8.8.8.8 '+str(port)+'\nproto udp\ncipher AES-128-CBC\nauth SHA1\nauth-user-pass\n'+inline('ca','ca.crt')
        plan=openvpn_attempts(raw,'8.8.8.8',automatic=True)
        assert len(plan)==3
        for number,profile in enumerate(plan):
            config=profile['config'].replace('remote 8.8.8.8 ','remote 127.0.0.1 ').replace('dev freevpn0','dev fvtestclient').replace('redirect-gateway def1\n','').replace('/run/freevpn/credentials',str(root/'credentials'))
            (root/'client.conf').write_text(config)
            clog=root/('client-automatic-'+str(number)+'.log')
            client=subprocess.Popen([str(engine),'--config','client.conf','--log',str(clog)])
            try:
                if not profile['legacy']:
                    log=wait_log(client,clog,'AUTH_FAILED')
                    failure=openvpn_failure(log)
                    assert failure and failure.code in ('cipher','auth'),log
                    assert 'Initialization Sequence Completed' not in log,log
                else:
                    log=wait_log(client,clog,'Initialization Sequence Completed')
                    assert re.search(r"Data Channel: cipher 'AES-128-CBC'",log),log
                    print('Explicit Automatic fallback passed against CBC-only peer',flush=True)
            finally: stop(client)
    finally: stop(server)
print('Isolated local OpenVPN integration tests passed.')
