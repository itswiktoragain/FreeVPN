#!/usr/bin/env python3
import os,sys,tempfile,unittest,base64,json,threading,urllib.request,urllib.error,hashlib,subprocess
from pathlib import Path
from core import parse_ovpn,parse_wg,firewall,breach_count,password_digest,resolve_wireguard,parse_feed,openvpn_failure,openvpn_attempts,retry_relay_failure,check_exit,parse_exit_trace,windows_routes_match,ROUTE_PROBES,connection_diagnostic
RAW='client\nremote vpn.example 443\nproto tcp\ncipher AES-128-CBC\nauth SHA1\n<ca>\n-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----\n</ca>\nauth-user-pass\nup /tmp/bad\nplugin /tmp/bad.so\n'
KEY=base64.b64encode(b'a'*32).decode()
WG=f'[Interface]\nPrivateKey = {KEY}\nAddress = 10.1.1.2/32, fd00::2/128\nDNS = 10.1.1.1\n[Peer]\nPublicKey = {KEY}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 8.8.8.8:51820\n'
class Tests(unittest.TestCase):
    def test_strict(self):
        p=parse_ovpn(RAW,'8.8.8.8'); s=p['config']; self.assertIn('data-ciphers AES-256-GCM:CHACHA20-POLY1305:AES-128-GCM',s); self.assertNotIn('CBC',s); self.assertNotIn('/tmp/bad',s); self.assertIn('tls-version-min 1.2',s); self.assertIn('remote-cert-tls server',s); self.assertIn('allow-compression no',s)
    def test_compat(self):
        p=parse_ovpn(RAW,'8.8.8.8',True); self.assertIn('data-ciphers-fallback AES-128-CBC',p['config']); self.assertTrue(p['legacy']); self.assertIn('\ndata-ciphers AES-128-CBC\n',p['config']); self.assertNotIn('AES-256-GCM',p['config'])
    def test_vpngate_guest_and_nonnegotiating_aead(self):
        raw=RAW.replace('auth-user-pass\n','')
        s=parse_ovpn(raw,'8.8.8.8')['config']
        self.assertIn('auth-user-pass /run/freevpn/credentials\n',s)
        self.assertIn('\ncipher AES-128-GCM\n',s)
        self.assertIn('\ndata-ciphers-fallback AES-128-GCM\n',s)
        self.assertNotIn('CBC',s)
        self.assertNotIn('BF-CBC',s)
        self.assertIn('remote-cert-tls server\n',s)
        self.assertIn('tls-version-min 1.2\n',s)
        self.assertIn('allow-compression no\n',s)
        gcm=parse_ovpn(raw.replace('AES-128-CBC','AES-128-GCM'),'8.8.8.8')['config']
        self.assertIn('\ndata-ciphers-fallback AES-128-GCM\n',gcm)
        legacy=parse_ovpn(raw,'8.8.8.8',True)['config']
        self.assertIn('\ncipher AES-128-CBC\n',legacy)
        self.assertIn('\ndata-ciphers-fallback AES-128-CBC\n',legacy)
        self.assertIn('\nauth SHA1\n',legacy)
        self.assertIn('auth-user-pass /run/freevpn/credentials',legacy)
        arbitrary=parse_ovpn(raw+'\nauth-user-pass /tmp/not-allowed\n','8.8.8.8')['config']
        self.assertNotIn('/tmp/not-allowed',arbitrary)
        self.assertEqual(arbitrary.count('auth-user-pass '),1)
    def test_profile_auth_and_bounded_retries(self):
        raw=RAW.replace('auth-user-pass\n','')+'<cert>\nCERT\n</cert>\n<key>\nKEY\n</key>\n'
        plan=openvpn_attempts(raw,'8.8.8.8')
        self.assertEqual([(p['cipher'],p['auth_method']) for p in plan],[('AES-128-GCM','certificate'),('AES-128-GCM','guest'),('AES-256-GCM','certificate'),('AES-256-GCM','guest')])
        for p in plan:
            self.assertEqual((p['ip'],p['port'],p['proto']),('8.8.8.8',443,'tcp'))
            self.assertIn('auth SHA1\n',p['config'])
            self.assertIn('tls-version-min 1.2\n',p['config'])
            self.assertIn('remote-cert-tls server\n',p['config'])
            self.assertNotIn('CBC',p['config'])
            self.assertEqual('auth-user-pass ' in p['config'],p['auth_method']=='guest')
        self.assertEqual(openvpn_attempts(raw+'\nauth-user-pass\n','8.8.8.8')[0]['auth_method'],'guest')
        self.assertEqual(len(openvpn_attempts(RAW,'8.8.8.8')),2)
        self.assertEqual(len(openvpn_attempts(raw,'8.8.8.8',True)),2)
        self.assertTrue(all(p['cipher']=='AES-128-CBC' for p in openvpn_attempts(raw,'8.8.8.8',True)))
        self.assertTrue(retry_relay_failure(openvpn_failure('AUTH_FAILED')))
        self.assertFalse(retry_relay_failure(openvpn_failure('VERIFY ERROR: expired')))
        self.assertFalse(retry_relay_failure(openvpn_failure('TLS Error')))
        with self.assertRaises(ValueError): parse_ovpn(RAW,'8.8.8.8',auth_method='certificate')
        with self.assertRaises(ValueError): parse_ovpn(RAW,'8.8.8.8',modern_cipher='AES-128-CBC')
    def test_exit_verification(self):
        def fetch(ip='8.8.8.8',trace='8.8.8.8',country='JP',missing=False):
            def response(url,cap):
                if 'ipify' in url: return ip.encode()
                if missing: raise OSError('fixture failure')
                return ('ip='+trace+'\nloc='+country+'\ncolo=NRT\n').encode()
            return response
        x=check_exit('JP',fetch())
        self.assertEqual((x['state'],x['country'],x['ip']),('observed','JP','8.8.8.8'))
        self.assertEqual(check_exit('JP',fetch(country='PL'))['state'],'country_mismatch')
        self.assertEqual(check_exit('JP',fetch(trace='9.9.9.9'))['state'],'different_ips')
        self.assertEqual(check_exit('JP',fetch(trace='2606:4700::1111'))['state'],'ipv6')
        self.assertEqual(check_exit('JP',fetch(missing=True))['state'],'partial')
        with self.assertRaises(ValueError): parse_exit_trace(b'ip=127.0.0.1\nloc=JP\n')
        self.assertTrue(windows_routes_match('FreeVPN',lambda a:'freevpn'))
        self.assertFalse(windows_routes_match('FreeVPN',lambda a:'Ethernet' if a==ROUTE_PROBES[-1] else 'FreeVPN'))
    def test_explicit_automatic_policy(self):
        raw=RAW.replace('auth-user-pass\n','')+'<cert>\nCERT\n</cert>\n<key>\nKEY\n</key>\n'
        modern=openvpn_attempts(raw,'8.8.8.8')
        auto=openvpn_attempts(raw,'8.8.8.8',automatic=True)
        self.assertEqual(len(auto),6)
        self.assertEqual(auto[:4],modern)
        self.assertTrue(all(not p['legacy'] and 'CBC' not in p['config'] for p in auto[:4]))
        self.assertTrue(all(p['legacy'] and p['cipher']=='AES-128-CBC' for p in auto[4:]))
        self.assertEqual({(p['ip'],p['port'],p['proto']) for p in auto},{('8.8.8.8',443,'tcp')})
        self.assertTrue(all('remote-cert-tls server' in p['config'] and 'tls-version-min 1.2' in p['config'] for p in auto))
        self.assertEqual(len(openvpn_attempts(raw.replace('AES-128-CBC','AES-128-GCM'),'8.8.8.8',automatic=True)),4)
        self.assertTrue(all(not p['legacy'] for p in openvpn_attempts(raw.replace('AES-128-CBC','BF-CBC'),'8.8.8.8',automatic=True)))
        with self.assertRaises(ValueError): openvpn_attempts(raw,'8.8.8.8',True,True)
    def test_saved_encryption_policy(self):
        import app
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            with patch.object(app,'CONFIG',Path(d)),patch.object(app.State,'check_updates'),patch.object(app.State,'refresh'),patch.object(app.State,'monitor'),patch.object(app,'timer_enabled',return_value=False),patch.object(app.updater,'cached_offer',return_value=None):
                s=app.State(); self.assertEqual(s.policy,'modern')
                s.set_policy('automatic')
                restored=app.State(); self.assertEqual(restored.policy,'automatic')
                restored.relays=[{'ip':'8.8.8.8','raw':RAW,'country':'Test'}]
                with patch.object(restored,'invoke') as call:
                    restored.connect({'ip':'8.8.8.8','legacy':True})
                    self.assertTrue(call.call_args.args[1]['automatic'])
                    self.assertFalse(call.call_args.args[1]['legacy'])
                restored.set_policy('modern')
                self.assertEqual(app.State().policy,'modern')
                with self.assertRaises(ValueError): restored.set_policy('unknown')
    def test_openvpn_failure(self):
        self.assertEqual(openvpn_failure('AUTH: Received control message: AUTH_FAILED').code,'auth')
        self.assertEqual(openvpn_failure('AUTH_FAILED,Data channel cipher negotiation failed (no shared cipher)').code,'cipher')
        self.assertEqual(openvpn_failure('VERIFY ERROR: certificate has expired').code,'certificate')
        self.assertEqual(openvpn_failure('TLS Error: TLS handshake failed').code,'tls')
        self.assertIsNone(openvpn_failure('TLS: initial untrusted session promoted to trusted'))
        self.assertEqual(openvpn_failure('Options error: unsupported option').code,'configuration')
        self.assertEqual(openvpn_failure('Cannot open TUN/TAP dev').code,'adapter')
        profile=parse_ovpn(RAW,'8.8.8.8',True)
        d=connection_diagnostic(profile,'routing',RuntimeError('test'),1,2)
        self.assertEqual((d['failure'],d['cipher'],d['legacy'],d['attempt']),('route','AES-128-CBC',True,1))
        self.assertNotIn('config',d)
    def test_untrusted_ip(self):
        for ip in ['127.0.0.1','10.0.0.1','192.0.2.1','224.0.0.1','8.8.8.8\nadd rule inet x y accept']:
            with self.assertRaises(ValueError): parse_ovpn(RAW,ip)
    def test_wireguard(self):
        s=parse_wg(resolve_wireguard(WG))['config']; self.assertIn('FwMark = 0x4656',s); self.assertNotIn('fd00',s); self.assertNotIn('::/0',s); self.assertNotIn('DNS',s)
        for bad in [WG.replace('Address =','PreUp = curl bad\nAddress ='),WG.replace('0.0.0.0/0, ::/0','10.0.0.0/8'),WG.replace('8.8.8.8','192.168.1.1')]:
            with self.assertRaises(ValueError): parse_wg(bad)
    def test_firewall(self):
        s=firewall(parse_wg(WG)); self.assertIn('policy drop',s); self.assertIn('meta mark 0x4656 ip daddr 8.8.8.8 udp dport 51820 accept',s); self.assertIn('meta nfproto ipv4 oifname "freevpn0" accept',s); self.assertNotIn('ct state established,related accept\nadd chain',s); self.assertIn('hook forward',s)
        s=firewall(parse_ovpn(RAW,'8.8.8.8')); self.assertIn('meta skuid 0 ip daddr 8.8.8.8 tcp dport 443 accept',s)
    def test_range(self):
        digest=password_digest('test only'); self.assertEqual(digest,hashlib.sha1(b'test only').hexdigest().upper()); calls=[]
        def fake(url,cap,headers):
            calls.append((url,headers)); return (digest[5:]+':17\r\n'+'F'*35+':0\r\n').encode()
        self.assertEqual(breach_count(digest,fake),17); self.assertEqual(calls[0][0].split('/')[-1],digest[:5]); self.assertEqual(calls[0][1]['Add-Padding'],'true'); self.assertNotIn(digest[5:],calls[0][0]); self.assertEqual(breach_count(digest,lambda *x:('F'*35+':0\r\n').encode()),0)
        with self.assertRaises(ValueError): breach_count(digest,lambda *x:b'Not a valid response')
    def test_version(self):
        from core import VERSION
        self.assertEqual(VERSION,'1.4')
    def test_pf_rules(self):
        from native_helper import pf_rules
        p=parse_ovpn(RAW,'8.8.8.8'); s=pf_rules(p,'utun20')
        self.assertIn('pass quick on utun20 inet all keep state (if-bound)',s)
        self.assertIn('pass out quick inet proto tcp from any to 8.8.8.8 port 443 keep state (if-bound)',s)
        self.assertTrue(s.endswith('block drop quick all\n'))
        self.assertNotIn('utun20',pf_rules(p))
        with self.assertRaises(ValueError): pf_rules(p,'utun20; pass all')
    def test_native_tap_listing(self):
        from native_helper import tap_alias,clean_child_env
        self.assertEqual(tap_alias('{1234}\tFreeVPN\troot\\tap0901\n'),'FreeVPN')
        self.assertEqual(tap_alias('{1234}\tFreeVPN\ttap0901\n'),'FreeVPN')
        self.assertIsNone(tap_alias('{1234}\tOther\tovpn-dco\n'))
        with self.assertRaises(RuntimeError): tap_alias('{1234}\tFreeVPN\tovpn-dco\n')
        with self.assertRaises(RuntimeError): tap_alias('{1234}\tFreeVPN\ttap0901\n{5678}\tFreeVPN\ttap0901\n')
        env=clean_child_env({'PSModulePath':'incompatible','PYTHONHOME':'bundle','PATH':'system','KEEP':'1'})
        self.assertNotIn('PSModulePath',env); self.assertNotIn('PYTHONHOME',env); self.assertEqual(env['KEEP'],'1')
    def test_updater_release_selection(self):
        import updater
        def release(tag,system='Windows',machine='AMD64',draft=False,preview=True):
            name=updater.package_name(tag,system,machine)
            return {'tag_name':tag,'published_at':'2026-01-01T00:00:00Z','draft':draft,'prerelease':preview,'assets':[
                {'name':name,'state':'uploaded','size':20,'browser_download_url':updater.asset_url(tag,name)},
                {'name':'SHA256SUMS.txt','state':'uploaded','size':80,'browser_download_url':updater.asset_url(tag,'SHA256SUMS.txt')}]}
        rows=[release('v1.9'),release('v1.10'),release('v1.12',draft=True),release('v1.2.1'),release('v1.1')]
        self.assertEqual(updater.choose_release(rows,'1.2','Windows','AMD64')['tag'],'v1.10')
        bad=release('v1.11'); bad['assets'][0]['browser_download_url']='https://evil.example/FreeVPN.exe'
        self.assertEqual(updater.choose_release(rows+[bad],'1.2','Windows','AMD64')['tag'],'v1.10')
        incomplete=release('v2.0'); incomplete['assets'].pop()
        self.assertIsNone(updater.choose_release([incomplete],'1.2','Windows','AMD64'))
        self.assertIsNone(updater.choose_release(rows,'1.10','Windows','AMD64'))
        self.assertEqual(updater.package_name('v1.3','Darwin','arm64'),'FreeVPN-1.3-macOS-arm64.dmg')
        self.assertEqual(updater.package_name('v1.3','Linux','x86_64'),'freevpn_1.3_amd64.deb')
        self.assertFalse(updater.safe_download_url('https://github.com.evil.example/a'))
        self.assertFalse(updater.safe_download_url('http://github.com/a'))
        self.assertTrue(updater.safe_download_url('https://release-assets.githubusercontent.com/a'))
    def test_updater_download_checksum(self):
        import updater,io
        from unittest.mock import patch
        data=b'installer fixture'; tag='v1.5'; name=updater.package_name(tag)
        digest=hashlib.sha256(data).hexdigest()
        offer={'tag':tag,'name':name,'size':len(data),'digest':'sha256:'+digest,'preview':True}
        def fetch(url):
            return io.BytesIO((digest+'  '+name+'\n').encode() if url.endswith('SHA256SUMS.txt') else data)
        with tempfile.TemporaryDirectory() as d:
            location=Path(d)/'update'; location.mkdir()
            with patch.object(updater.tempfile,'mkdtemp',return_value=str(location)):
                p=updater.download_update(offer,opener=fetch)
                self.assertEqual(p.read_bytes(),data)
            location=Path(d)/'corrupt'; location.mkdir()
            def corrupt(url):
                return fetch(url) if url.endswith('SHA256SUMS.txt') else io.BytesIO(b'x'*len(data))
            with patch.object(updater.tempfile,'mkdtemp',return_value=str(location)):
                with self.assertRaises(ValueError): updater.download_update(offer,opener=corrupt)
            self.assertFalse(location.exists())
        with self.assertRaises(ValueError): updater.expected_hash((digest+'  '+name+'\n') .encode()*2,name)
    def test_updater_disconnect_and_install_flow(self):
        import app,updater,time
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            app.CONFIG=Path(d); s=app.State(offline=True); s.offline=False
            offer={'tag':'v1.5','name':updater.package_name('v1.5'),'size':20,'digest':'','preview':False}
            s.update_offer=offer
            calls=[]; status={'state':'connected','locked':True}
            s.vpn=lambda:dict(status)
            def disconnect(action,request=None):
                calls.append(action); status.update(state='idle',locked=False)
            s.perform_vpn_action=disconnect
            path=Path(d)/offer['name']
            def download(offer,progress):
                calls.append('download'); progress(20,20); return path
            def install(p):
                self.assertEqual(p,path); calls.append('install')
            with patch.object(updater,'latest_release',return_value=offer),patch.object(updater,'download_update',side_effect=download),patch.object(updater,'launch_installer',side_effect=install):
                self.assertEqual(calls,[]) # Merely discovering the release does not unlock.
                s.begin_update()
                self.assertTrue(s.shutdown_requested.wait(5))
                self.assertEqual(calls,['disconnect','download','install'])
            self.assertEqual(s.update_phase,'opened')
    def test_mandatory_update_api_gate(self):
        import app,updater
        with tempfile.TemporaryDirectory() as d:
            app.CONFIG=Path(d); s=app.State(offline=True)
            s.update_offer={'tag':'v1.5','name':updater.package_name('v1.5'),'size':20,'preview':False}
            server=app.Server(s); thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
            try:
                headers={'X-FreeVPN':server.token,'Origin':server.origin,'Content-Type':'application/json'}
                with urllib.request.urlopen(urllib.request.Request(server.url+'api/state',headers=headers)) as r:
                    self.assertTrue(json.load(r)['update']['required'])
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(urllib.request.Request(server.url+'api/refresh',headers=headers,data=b'{}'))
                self.assertEqual(ctx.exception.code,409)
            finally: server.shutdown(); server.server_close()
    def test_http(self):
        import app
        with tempfile.TemporaryDirectory() as d:
            app.CONFIG=Path(d); s=app.State(offline=True); server=app.Server(s); t=threading.Thread(target=server.serve_forever,daemon=True); t.start()
            try:
                with urllib.request.urlopen(server.url) as r: self.assertIn(b'FreeVPN',r.read()); self.assertIn("default-src 'none'",r.headers['Content-Security-Policy'])
                def request(path,headers={},data=None): return urllib.request.urlopen(urllib.request.Request(server.url+path,headers=headers,data=data))
                with self.assertRaises(urllib.error.HTTPError) as ctx: request('api/state'); self.assertEqual(ctx.exception.code,404)
                with request('api/state',{'X-FreeVPN':server.token}) as r: self.assertTrue(json.load(r)['offline'])
                with self.assertRaises(urllib.error.HTTPError) as ctx: request('api/refresh',{'X-FreeVPN':server.token,'Origin':'https://malicious.test','Content-Type':'application/json'},b'{}')
                self.assertEqual(ctx.exception.code,403)
                with request('api/refresh',{'X-FreeVPN':server.token,'Origin':server.origin,'Content-Type':'application/json'},b'{}') as r: self.assertTrue(json.load(r)['ok'])
                with self.assertRaises(urllib.error.HTTPError) as ctx: request('api/password/add',{'X-FreeVPN':server.token,'Origin':server.origin,'Content-Type':'application/json'},b'{"label":"test","digest":"'+b'A'*40+b'"}')
                self.assertEqual(ctx.exception.code,400)
            finally: server.shutdown(); server.server_close()
    def test_vault(self):
        import app
        with tempfile.TemporaryDirectory() as d:
            app.CONFIG=Path(d); v=app.Vault(); secrets={}
            def keyring(action,id,value=None):
                if action=='store': secrets[id]=value
                elif action=='lookup': return secrets[id]
                else: secrets.pop(id,None)
            v.secret=keyring; fingerprint=password_digest('fixture secret'); id=v.add('Fixture',fingerprint); self.assertEqual(secrets[id],fingerprint); self.assertNotIn(fingerprint,v.path.read_text()); self.assertNotIn('fixture secret',v.path.read_text()); self.assertEqual(v.snapshot()[0]['label'],'Fixture'); v.remove(id); self.assertFalse(v.snapshot()); self.assertFalse(secrets)
if __name__=='__main__': unittest.main(verbosity=2)
