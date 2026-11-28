#!/usr/bin/env python3
import os,sys,tempfile,unittest,base64,json,threading,urllib.request,urllib.error,hashlib,subprocess
from pathlib import Path
from core import parse_ovpn,parse_wg,firewall,breach_count,password_digest,resolve_wireguard,parse_feed,openvpn_failure,openvpn_attempts,retry_relay_failure,check_exit,parse_exit_trace,windows_routes_match,ROUTE_PROBES
RAW='client\nremote vpn.example 443\nproto tcp\ncipher AES-128-CBC\nauth SHA1\n<ca>\n-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----\n</ca>\nauth-user-pass\nup /tmp/bad\nplugin /tmp/bad.so\n'
KEY=base64.b64encode(b'a'*32).decode()
WG=f'[Interface]\nPrivateKey = {KEY}\nAddress = 10.1.1.2/32, fd00::2/128\nDNS = 10.1.1.1\n[Peer]\nPublicKey = {KEY}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 8.8.8.8:51820\n'
class Tests(unittest.TestCase):
    def test_strict(self):
        p=parse_ovpn(RAW,'8.8.8.8'); s=p['config']; self.assertIn('data-ciphers AES-256-GCM:CHACHA20-POLY1305:AES-128-GCM',s); self.assertNotIn('CBC',s); self.assertNotIn('/tmp/bad',s); self.assertIn('tls-version-min 1.2',s); self.assertIn('remote-cert-tls server',s); self.assertIn('allow-compression no',s)
    def test_compat(self):
        p=parse_ovpn(RAW,'8.8.8.8',True); self.assertIn('data-ciphers-fallback AES-128-CBC',p['config']); self.assertTrue(p['legacy'])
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
    def test_openvpn_failure(self):
        self.assertEqual(openvpn_failure('AUTH: Received control message: AUTH_FAILED').code,'auth')
        self.assertEqual(openvpn_failure('AUTH_FAILED,Data channel cipher negotiation failed (no shared cipher)').code,'cipher')
        self.assertEqual(openvpn_failure('VERIFY ERROR: certificate has expired').code,'certificate')
        self.assertEqual(openvpn_failure('TLS Error: TLS handshake failed').code,'tls')
        self.assertIsNone(openvpn_failure('TLS: initial untrusted session promoted to trusted'))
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
        self.assertEqual(VERSION,'1.1.2')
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
