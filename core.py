#!/usr/bin/env python3
import base64,csv,hashlib,ipaddress,re,socket,ssl,urllib.request,urllib.parse,configparser
VERSION='1.1.2'
API='https://www.vpngate.net/api/iphone/'
HIBP='https://api.pwnedpasswords.com/range/'
IFACE='freevpn0'

def get_url(url,cap,headers=None):
    req=urllib.request.Request(url,headers={'User-Agent':'FreeVPN/'+VERSION,**(headers or {})})
    # Never use an inherited HTTP proxy for service traffic.
    class SameHostRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,req,fp,code,msg,headers,newurl):
            target=urllib.parse.urlsplit(newurl); original=urllib.parse.urlsplit(req.full_url)
            if target.scheme!='https' or target.hostname!=original.hostname or target.port not in (None,443): raise ValueError('Unexpected HTTPS redirect')
            return super().redirect_request(req,fp,code,msg,headers,newurl)
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),SameHostRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    with opener.open(req,timeout=18) as r:
        if urllib.parse.urlsplit(r.geturl()).scheme!='https' or urllib.parse.urlsplit(r.geturl()).hostname!=urllib.parse.urlsplit(url).hostname: raise ValueError('Unexpected HTTPS redirect')
        data=r.read(cap+1)
    if len(data)>cap: raise ValueError('Response too large')
    return data

def public_ipv4(ip):
    a=ipaddress.IPv4Address(ip)
    if not a.is_global or a.is_multicast or a.is_reserved: raise ValueError('A public unicast IPv4 endpoint is required')
    return str(a)

def parse_ovpn(raw,ip,legacy=False,auth_method=None,modern_cipher=None):
    ip=public_ipv4(ip)
    if not isinstance(raw,str) or len(raw)>100000 or '\x00' in raw: raise ValueError('Invalid profile')
    raw=raw.replace('\r\n','\n')
    def opt(name):
        m=re.search(r'^[ \t]*'+re.escape(name)+r'(?:[ \t]+([^\r\n#;]*))?[ \t]*
        return m.group(1).strip() if m and m.group(1) else ''
    remote=opt('remote').split()
    if len(remote) not in (2,3) or not remote[1].isdigit() or not 1<=int(remote[1])<=65535: raise ValueError('Invalid relay port')
    proto=(remote[2] if len(remote)>2 else opt('proto') or 'udp').lower()
    proto={'tcp':'tcp4-client','tcp4':'tcp4-client','tcp-client':'tcp4-client','tcp4-client':'tcp4-client','udp':'udp4','udp4':'udp4'}.get(proto)
    if not proto: raise ValueError('Unsupported protocol')
    # Older SoftEther peers use the advertised cipher instead of NCP.
    # Preserve the profile's control-channel HMAC, even with AEAD data
    # encryption (where --auth does not select the data packet authenticator).
    modern=('AES-256-GCM','CHACHA20-POLY1305','AES-128-GCM')
    allowed=modern+('AES-128-CBC','AES-256-CBC')
    advertised=(opt('cipher') or 'AES-128-CBC').upper()
    digest=(opt('auth') or 'SHA1').upper()
    if digest not in ('SHA1','SHA256','SHA384','SHA512'): raise ValueError('Unsupported profile authentication digest')
    ciphers=list(modern)
    cipher=advertised if advertised in modern else 'AES-128-GCM'
    if modern_cipher is not None:
        if legacy or modern_cipher not in modern: raise ValueError('Invalid modern cipher override')
        cipher=modern_cipher
    if legacy:
        if advertised not in allowed: raise ValueError('Unsupported compatibility cipher')
        cipher=advertised
        if cipher not in ciphers: ciphers.append(cipher)
    auth=digest
    extra=['cipher '+cipher,'data-ciphers-fallback '+cipher]
    ciphers=':'.join(ciphers)
    out=['client','dev '+IFACE,'dev-type tun','proto '+proto,f'remote {ip} {int(remote[1])}','nobind','persist-key','persist-tun','connect-retry 2 5','connect-retry-max 3','verb 3','auth-nocache','auth-retry none','data-ciphers '+ciphers,'auth '+auth,'tls-version-min 1.2','tls-cert-profile preferred','remote-cert-tls server','allow-compression no','disable-dco','redirect-gateway def1','pull-filter ignore "redirect-gateway"','pull-filter ignore "redirect-private"','pull-filter ignore "dhcp-option"','pull-filter ignore "route-ipv6"','pull-filter ignore "ifconfig-ipv6"','pull-filter ignore "route "','script-security 1',*extra]
    present=set()
    for tag in ('ca','cert','key','tls-auth','tls-crypt'):
        block=re.search(r'^\s*<'+tag+r'>\s*\n(.*?)^\s*</'+tag+r'>\s*$',raw,re.M|re.S|re.I)
        if not block:
            if tag=='ca': raise ValueError('Relay CA missing')
            continue
        body=block.group(1).strip()
        if not body or any(x in body for x in ('<','>','\x00')) or len(body)>50000 or any(ord(c)<32 and c not in '\r\n\t' for c in body): raise ValueError('Malformed inline certificate')
        present.add(tag)
        out.extend(['<'+tag+'>',body,'</'+tag+'>'])
    if opt('key-direction') in ('0','1'): out.append('key-direction '+opt('key-direction'))
    has_cert={'cert','key'}<=present
    if ('cert' in present)!=('key' in present): raise ValueError('Incomplete client certificate and key')
    asks_password=bool(re.search(r'^[ \t]*auth-user-pass(?:[ \t]+[^\r\n]*)?[ \t]*$',raw,re.M|re.I))
    # SoftEther chooses certificate authentication only when the username or
    # password is empty. Do not override an explicitly certificate-based profile.
    preferred='certificate' if has_cert and not asks_password else 'guest'
    auth_method=auth_method or preferred
    if auth_method not in ('guest','certificate') or (auth_method=='certificate' and not has_cert): raise ValueError('Invalid relay authentication method')
    if auth_method=='guest': out.append('auth-user-pass /run/freevpn/credentials')
    return {'config':'\n'.join(out)+'\n','ip':ip,'port':int(remote[1]),'proto':'tcp' if proto.startswith('tcp') else 'udp','kind':'openvpn','legacy':legacy,'auth_method':auth_method,'has_cert':has_cert,'cipher':cipher}

def openvpn_attempts(raw,ip,legacy=False):
    """Bounded, same-endpoint alternatives. Never downgrade Modern to CBC."""
    first=parse_ovpn(raw,ip,legacy)
    methods=[first['auth_method']]
    if first['has_cert']: methods.append('guest' if methods[0]=='certificate' else 'certificate')
    ciphers=[first['cipher']]
    if not legacy:
        ciphers.append('AES-256-GCM' if ciphers[0]=='AES-128-GCM' else 'AES-128-GCM')
    return [parse_ovpn(raw,ip,legacy,auth_method=method,modern_cipher=None if legacy else cipher)
            for cipher in ciphers for method in methods]

def retry_relay_failure(error):
    return isinstance(error,RelayError) and error.code in ('auth','cipher')


class RelayError(RuntimeError):
    def __init__(self,code,message):
        super().__init__(message)
        self.code=code

def openvpn_failure(log):
    """Classify a relay's actual reply; do not treat all AUTH_FAILED as cipher errors."""
    s=log.lower()
    if any(x in s for x in ('no shared cipher','data channel cipher negotiation failed','failed to negotiate cipher','no common cipher','cipher negotiation failed')):
        return RelayError('cipher','The relay rejected the encryption policy. Unlock, choose a different relay, or explicitly enable Compatibility for this older server.')
    if 'verify error' in s or 'certificate verify failed' in s or 'certificate verification failed' in s:
        return RelayError('certificate','The relay certificate did not pass verification. Unlock and choose another relay. Certificate checks remain enabled.')
    if 'auth_failed' in s:
        return RelayError('auth','The relay returned AUTH_FAILED. It may reject the guest login, client certificate or requested cipher. Unlock and try another relay, or explicitly choose Compatibility.')
    if 'tls error' in s or 'tls handshake failed' in s:
        return RelayError('tls','The relay could not establish a trusted TLS connection. Unlock and try another relay.')
    return None

def parse_feed(raw):
    lines=raw.decode('utf-8-sig','replace').splitlines(); start=next((i for i,x in enumerate(lines) if x.startswith('#HostName,')),None)
    if start is None: raise ValueError('Invalid relay directory')
    rows=[]; seen=set()
    for r in csv.DictReader([lines[start][1:]]+[x for x in lines[start+1:] if x and not x.startswith('*')]):
        try:
            ip=public_ipv4(r['IP']); country=r['CountryLong'].strip()[:60]; code=r['CountryShort'].strip().upper()
            if ip in seen or not country or not re.fullmatch('[A-Z]{2}',code): continue
            profile=base64.b64decode(r['OpenVPN_ConfigData_Base64'],validate=True).decode('utf-8-sig')
            parse_ovpn(profile,ip)
            rows.append(dict(ip=ip,country=country,code=code,score=int(r['Score']),ping=int(r['Ping']) if r['Ping'].isdigit() else -1,speed=max(0,int(r['Speed'])),raw=profile)); seen.add(ip)
        except (ValueError,KeyError,TypeError,UnicodeError,AttributeError): continue
    if not rows: raise ValueError('No compatible relay profiles were returned')
    return sorted(rows,key=lambda x:x['score'],reverse=True)

def resolve_wireguard(raw):
    # Only the unprivileged process resolves user-provided hostnames, before lockdown.
    p=re.search(r'^[ \t]*Endpoint[ \t]*=[ \t]*([A-Za-z0-9.-]+):(\d+)[ \t\r]*$',raw,re.M|re.I)
    if not p: raise ValueError('Expected a single IPv4 or hostname WireGuard endpoint')
    host=p.group(1); ip=public_ipv4(socket.getaddrinfo(host,None,socket.AF_INET,socket.SOCK_DGRAM)[0][4][0]); return raw[:p.start()]+f'Endpoint = {ip}:{p.group(2)}'+raw[p.end():]

def parse_wg(raw):
    if not isinstance(raw,str) or len(raw)>20000 or '\x00' in raw: raise ValueError('Invalid WireGuard profile')
    p=configparser.ConfigParser(interpolation=None,strict=True,inline_comment_prefixes=('#',';')); p.read_string(raw)
    if set(p.sections())!={'Interface','Peer'} or p.defaults(): raise ValueError('Only one WireGuard interface and one peer are supported')
    i,peer=p['Interface'],p['Peer']
    if set(i)-{'privatekey','address','dns','mtu','listenport'} or set(peer)-{'publickey','presharedkey','allowedips','endpoint','persistentkeepalive'}: raise ValueError('Unsupported directives (scripts, custom routes and hooks are never executed)')
    def key(v):
        if len(base64.b64decode(v,validate=True))!=32 or not re.fullmatch(r'[A-Za-z0-9+/]{43}=',v): raise ValueError('Invalid WireGuard key')
        return v
    addresses=[str(ipaddress.ip_interface(a.strip())) for a in i['address'].split(',') if ':' not in a]
    if not addresses: raise ValueError('An IPv4 tunnel address is required')
    allowed={str(ipaddress.ip_network(a.strip(),strict=False)) for a in peer['allowedips'].split(',')}
    if '0.0.0.0/0' not in allowed: raise ValueError('Full-tunnel WireGuard profile required (AllowedIPs = 0.0.0.0/0)')
    host,port=peer['endpoint'].rsplit(':',1); ip=public_ipv4(host); port=int(port)
    if not 1<=port<=65535: raise ValueError('Invalid WireGuard endpoint port')
    out=['[Interface]','PrivateKey = '+key(i['privatekey']),'Address = '+', '.join(addresses),'FwMark = 0x4656']
    if 'mtu' in i:
        mtu=int(i['mtu']);
        if not 576<=mtu<=9000: raise ValueError('Invalid MTU')
        out.append('MTU = '+str(mtu))
    out+=['[Peer]','PublicKey = '+key(peer['publickey']),'AllowedIPs = 0.0.0.0/0',f'Endpoint = {ip}:{port}','PersistentKeepalive = 15']
    if 'presharedkey' in peer: out.append('PresharedKey = '+key(peer['presharedkey']))
    return {'config':'\n'.join(out)+'\n','ip':ip,'port':port,'proto':'udp','kind':'wireguard','legacy':False}

def firewall(profile):
    ip=public_ipv4(profile['ip']); port=int(profile['port']); proto=profile['proto']
    if proto not in ('tcp','udp') or not 1<=port<=65535: raise ValueError('Invalid firewall endpoint')
    owner='meta mark 0x4656' if profile['kind']=='wireguard' else 'meta skuid 0'
    return f'''add table inet freevpn_guard
flush table inet freevpn_guard
add chain inet freevpn_guard output {{ type filter hook output priority -150; policy drop; }}
add rule inet freevpn_guard output oifname "lo" accept
add rule inet freevpn_guard output meta nfproto ipv4 oifname "{IFACE}" accept
add rule inet freevpn_guard output {owner} ip daddr {ip} {proto} dport {port} accept
add rule inet freevpn_guard output meta skuid 0 ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept
add chain inet freevpn_guard forward {{ type filter hook forward priority -150; policy drop; }}
add rule inet freevpn_guard forward meta nfproto ipv4 oifname "{IFACE}" accept
add rule inet freevpn_guard forward meta nfproto ipv4 iifname "{IFACE}" ct state established,related accept
'''

def password_digest(password):
    if not isinstance(password,str) or not password or len(password.encode())>4096: raise ValueError('Enter a nonempty password of up to 4096 bytes')
    return hashlib.sha1(password.encode('utf-8')).hexdigest().upper()

def breach_count(digest,fetch=get_url):
    if not re.fullmatch(r'[A-F0-9]{40}',digest): raise ValueError('Invalid password fingerprint')
    data=fetch(HIBP+digest[:5],300000,{'Add-Padding':'true'}).decode('ascii')
    valid=False; count=0
    for line in data.splitlines():
        m=re.fullmatch(r'([A-F0-9]{35}):(\d+)',line.strip())
        if m:
            valid=True
            if m.group(1)==digest[5:]: count=int(m.group(2))
    if not valid: raise ValueError('Invalid breach database response')
    return count
,raw,re.M|re.I)
        return m.group(1).strip() if m and m.group(1) else ''
    remote=opt('remote').split()
    if len(remote) not in (2,3) or not remote[1].isdigit() or not 1<=int(remote[1])<=65535: raise ValueError('Invalid relay port')
    proto=(remote[2] if len(remote)>2 else opt('proto') or 'udp').lower()
    proto={'tcp':'tcp4-client','tcp4':'tcp4-client','tcp-client':'tcp4-client','tcp4-client':'tcp4-client','udp':'udp4','udp4':'udp4'}.get(proto)
    if not proto: raise ValueError('Unsupported protocol')
    # SoftEther/VPN Gate peers can use the cipher advertised in OpenVPN's
    # option string instead of negotiating IV_CIPHERS. Specify a real AEAD
    # cipher and an AEAD-only fallback, not OpenVPN's historical BF-CBC OCC default.
    modern=('AES-256-GCM','CHACHA20-POLY1305','AES-128-GCM')
    allowed=modern+('AES-128-CBC','AES-256-CBC')
    advertised=(opt('cipher') or 'AES-128-CBC').upper()
    digest=(opt('auth') or 'SHA1').upper()
    ciphers=list(modern)
    cipher=advertised if advertised in modern else modern[0]
    auth='SHA256'
    if legacy:
        if advertised not in allowed or digest not in ('SHA1','SHA256','SHA384','SHA512'): raise ValueError('Unsupported compatibility cipher or digest')
        cipher=advertised
        if cipher not in ciphers: ciphers.append(cipher)
        if cipher.endswith('-CBC'): auth=digest
    # tls-auth HMAC is independent of the authenticated data-channel cipher.
    if re.search(r'^[ \t]*<tls-auth>[ \t]*$',raw,re.M|re.I):
        if digest not in ('SHA1','SHA256','SHA384','SHA512'): raise ValueError('Unsupported TLS authentication digest')
        auth=digest
    extra=['cipher '+cipher,'data-ciphers-fallback '+cipher]
    ciphers=':'.join(ciphers)
    out=['client','dev '+IFACE,'dev-type tun','proto '+proto,f'remote {ip} {int(remote[1])}','nobind','persist-key','persist-tun','connect-retry 2 5','connect-retry-max 3','verb 3','auth-nocache','data-ciphers '+ciphers,'auth '+auth,'tls-version-min 1.2','tls-cert-profile preferred','remote-cert-tls server','allow-compression no','disable-dco','redirect-gateway def1','pull-filter ignore "redirect-gateway"','pull-filter ignore "redirect-private"','pull-filter ignore "dhcp-option"','pull-filter ignore "route-ipv6"','pull-filter ignore "ifconfig-ipv6"','pull-filter ignore "route "','script-security 1',*extra]
    for tag in ('ca','cert','key','tls-auth','tls-crypt'):
        block=re.search(r'^\s*<'+tag+r'>\s*\n(.*?)^\s*</'+tag+r'>\s*$',raw,re.M|re.S|re.I)
        if not block:
            if tag=='ca': raise ValueError('Relay CA missing')
            continue
        body=block.group(1).strip()
        if not body or any(x in body for x in ('<','>','\x00')) or len(body)>50000 or any(ord(c)<32 and c not in '\r\n\t' for c in body): raise ValueError('Malformed inline certificate')
        out.extend(['<'+tag+'>',body,'</'+tag+'>'])
    if opt('key-direction') in ('0','1'): out.append('key-direction '+opt('key-direction'))
    # The VPN Gate directory is a public service, not a generic profile import.
    # Always send its public guest credentials; the downloaded file can omit
    # auth-user-pass even when the relay expects password authentication.
    # Never trust a profile-supplied credential file path or username/password.
    out.append('auth-user-pass /run/freevpn/credentials')
    return {'config':'\n'.join(out)+'\n','ip':ip,'port':int(remote[1]),'proto':'tcp' if proto.startswith('tcp') else 'udp','kind':'openvpn','legacy':legacy}

class RelayError(RuntimeError):
    def __init__(self,code,message):
        super().__init__(message)
        self.code=code

def openvpn_failure(log):
    """Classify a relay's actual reply; do not treat all AUTH_FAILED as cipher errors."""
    s=log.lower()
    if any(x in s for x in ('no shared cipher','data channel cipher negotiation failed','failed to negotiate cipher','no common cipher','cipher negotiation failed')):
        return RelayError('cipher','The relay rejected the encryption policy. Unlock, choose a different relay, or explicitly enable Compatibility for this older server.')
    if 'verify error' in s or 'certificate verify failed' in s or 'certificate verification failed' in s:
        return RelayError('certificate','The relay certificate did not pass verification. Unlock and choose another relay. Certificate checks remain enabled.')
    if 'auth_failed' in s:
        return RelayError('auth','The relay rejected the public VPN Gate login (AUTH_FAILED). Unlock and try a different relay. If this keeps happening, try the explicit Compatibility policy.')
    if 'tls error' in s or 'tls handshake failed' in s:
        return RelayError('tls','The relay could not establish a trusted TLS connection. Unlock and try another relay.')
    return None

def parse_feed(raw):
    lines=raw.decode('utf-8-sig','replace').splitlines(); start=next((i for i,x in enumerate(lines) if x.startswith('#HostName,')),None)
    if start is None: raise ValueError('Invalid relay directory')
    rows=[]; seen=set()
    for r in csv.DictReader([lines[start][1:]]+[x for x in lines[start+1:] if x and not x.startswith('*')]):
        try:
            ip=public_ipv4(r['IP']); country=r['CountryLong'].strip()[:60]; code=r['CountryShort'].strip().upper()
            if ip in seen or not country or not re.fullmatch('[A-Z]{2}',code): continue
            profile=base64.b64decode(r['OpenVPN_ConfigData_Base64'],validate=True).decode('utf-8-sig')
            parse_ovpn(profile,ip)
            rows.append(dict(ip=ip,country=country,code=code,score=int(r['Score']),ping=int(r['Ping']) if r['Ping'].isdigit() else -1,speed=max(0,int(r['Speed'])),raw=profile)); seen.add(ip)
        except (ValueError,KeyError,TypeError,UnicodeError,AttributeError): continue
    if not rows: raise ValueError('No compatible relay profiles were returned')
    return sorted(rows,key=lambda x:x['score'],reverse=True)

def resolve_wireguard(raw):
    # Only the unprivileged process resolves user-provided hostnames, before lockdown.
    p=re.search(r'^[ \t]*Endpoint[ \t]*=[ \t]*([A-Za-z0-9.-]+):(\d+)[ \t\r]*$',raw,re.M|re.I)
    if not p: raise ValueError('Expected a single IPv4 or hostname WireGuard endpoint')
    host=p.group(1); ip=public_ipv4(socket.getaddrinfo(host,None,socket.AF_INET,socket.SOCK_DGRAM)[0][4][0]); return raw[:p.start()]+f'Endpoint = {ip}:{p.group(2)}'+raw[p.end():]

def parse_wg(raw):
    if not isinstance(raw,str) or len(raw)>20000 or '\x00' in raw: raise ValueError('Invalid WireGuard profile')
    p=configparser.ConfigParser(interpolation=None,strict=True,inline_comment_prefixes=('#',';')); p.read_string(raw)
    if set(p.sections())!={'Interface','Peer'} or p.defaults(): raise ValueError('Only one WireGuard interface and one peer are supported')
    i,peer=p['Interface'],p['Peer']
    if set(i)-{'privatekey','address','dns','mtu','listenport'} or set(peer)-{'publickey','presharedkey','allowedips','endpoint','persistentkeepalive'}: raise ValueError('Unsupported directives (scripts, custom routes and hooks are never executed)')
    def key(v):
        if len(base64.b64decode(v,validate=True))!=32 or not re.fullmatch(r'[A-Za-z0-9+/]{43}=',v): raise ValueError('Invalid WireGuard key')
        return v
    addresses=[str(ipaddress.ip_interface(a.strip())) for a in i['address'].split(',') if ':' not in a]
    if not addresses: raise ValueError('An IPv4 tunnel address is required')
    allowed={str(ipaddress.ip_network(a.strip(),strict=False)) for a in peer['allowedips'].split(',')}
    if '0.0.0.0/0' not in allowed: raise ValueError('Full-tunnel WireGuard profile required (AllowedIPs = 0.0.0.0/0)')
    host,port=peer['endpoint'].rsplit(':',1); ip=public_ipv4(host); port=int(port)
    if not 1<=port<=65535: raise ValueError('Invalid WireGuard endpoint port')
    out=['[Interface]','PrivateKey = '+key(i['privatekey']),'Address = '+', '.join(addresses),'FwMark = 0x4656']
    if 'mtu' in i:
        mtu=int(i['mtu']);
        if not 576<=mtu<=9000: raise ValueError('Invalid MTU')
        out.append('MTU = '+str(mtu))
    out+=['[Peer]','PublicKey = '+key(peer['publickey']),'AllowedIPs = 0.0.0.0/0',f'Endpoint = {ip}:{port}','PersistentKeepalive = 15']
    if 'presharedkey' in peer: out.append('PresharedKey = '+key(peer['presharedkey']))
    return {'config':'\n'.join(out)+'\n','ip':ip,'port':port,'proto':'udp','kind':'wireguard','legacy':False}

def firewall(profile):
    ip=public_ipv4(profile['ip']); port=int(profile['port']); proto=profile['proto']
    if proto not in ('tcp','udp') or not 1<=port<=65535: raise ValueError('Invalid firewall endpoint')
    owner='meta mark 0x4656' if profile['kind']=='wireguard' else 'meta skuid 0'
    return f'''add table inet freevpn_guard
flush table inet freevpn_guard
add chain inet freevpn_guard output {{ type filter hook output priority -150; policy drop; }}
add rule inet freevpn_guard output oifname "lo" accept
add rule inet freevpn_guard output meta nfproto ipv4 oifname "{IFACE}" accept
add rule inet freevpn_guard output {owner} ip daddr {ip} {proto} dport {port} accept
add rule inet freevpn_guard output meta skuid 0 ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept
add chain inet freevpn_guard forward {{ type filter hook forward priority -150; policy drop; }}
add rule inet freevpn_guard forward meta nfproto ipv4 oifname "{IFACE}" accept
add rule inet freevpn_guard forward meta nfproto ipv4 iifname "{IFACE}" ct state established,related accept
'''

def password_digest(password):
    if not isinstance(password,str) or not password or len(password.encode())>4096: raise ValueError('Enter a nonempty password of up to 4096 bytes')
    return hashlib.sha1(password.encode('utf-8')).hexdigest().upper()

def breach_count(digest,fetch=get_url):
    if not re.fullmatch(r'[A-F0-9]{40}',digest): raise ValueError('Invalid password fingerprint')
    data=fetch(HIBP+digest[:5],300000,{'Add-Padding':'true'}).decode('ascii')
    valid=False; count=0
    for line in data.splitlines():
        m=re.fullmatch(r'([A-F0-9]{35}):(\d+)',line.strip())
        if m:
            valid=True
            if m.group(1)==digest[5:]: count=int(m.group(2))
    if not valid: raise ValueError('Invalid breach database response')
    return count
