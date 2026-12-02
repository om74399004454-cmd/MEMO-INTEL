#!/usr/bin/env python3
"""Local API for MEMO INTEL. Standard library only; intended for localhost use."""
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from pathlib import Path
import json, socket, ipaddress, urllib.request, urllib.error, ssl, datetime, re, os

ROOT = Path(__file__).resolve().parent
HOST, PORT = '0.0.0.0', int(os.environ.get('PORT', '8765'))

def valid_domain(host):
    host = host.strip().lower().rstrip('.')
    if not host or len(host) > 253 or not re.fullmatch(r'[a-z0-9.-]+', host) or '..' in host or host.startswith('.') or host.endswith('.'):
        raise ValueError('اسم النطاق غير صالح.')
    return host

def public_host(host):
    host = valid_domain(host)
    try:
        ip = ipaddress.ip_address(host)
        ips = [ip]
    except ValueError:
        try: ips = [ipaddress.ip_address(x[4][0]) for x in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)]
        except OSError: raise ValueError('تعذر العثور على عنوان للنطاق.')
    if not ips or any(not x.is_global for x in ips):
        raise ValueError('يُسمح بالنطاقات العامة فقط؛ العناوين المحلية والخاصة محظورة.')
    return host

def fetch_json(url, timeout=12):
    req = urllib.request.Request(url, headers={'User-Agent':'MEMO-INTEL/2.0','Accept':'application/json'})
    with urllib.request.urlopen(req, timeout=timeout) as r: return json.loads(r.read().decode('utf-8','replace'))

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl): return None

class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs): super().__init__(*args, directory=str(ROOT), **kwargs)
    def send_json(self, data, status=200):
        raw = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(status); self.send_header('Content-Type','application/json; charset=utf-8'); self.send_header('Content-Length',str(len(raw))); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Referrer-Policy','strict-origin-when-cross-origin'); self.send_header('X-Frame-Options','DENY'); self.send_header('Content-Security-Policy', "default-src 'self' https: data:; script-src 'self' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' https: data:; connect-src 'self' https:; frame-ancestors 'none'"); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        u = urlparse(self.path)
        if u.path == '/health':
            return self.send_json({'status':'ok','service':'MEMO INTEL'})
        if not u.path.startswith('/api/'): return super().do_GET()
        q = parse_qs(u.query); action = u.path.removeprefix('/api/')
        try:
            if action == 'dns':
                host = valid_domain(q.get('domain',[''])[0]); typ = q.get('type',['A'])[0].upper()
                if typ not in {'A','AAAA','MX','NS','TXT','CAA','CNAME'}: raise ValueError('نوع سجل DNS غير مدعوم.')
                data = fetch_json('https://dns.google/resolve?name='+host+'&type='+typ)
                return self.send_json({'domain':host,'type':typ,'status':data.get('Status'),'answers':data.get('Answer',[])})
            if action == 'rdap':
                host = valid_domain(q.get('domain',[''])[0]); data = fetch_json('https://rdap.org/domain/'+host)
                events = data.get('events',[])
                return self.send_json({'domain':host,'handle':data.get('handle'),'status':data.get('status',[]),'events':events,'nameservers':[x.get('ldhName') for x in data.get('nameservers',[]) if x.get('ldhName')],'note':'Public RDAP registration data; some fields may be redacted.'})
            if action == 'headers':
                host = public_host(q.get('domain',[''])[0]); req = urllib.request.Request('https://'+host+'/', method='HEAD', headers={'User-Agent':'MEMO-INTEL/2.0'})
                opener = urllib.request.build_opener(NoRedirect)
                try: resp = opener.open(req, timeout=10)
                except urllib.error.HTTPError as e: resp = e
                headers = dict(resp.headers.items()); status = getattr(resp,'status',getattr(resp,'code',None)); resp.close()
                checks = {k: headers.get(k) for k in ['Strict-Transport-Security','Content-Security-Policy','X-Content-Type-Options','X-Frame-Options','Referrer-Policy','Permissions-Policy']}
                return self.send_json({'domain':host,'http_status':status,'headers':checks,'present':sum(v is not None for v in checks.values()),'total':len(checks),'note':'A basic header review, not a complete penetration test.'})
            if action == 'tls':
                host = public_host(q.get('domain',[''])[0]); ctx = ssl.create_default_context()
                with socket.create_connection((host,443),timeout=8) as sock:
                    with ctx.wrap_socket(sock,server_hostname=host) as ss:
                        cert = ss.getpeercert(); cipher = ss.cipher()
                return self.send_json({'domain':host,'tls_version':ss.version(),'cipher':cipher[0] if cipher else None,'certificate_subject':cert.get('subject'),'issuer':cert.get('issuer'),'not_before':cert.get('notBefore'),'not_after':cert.get('notAfter'),'san':[v for k,v in cert.get('subjectAltName',[]) if k=='DNS'][:15]})
            if action == 'wayback':
                raw = q.get('url',[''])[0]; parsed = urlparse(raw)
                if parsed.scheme not in ('http','https') or not parsed.hostname: raise ValueError('أدخل رابط HTTP/HTTPS صالحاً.')
                host = public_host(parsed.hostname)
                api = 'https://web.archive.org/cdx/search/cdx?url='+urllib.parse.quote(raw, safe=':/?&=%')+'&output=json&filter=statuscode:200&fl=timestamp,original,statuscode&limit=20'
                rows = fetch_json(api)
                return self.send_json({'url':raw,'snapshots':rows[1:] if len(rows)>1 else []})
            if action == 'reverse':
                raw = q.get('ip',[''])[0]; ip = ipaddress.ip_address(raw)
                if not ip.is_global: raise ValueError('يسمح بعناوين IP العامة فقط.')
                try: name = socket.gethostbyaddr(str(ip))[0]
                except (socket.herror, OSError): name = None
                return self.send_json({'ip':str(ip),'reverse_dns':name})
            if action == 'redirect':
                raw = q.get('url',[''])[0]; parsed = urlparse(raw)
                if parsed.scheme not in ('http','https') or not parsed.hostname: raise ValueError('أدخل رابط HTTP/HTTPS صالحاً.')
                current = raw; chain = []
                opener = urllib.request.build_opener(NoRedirect)
                for _ in range(8):
                    parsed = urlparse(current); host = public_host(parsed.hostname)
                    req = urllib.request.Request(current, method='HEAD', headers={'User-Agent':'MEMO-INTEL/2.0'})
                    try: response = opener.open(req, timeout=8); code = response.status; location = response.headers.get('Location'); response.close()
                    except urllib.error.HTTPError as e: code = e.code; location = e.headers.get('Location'); e.close()
                    chain.append({'url':current,'status':code,'location':location})
                    if not location or code not in (301,302,303,307,308): break
                    current = urllib.parse.urljoin(current, location)
                return self.send_json({'redirect_chain':chain,'final_url':current,'max_hops':8})
            if action == 'ct':
                host = valid_domain(q.get('domain',[''])[0]); data = fetch_json('https://crt.sh/?q=%25.'+host+'&output=json')
                names = sorted({n.strip().lower() for row in data for n in row.get('name_value','').splitlines() if n.strip()})
                return self.send_json({'domain':host,'certificate_entries':len(data),'discovered_names':names[:100],'note':'Names from publicly logged certificates; not all are active subdomains.'})
            return self.send_json({'error':'Unknown API endpoint'},404)
        except Exception as e: return self.send_json({'error':str(e)},400)
    def log_message(self, fmt, *args): print('[MEMO INTEL]', fmt % args)

if __name__ == '__main__':
    print(f'MEMO INTEL listening on {HOST}:{PORT}')
    print('Press Ctrl+C to stop.')
    ThreadingHTTPServer((HOST,PORT),Handler).serve_forever()
