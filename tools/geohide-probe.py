#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
geohide-probe.py - порт tools/geohide-probe.ps1 для Linux (Mi A1, postmarketOS).
Проверяет живость прокси GeoHide с домашнего провайдера и обновляет health.txt
в ISa1m0n/ai-hosts, чтобы NextDNS обновлялся, даже когда ПК выключен.

Логика один в один с PowerShell-версией:
 1. Раз в 3 часа полный перебор EU-адресов GeoHide (или DoH-пул, если GeoHide молчит).
 2. Каждый час быстрая проверка MAIN/ALT, лечение пинов из custom-hosts.txt,
    проверка сборки hosts-ai.txt.
 3. Поиск адреса для Gemini (страницы + AI Studio) и проверка модели без входа.
 4. Коммит health.txt через GitHub API и repository_dispatch в nextdns-sync.

Зависимостей нет: только python3 (stdlib) и notify-send (необязательно).
Токен: /var/lib/ai-hosts-probe/token (одна строка, права 600).
Параметры: -DryRun, -Force, -NoNotify, -ForceCommit (как в ps1).
"""

import base64
import datetime
import fcntl
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# --- параметры (как в geohide-probe.ps1) ---
REPO = 'ISa1m0n/ai-hosts'
DISPATCH_REPO = 'ISa1m0n/nextdns-sync'
BRANCH = 'main'
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get('GEOHIDE_PROBE_DATA', '/var/lib/ai-hosts-probe')
TOKEN_FILE = os.path.join(DATA_DIR, 'token')
LOG_FILE = os.path.join(DATA_DIR, 'geohide-probe.log')
STATE_FILE = os.path.join(DATA_DIR, 'geohide-probe.state')
LOCK_FILE = os.path.join(DATA_DIR, 'geohide-probe.lock')
COVER_CACHE = os.path.join(DATA_DIR, 'coverage-domains.txt')
DOH_CACHE = os.path.join(DATA_DIR, 'doh-servers.txt')
EU_HOSTS = 'https://raw.githubusercontent.com/Internet-Helper/GeoHideDNS/refs/heads/main/hosts/eu/hosts'
TEST_DOMAINS = ['claude.ai', 'chatgpt.com', 'platform.claude.com']
DOH_TIMEOUT = 4
COVER_MIN = 0.75
FULL_SCAN_EVERY = 3 * 3600
NOTIFY_EVERY = 6 * 3600
API_HEALTH = 'https://api.github.com/repos/%s/contents/health.txt' % REPO

DRY_RUN = False
FORCE = False
NO_NOTIFY = False
FORCE_COMMIT = False

DOH_SERVERS = [
    'https://dns.dagami.ru/dns-query',
    'https://doh.zapret.moe/dns-query',
    'https://dns.bezmezhau.com/dns-query',
]
COVER_DOMAINS = [
    'chatgpt.com', 'claude.ai', 'platform.claude.com', 'openrouter.ai', 'deepl.com',
    'last.fm', 'www.deezer.com', 'grok.com', 'windsurf.com', 'huggingface.co',
    'meta.ai', 'opencode.ai',
]
# Хосты веб-чата Gemini: для числового пина на них нужен ответ модели, а не только 200.
GEMINI_PIN_DOMAINS = ['gemini.google.com', 'bard.google.com', 'geminiweb-pa.clients6.google.com']

SSL_CTX = ssl.create_default_context()


def parse_args(argv):
    global DRY_RUN, FORCE, NO_NOTIFY, FORCE_COMMIT
    for a in argv[1:]:
        k = a.lstrip('-').lower()
        if k == 'dryrun':
            DRY_RUN = True
        elif k == 'force':
            FORCE = True
        elif k == 'nonotify':
            NO_NOTIFY = True
        elif k == 'forcecommit':
            FORCE_COMMIT = True
        else:
            print('Unknown option: %s' % a, file=sys.stderr)
            sys.exit(64)


def log(msg):
    line = '%s %s' % (time.strftime('%Y-%m-%d %H:%M:%S'), msg)
    print(line, flush=True)
    try:
        with open(LOG_FILE, 'a', encoding='utf-8') as f:
            f.write(line + '\n')
        if os.path.getsize(LOG_FILE) > 512 * 1024:
            with open(LOG_FILE, 'r', encoding='utf-8', errors='replace') as f:
                keep = f.readlines()[-400:]
            with open(LOG_FILE, 'w', encoding='utf-8') as f:
                f.writelines(keep)
    except Exception:
        pass


# --- состояние и уведомления ---
def read_state():
    s = {}
    try:
        with open(STATE_FILE, 'r', encoding='utf-8') as f:
            for l in f:
                m = re.match(r'^(\S+)\s+(\d+)\s*$', l)
                if m:
                    s[m.group(1)] = int(m.group(2))
    except Exception:
        pass
    return s


def write_state(s):
    try:
        with open(STATE_FILE, 'w', encoding='utf-8') as f:
            for k, v in s.items():
                f.write('%s %d\n' % (k, v))
    except Exception:
        pass


def alert(key, title, text):
    if NO_NOTIFY:
        return
    state = read_state()
    now = int(time.time())
    if key in state and (now - state[key]) < NOTIFY_EVERY:
        return
    state[key] = now
    write_state(state)
    try:
        env = dict(os.environ)
        env.setdefault('DISPLAY', ':0')
        uid = os.getuid()
        env.setdefault('DBUS_SESSION_BUS_ADDRESS', 'unix:path=/run/user/%d/bus' % uid)
        env.setdefault('XDG_RUNTIME_DIR', '/run/user/%d' % uid)
        subprocess.run(['notify-send', '-a', 'ai-hosts-probe', '-u', 'normal', '-t', '10000', title, text],
                       env=env, timeout=8, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass
    log('Уведомление: %s - %s' % (title, text))


# --- сеть: обычные запросы (GitHub API и raw) ---
def net_request(url, method='GET', headers=None, body=None, timeout=20):
    req = urllib.request.Request(url, data=body, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read()


def net_get_text(url, timeout=20):
    st, data = net_request(url, timeout=timeout)
    return data.decode('utf-8', errors='replace')


def raw_text(path, timeout=20):
    return net_get_text('https://raw.githubusercontent.com/%s/%s/%s' % (REPO, BRANCH, path), timeout=timeout)


# --- сеть: HTTPS к конкретному IP (аналог curl --resolve) ---
def http_request(host, ip=None, path='/', method='GET', headers=None,
                 connect_timeout=4, total_timeout=8, body=None,
                 max_body=None, want_headers=False):
    """Возвращает dict: status, location, tls_time, body, set_cookies, error."""
    res = {'status': None, 'location': '', 'tls_time': None, 'body': None,
           'set_cookies': [], 'error': None}
    sock = None
    try:
        start = time.monotonic()
        deadline = start + total_timeout
        target = ip
        if not target:
            infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
            target = infos[0][4][0]
        sock = socket.create_connection((target, 443), timeout=connect_timeout)
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise socket.timeout('timeout')
        sock.settimeout(rem)
        sock = SSL_CTX.wrap_socket(sock, server_hostname=host)
        res['tls_time'] = time.monotonic() - start
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise socket.timeout('timeout')
        sock.settimeout(rem)
        hdrs = {'Host': host, 'User-Agent': 'curl/8.11.0', 'Accept': '*/*', 'Connection': 'close'}
        for k, v in (headers or {}).items():
            hdrs[k] = v
        payload = body if body is not None else b''
        if isinstance(payload, str):
            payload = payload.encode('utf-8')
        if body is not None or method in ('POST', 'PUT'):
            hdrs['Content-Length'] = str(len(payload))
        req = '%s %s HTTP/1.1\r\n' % (method, path)
        for k, v in hdrs.items():
            req += '%s: %s\r\n' % (k, v)
        req += '\r\n'
        sock.sendall(req.encode('utf-8') + payload)

        buf = b''
        while b'\r\n\r\n' not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
            if len(buf) > 131072:
                raise ValueError('header too large')
        if b'\r\n\r\n' not in buf:
            raise ValueError('no response headers')
        head, rest = buf.split(b'\r\n\r\n', 1)
        head_lines = head.decode('iso-8859-1', errors='replace').split('\r\n')
        m = re.match(r'^HTTP/\d(?:\.\d)?\s+(\d{3})', head_lines[0])
        if not m:
            raise ValueError('bad status line')
        res['status'] = int(m.group(1))
        for line in head_lines[1:]:
            if ':' not in line:
                continue
            k, v = line.split(':', 1)
            k = k.strip().lower()
            v = v.strip()
            if k == 'location':
                res['location'] = v
            elif k == 'set-cookie':
                res['set_cookies'].append(v)

        if max_body is not None:
            chunks = [rest]
            total = len(rest)
            if total > max_body:
                raise ValueError('max filesize')
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise socket.timeout('timeout')
                sock.settimeout(rem)
                chunk = sock.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > max_body:
                    raise ValueError('max filesize')
            res['body'] = b''.join(chunks)
    except Exception as e:
        res['error'] = '%s: %s' % (type(e).__name__, e)
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
    return res


def redirect_url(host, path, location):
    if not location:
        return ''
    try:
        return urllib.parse.urljoin('https://%s%s' % (host, path), location)
    except Exception:
        return location


# --- DNS-over-HTTPS (RFC 8484), аналог curl --doh-url ---
def dns_wire_query(name):
    h = struct.pack('!HHHHHH', 0x2b1d, 0x0100, 1, 0, 0, 0)
    q = b''
    for part in name.strip('.').split('.'):
        pb = part.encode('ascii')
        q += bytes([len(pb)]) + pb
    q += b'\x00' + struct.pack('!HH', 1, 1)
    return h + q


def dns_parse_a(data):
    if len(data) < 12:
        raise ValueError('short dns')
    qd, an = struct.unpack('!HH', data[4:8])
    pos = 12

    def skip_name(p):
        while True:
            if p >= len(data):
                raise ValueError('dns name')
            l = data[p]
            if l == 0:
                return p + 1
            if (l & 0xC0) == 0xC0:
                return p + 2
            p += 1 + l

    for _ in range(qd):
        pos = skip_name(pos) + 4
    out = []
    for _ in range(an):
        pos = skip_name(pos)
        if pos + 10 > len(data):
            raise ValueError('dns rr')
        rtype, rclass, _ttl, rdlen = struct.unpack('!HHIH', data[pos:pos + 10])
        pos += 10
        rdata = data[pos:pos + rdlen]
        pos += rdlen
        if rtype == 1 and rclass == 1 and rdlen == 4:
            out.append(socket.inet_ntoa(rdata))
    return out


def doh_query(server, name):
    wire = dns_wire_query(name)
    attempts = [
        (server, wire, {'Content-Type': 'application/dns-message', 'Accept': 'application/dns-message'}),
    ]
    b64 = base64.urlsafe_b64encode(wire).decode('ascii').rstrip('=')
    sep = '&' if '?' in server else '?'
    attempts.append((server + sep + 'dns=' + b64, None, {'Accept': 'application/dns-message'}))
    last_err = None
    for url, body, hdrs in attempts:
        try:
            st, data = net_request(url, method='POST' if body is not None else 'GET',
                                   headers=dict(hdrs, **{'User-Agent': 'curl/8.11.0'}), body=body,
                                   timeout=DOH_TIMEOUT)
            return dns_parse_a(data)
        except urllib.error.HTTPError as e:
            last_err = e
            # GET пробуем только когда POST отвергнут по формату запроса
            if e.code not in (400, 405):
                break
            continue
        except Exception as e:
            last_err = e
            break
    raise last_err if last_err else RuntimeError('doh failed')


def get_doh_address(domain):
    out = []
    for d in DOH_SERVERS:
        if not d:
            continue
        try:
            ips = doh_query(d, domain)
        except Exception:
            continue
        if ips:
            ip = ips[0]
            log('  DoH %s -> %s (%s)' % (d, ip, domain))
            if ip not in out:
                out.append(ip)
    return out


# --- проверки (порт функций ps1) ---
def test_proxy(ip):
    total = 0.0
    for d in TEST_DOMAINS:
        best = None
        for _ in range(2):
            r = http_request(d, ip=ip, path='/', total_timeout=8, connect_timeout=4)
            if r['status'] is not None and r['tls_time'] and r['tls_time'] > 0:
                t = r['tls_time']
                if best is None or t < best:
                    best = t
        if best is None:
            return None
        total += best
    return int(total * 1000 / len(TEST_DOMAINS))


def test_alive(ip):
    if not ip:
        return False
    for d in ('claude.ai', 'chatgpt.com'):
        r = http_request(d, ip=ip, path='/', total_timeout=8, connect_timeout=4)
        if r['status'] not in (200, 301, 302, 403):
            return False
    return True


def test_coverage(ip):
    ok = 0
    bad = []
    for d in COVER_DOMAINS:
        r = http_request(d, ip=ip, path='/', total_timeout=8, connect_timeout=3)
        st = r['status']
        if st is not None and 100 <= st <= 999:
            ok += 1
        else:
            bad.append(d)
    return {'ok': ok, 'total': len(COVER_DOMAINS), 'bad': bad}


def format_coverage(c):
    s = '%d/%d' % (c['ok'], c['total'])
    if c['bad']:
        s += ' (нет: %s)' % ', '.join(c['bad'])
    return s


def test_gemini(ip):
    def one(host):
        r = http_request(host, ip=ip, path='/', total_timeout=12, connect_timeout=4)
        code = str(r['status']) if r['status'] is not None else '000'
        loc = redirect_url(host, '/', r['location'])
        s = ('%s %s' % (code, loc)).strip()
        ok = bool(re.match(r'^(200|301|302)', s)) and ('sorry' not in s.lower())
        short = re.sub(r'\?.*$', '', s)
        return ok, short

    g_ok, gs = one('gemini.google.com')
    a_ok, a_s = one('aistudio.google.com')
    return {'ok': g_ok and a_ok, 'ai': a_ok, 'info': 'gemini: %s | aistudio: %s' % (gs, a_s)}


def test_pin_host(domain, ip):
    if domain == 'geminiweb-pa.clients6.google.com':
        r = http_request(domain, ip=ip, path='/v1/processSession', method='OPTIONS',
                         headers={'Origin': 'https://gemini.google.com',
                                  'Access-Control-Request-Method': 'POST'},
                         total_timeout=8, connect_timeout=4)
        ok = r['status'] in (200, 204)
    else:
        r = http_request(domain, ip=ip, path='/', total_timeout=8, connect_timeout=4)
        ok = r['status'] in (200, 301, 302)
    if not ok:
        return False
    if domain in GEMINI_PIN_DOMAINS:
        m = test_gemini_model(ip)
        if m != 'answered':
            log('  Пин %s на %s: модель без входа: %s' % (domain, ip, m))
            return False
    return True


# --- проверка модели Gemini без входа (порт test-gemini-model.ps1) ---
def gemini_request_failure(status_line, html):
    if re.match(r'^30[12378] https://(?:www\.)?google\.com/sorry(?:/|\?|$)', status_line) or \
       re.search(r'<form\b[^>]*\bid=["\']captcha-form["\']', html):
        return 'captcha'
    if re.match(r'^403 ', status_line):
        return 'denied'
    if not re.match(r'^200 ', status_line):
        return 'unknown'
    return None


def gemini_model_result(text):
    for line in text.splitlines():
        if not line.startswith('[['):
            continue
        frames = json.loads(line)
        for frame in frames:
            if not isinstance(frame, list) or not frame or frame[0] != 'wrb.fr':
                continue
            f5 = frame[5] if len(frame) > 5 else None
            if f5:
                try:
                    for detail in f5[2]:
                        if str(detail[0]).endswith('.BardErrorInfo') and detail[1][0] == 1060:
                            return 'region-blocked'
                    if f5[0] == 7:
                        return 'denied'
                except Exception:
                    pass
                continue
            if len(frame) < 3 or not isinstance(frame[2], str):
                continue
            payload = json.loads(frame[2])
            cands = payload[4] if isinstance(payload, list) and len(payload) > 4 else []
            for candidate in cands:
                if isinstance(candidate, list) and len(candidate) > 1 and \
                   isinstance(candidate[0], str) and candidate[0].startswith('rc_') and \
                   isinstance(candidate[1], list) and candidate[1] and \
                   isinstance(candidate[1][0], str) and candidate[1][0].strip():
                    return 'answered'
    return 'unknown'


def test_gemini_model(ip=None):
    origin = 'https://gemini.google.com'
    common_hdrs = {'Accept-Language': 'en-US,en;q=0.9'}
    try:
        page = http_request('gemini.google.com', ip=ip, path='/app', headers=common_hdrs,
                            connect_timeout=4, total_timeout=15,
                            max_body=8388608, want_headers=True)
        if page['error'] or page['status'] is None:
            return 'unknown'
        html = (page['body'] or b'').decode('utf-8', errors='replace')
        status_line = ('%s %s' % (page['status'],
                       redirect_url('gemini.google.com', '/app', page['location']))).strip()
        failure = gemini_request_failure(status_line, html)
        if failure:
            return failure

        m_bl = re.search(r'"cfb2h":"([^"]+)"', html)
        m_sid = re.search(r'"FdrFJe":"([^"]+)"', html)
        bl = m_bl.group(1) if m_bl else ''
        sid = m_sid.group(1) if m_sid else ''
        if not bl or not sid:
            return 'unknown'

        cookie = ''
        for sc in page['set_cookies']:
            pair = sc.split(';', 1)[0].strip()
            if pair:
                cookie += ('; ' if cookie else '') + pair

        endpoint = '/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate'
        query = 'bl=%s&f.sid=%s&hl=en&_reqid=100000&rt=c' % (
            urllib.parse.quote(bl, safe=''), urllib.parse.quote(sid, safe=''))
        f_req = '[null,"[[\\"hi\\"],null,null]"]'
        form = 'f.req=' + urllib.parse.quote(f_req, safe='')
        hdrs = dict(common_hdrs)
        hdrs.update({
            'Origin': origin,
            'Referer': origin + '/',
            'X-Same-Domain': '1',
            'Content-Type': 'application/x-www-form-urlencoded',
            'Cookie': cookie,
        })
        reply = http_request('gemini.google.com', ip=ip, path=endpoint + '?' + query, method='POST',
                             body=form, headers=hdrs, connect_timeout=4, total_timeout=45,
                             max_body=8388608)
        if reply['error'] or reply['status'] is None:
            return 'unknown'
        body_text = (reply['body'] or b'').decode('utf-8', errors='replace')
        status_line = ('%s %s' % (reply['status'],
                       redirect_url('gemini.google.com', endpoint, reply['location']))).strip()
        failure = gemini_request_failure(status_line, body_text)
        if failure:
            return failure
        return gemini_model_result(body_text)
    except Exception:
        return 'unknown'


# --- GitHub API ---
def gh_headers(token):
    return {
        'Authorization': 'Bearer %s' % token,
        'Accept': 'application/vnd.github+json',
        'User-Agent': 'geohide-probe',
        'X-GitHub-Api-Version': '2022-11-28',
    }


def gh_get_contents(token, path, timeout=20):
    url = 'https://api.github.com/repos/%s/contents/%s?ref=%s' % (REPO, path, BRANCH)
    st, data = net_request(url, headers=gh_headers(token), timeout=timeout)
    r = json.loads(data.decode('utf-8'))
    content = base64.b64decode(re.sub(r'\s', '', r.get('content', '')))
    return content, r.get('sha')


def gh_put_contents(token, path, message, content_bytes, sha=None, timeout=20):
    url = 'https://api.github.com/repos/%s/contents/%s' % (REPO, path)
    payload = {
        'message': message,
        'content': base64.b64encode(content_bytes).decode('ascii'),
        'branch': BRANCH,
    }
    if sha:
        payload['sha'] = sha
    st, data = net_request(url, method='PUT', headers=dict(gh_headers(token), **{
        'Content-Type': 'application/json; charset=utf-8'}),
        body=json.dumps(payload).encode('utf-8'), timeout=timeout)
    return st, data


def test_hosts_built(token, main):
    if not main:
        return True
    try:
        content, _ = gh_get_contents(token, 'hosts-ai.txt')
        t = content.decode('utf-8', errors='replace')
        return len(re.findall(r'(?m)^%s\s' % re.escape(main), t)) >= 200
    except Exception as e:
        log('Не удалось прочитать hosts-ai.txt: %s' % e)
        return True


def test_pins():
    bad = []
    lines = raw_text('custom-hosts.txt').splitlines()
    for l in lines:
        m = re.match(r'^\s*([A-Za-z0-9.-]+)\s+(\d{1,3}(?:\.\d{1,3}){3})(?:\s+#.*)?\s*$', l)
        if m:
            dom, ip = m.group(1), m.group(2)
            if not test_pin_host(dom, ip):
                bad.append('%s (%s)' % (dom, ip))
    return bad


def get_pin_candidates(domain, pool):
    out = []
    for ip in get_doh_address(domain):
        if ip not in out:
            out.append(ip)
    for ip in pool:
        if ip and ip not in out:
            out.append(ip)
    return out


def repair_pins(token, pool):
    try:
        content, sha_pin = gh_get_contents(token, 'custom-hosts.txt')
        text = content.decode('utf-8', errors='replace')
    except Exception as e:
        log('Не удалось прочитать custom-hosts.txt: %s' % e)
        return []
    lines = text.split('\n')
    changes = []
    for i in range(len(lines)):
        m = re.match(r'^(\s*)([A-Za-z0-9.-]+)(\s+)(\d{1,3}(?:\.\d{1,3}){3})(\s*)$', lines[i])
        if not m:
            continue
        indent, dom, sep, old, tail = m.groups()
        if test_pin_host(dom, old):
            continue
        log('  Пин %s на %s не отвечает' % (dom, old))
        new = None
        for cand in get_pin_candidates(dom, pool):
            if test_pin_host(dom, cand):
                new = cand
                break
        if not new:
            log('  Замены для %s не нашлось' % dom)
            continue
        log('  Пин %s: %s -> %s' % (dom, old, new))
        lines[i] = '%s%s%s%s%s' % (indent, dom, sep, new, tail)
        changes.append({'domain': dom, 'old': old, 'new': new})
    if not changes:
        return []
    summary = ', '.join('%s %s->%s' % (c['domain'], c['old'], c['new']) for c in changes)
    if DRY_RUN:
        log('DryRun: пины не меняю (%s)' % summary)
        return changes
    try:
        gh_put_contents(token, 'custom-hosts.txt',
                        'custom-hosts: самолечение пинов (%s)' % summary,
                        '\n'.join(lines).encode('utf-8'), sha=sha_pin)
        log('custom-hosts.txt обновлён: %s' % summary)
    except Exception as e:
        log('Не удалось записать custom-hosts.txt: %s' % e)
        alert('pin-commit-fail', 'ai-hosts: не удалось вылечить закрепление',
              'custom-hosts.txt не записался: %s' % e)
        return []
    return changes


def wait_pins_built(token, changes, minutes=4):
    if DRY_RUN or not changes:
        return False
    deadline = time.time() + minutes * 60
    while time.time() < deadline:
        time.sleep(10)
        try:
            content, _ = gh_get_contents(token, 'hosts-ai.txt')
            ht = content.decode('utf-8', errors='replace')
            ok = True
            for c in changes:
                if not re.search(r'(?m)^%s\s+%s\s*$' % (re.escape(c['new']), re.escape(c['domain'])), ht):
                    ok = False
            if ok:
                return True
        except Exception:
            pass
    return False


def send_dispatch(token, main, alt, gemini, st):
    if DRY_RUN:
        return
    payload = {
        'event_type': 'geohide-updated',
        'client_payload': {'main': main, 'alt': alt, 'gemini': gemini, 'gemini_state': st},
    }
    try:
        st_code, _ = net_request(
            'https://api.github.com/repos/%s/dispatches' % DISPATCH_REPO,
            method='POST', headers=dict(gh_headers(token), **{'Content-Type': 'application/json'}),
            body=json.dumps(payload).encode('utf-8'), timeout=20)
        log('DnsConf запущен через repository_dispatch')
    except Exception as e:
        log('Не удалось запустить DnsConf: %s. Обновит крон.' % e)


def check_built(token, main):
    if not test_hosts_built(token, main):
        log('hosts-ai.txt в форке не содержит MAIN %s: сборка в Actions, похоже, упала' % main)
        alert('build-stale', 'ai-hosts: hosts-ai.txt не обновился',
              'Адрес %s жив, но в hosts-ai.txt его нет. Открой Actions в ISa1m0n/ai-hosts: сборка, скорее всего, красная.' % main)
    pins = test_pins()
    if pins:
        log('Закреплённые домены не отвечают: %s' % ', '.join(pins))
        alert('pin-dead', 'ai-hosts: закреплённый адрес не работает',
              'Не открываются: %s. Самолечение не помогло: ни прямой адрес домена, ни живой прокси не ответили. Проверь custom-hosts.txt.' % ', '.join(pins))


# --- загрузка списков doh-servers.txt и coverage-domains.txt ---
def load_lists():
    global DOH_SERVERS, COVER_DOMAINS
    # DoH
    text = None
    try:
        text = raw_text('tools/doh-servers.txt', timeout=15)
        try:
            with open(DOH_CACHE, 'w', encoding='utf-8') as f:
                f.write(text)
        except Exception:
            pass
    except Exception:
        try:
            with open(DOH_CACHE, 'r', encoding='utf-8') as f:
                text = f.read()
        except Exception:
            text = None
    if text:
        items = [l.strip() for l in text.splitlines() if l.strip().startswith('http')]
        if items:
            DOH_SERVERS = items
    # Coverage
    text = None
    try:
        text = raw_text('tools/coverage-domains.txt', timeout=15)
        try:
            with open(COVER_CACHE, 'w', encoding='utf-8') as f:
                f.write(text)
        except Exception:
            pass
    except Exception:
        try:
            with open(COVER_CACHE, 'r', encoding='utf-8') as f:
                text = f.read()
        except Exception:
            text = None
    if text:
        items = [re.sub(r'(^|\s)#.*$', '', l).strip() for l in text.splitlines()]
        items = [x for x in items if x]
        if items:
            COVER_DOMAINS = items


# --- защита от ложных результатов (VPN / zapret) ---
def vpn_or_zapret_active():
    try:
        links = subprocess.run(['ip', '-o', 'link'], capture_output=True, text=True, timeout=5).stdout
        if re.search(r':\s+(wg\d*|tun\d*|tap\d*|tailscale\d*|wintun\d*):', links):
            return True
    except Exception:
        pass
    try:
        for pid in os.listdir('/proc'):
            if pid.isdigit():
                try:
                    with open('/proc/%s/comm' % pid, 'r') as f:
                        comm = f.read().strip()
                    if comm in ('winws', 'zapret'):
                        return True
                except Exception:
                    pass
    except Exception:
        pass
    return False


def main():
    parse_args(sys.argv)
    os.makedirs(DATA_DIR, exist_ok=True)
    try:
        lock_fd = open(LOCK_FILE, 'w')
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except Exception:
        return 0

    if not FORCE and vpn_or_zapret_active():
        log('Пропуск: активен VPN или zapret')
        return 0

    if not os.path.exists(TOKEN_FILE):
        log('Нет файла токена: %s' % TOKEN_FILE)
        return 1
    with open(TOKEN_FILE, 'r', encoding='utf-8') as f:
        token = f.read().strip()

    load_lists()

    # --- текущее состояние health.txt в форке ---
    cur = {'MAIN': '', 'ALT': '', 'GEMINI': ''}
    sha = None
    try:
        content, sha = gh_get_contents(token, 'health.txt')
        txt = content.decode('utf-8', errors='replace')
        for l in txt.split('\n'):
            m = re.match(r'^(MAIN|ALT|GEMINI)\s+(\S+)', l)
            if m:
                cur[m.group(1)] = m.group(2)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            log('health.txt в форке ещё нет, беру defaults.txt')
        else:
            log('Не удалось прочитать health.txt: %s' % e)
            return 1
    except Exception as e:
        log('Не удалось прочитать health.txt: %s' % e)
        return 1

    if not cur['MAIN']:
        try:
            def_txt = net_get_text('https://raw.githubusercontent.com/%s/%s/defaults.txt' % (REPO, BRANCH), timeout=20)
            for l in def_txt.split('\n'):
                m = re.match(r'^(MAIN|ALT|GEMINI)\s+(\S+)', l)
                if m:
                    cur[m.group(1)] = m.group(2)
            log('Старт от defaults.txt: MAIN=%s ALT=%s GEMINI=%s' % (cur['MAIN'], cur['ALT'], cur['GEMINI']))
        except Exception as e:
            log('Не удалось прочитать defaults.txt: %s' % e)
            return 1

    # --- 1. MAIN / ALT ---
    state = read_state()
    now = int(time.time())
    last_full = int(state.get('fullscan', 0))
    source = 'GeoHide EU'

    if (now - last_full) < FULL_SCAN_EVERY:
        ok_main = test_alive(cur['MAIN'])
        ok_alt = test_alive(cur['ALT'])
        if ok_main and ok_alt:
            left = int((FULL_SCAN_EVERY - (now - last_full)) / 60)
            log('Быстрая проверка: MAIN=%s жив, ALT=%s жив. Полный перебор не раньше чем через %d мин' % (cur['MAIN'], cur['ALT'], left))
            pin_changes = repair_pins(token, [cur['MAIN'], cur['ALT']])
            if pin_changes:
                if wait_pins_built(token, pin_changes):
                    log('hosts-ai.txt пересобран с новыми пинами')
                else:
                    log('Пересборка пинов не успела за 4 минуты, запускаю DnsConf на том, что есть')
                send_dispatch(token, cur['MAIN'], cur['ALT'], cur['GEMINI'], '')
            check_built(token, cur['MAIN'])
            return 0
        st_main = 'жив' if ok_main else 'мертв'
        st_alt = 'жив' if ok_alt else 'мертв'
        log('Быстрая проверка: MAIN=%s %s, ALT=%s %s. Запускаю полный перебор' % (cur['MAIN'], st_main, cur['ALT'], st_alt))

    # --- ядро EU-адресов GeoHide ---
    counts = {}
    eu = []
    try:
        eu_txt = net_get_text(EU_HOSTS, timeout=30)
        eu = eu_txt.split('\n')
    except Exception as e:
        log('Не удалось скачать EU-hosts: %s' % e)
    for l in eu:
        m = re.match(r'^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+\S', l)
        if m:
            ip = m.group(1)
            counts[ip] = counts.get(ip, 0) + 1
    core = [ip for ip, c in counts.items() if c >= 500]

    # hosts/eu/hosts на GitHub обновляется редко, а eu.geohide.ru уже отдаёт
    # актуальные EU-серверы. Добавляем их к ядру, чтобы был живой резерв.
    try:
        resolved = sorted({info[4][0] for info in
                           socket.getaddrinfo('eu.geohide.ru', 443, socket.AF_INET, socket.SOCK_STREAM)})
    except Exception as e:
        resolved = []
        log('Не удалось разрешить eu.geohide.ru: %s' % e)
    added = [ip for ip in resolved if ip not in core]
    if added:
        log('eu.geohide.ru добавил адреса: %s' % ' '.join(added))
    for ip in added:
        core.append(ip)

    scores = {}
    for ip in core:
        s = test_proxy(ip)
        if s is not None:
            scores[ip] = s
    if core:
        log('EU-адреса: ' + '  '.join(
            '%s=%dмс' % (ip, scores[ip]) if ip in scores else '%s=мертв' % ip for ip in core))
    else:
        log('EU-hosts недоступен, смотрю только ответы сторонних DoH')

    # Аварийный режим: ни один адрес GeoHide не ответил
    cover = {}
    if not scores:
        pool = list(get_doh_address('claude.ai'))
        for ip in get_doh_address('chatgpt.com'):
            if ip not in pool:
                pool.append(ip)
        for ip in pool:
            s = test_proxy(ip)
            if s is not None:
                scores[ip] = s
        source = 'DoH'
        if pool:
            log('Ответы DoH: ' + '  '.join(
                '%s=%dмс' % (ip, scores[ip]) if ip in scores else '%s=мертв' % ip for ip in pool))
        need = int(-(-len(COVER_DOMAINS) * COVER_MIN // 1))
        for ip in list(scores.keys()):
            c = test_coverage(ip)
            cover[ip] = c
            log('  Покрытие %s: %s' % (ip, format_coverage(c)))
        good = [ip for ip in scores.keys() if cover[ip]['ok'] >= need]
        if good and len(good) < len(scores):
            for ip in list(scores.keys()):
                if ip not in good:
                    log('  %s отброшен: меньше %d%% от списка проверенных доменов' % (ip, int(COVER_MIN * 100)))
                    scores.pop(ip)
        elif scores:
            log('  Ни один адрес не покрывает %d%% списка, беру лучший из худших' % int(COVER_MIN * 100))

    ranked = sorted(scores.keys(),
                    key=lambda ip: (-(cover[ip]['ok'] if ip in cover else 0), scores[ip]))
    if not ranked:
        log('Живых адресов, покрывающих список, нет ни в GeoHide, ни в DoH, health.txt не трогаю')
        alert('main-dead', 'ai-hosts: живых адресов нет',
              'Ни один адрес не прошёл проверку: EU-серверы GeoHide молчат, а ответы сторонних DoH проксируют слишком мало доменов. Проверь провайдера и zapret.')
        return 2

    main_ip = ranked[0]
    keep_cur = True
    if cur['MAIN'] in cover and main_ip in cover and cover[cur['MAIN']]['ok'] < cover[main_ip]['ok']:
        keep_cur = False
    if keep_cur and cur['MAIN'] and cur['MAIN'] in scores and scores[cur['MAIN']] <= (scores[main_ip] * 1.5 + 60):
        main_ip = cur['MAIN']
    alt_ip = None
    if cur['ALT'] and cur['ALT'] != main_ip and cur['ALT'] in scores:
        alt_ip = cur['ALT']
    if not alt_ip:
        rest = [ip for ip in ranked if ip != main_ip]
        alt_ip = rest[0] if rest else None
    if not alt_ip:
        alt_ip = main_ip
        log('Живой только один адрес: ALT совпадает с MAIN, разнос www и apex недоступен')

    state['fullscan'] = now
    write_state(state)
    log('Перебор закончен (источник %s): MAIN=%s %dмс, ALT=%s %dмс' % (source, main_ip, scores[main_ip], alt_ip, scores[alt_ip]))

    if main_ip not in cover:
        cover[main_ip] = test_coverage(main_ip)
    cov_main = cover[main_ip]
    log('Покрытие MAIN %s: %s' % (main_ip, format_coverage(cov_main)))
    need_main = int(-(-len(COVER_DOMAINS) * COVER_MIN // 1))
    if cov_main['ok'] < need_main:
        alert('coverage', 'ai-hosts: адрес проксирует не всё',
              'MAIN %s отдаёт %d из %d проверенных доменов. Не работают: %s. Эти сервисы открываться не будут, пока не найдётся адрес получше.' % (
                  main_ip, cov_main['ok'], cov_main['total'], ', '.join(cov_main['bad'])))

    # --- 1b. самолечение пинов ---
    pin_changes = repair_pins(token, [main_ip, alt_ip])

    # --- 2. GEMINI ---
    cand = []
    if cur['GEMINI']:
        cand.append(cur['GEMINI'])
    for ip in get_doh_address('gemini.google.com'):
        if ip not in cand:
            cand.append(ip)
    for ip in ranked:
        if ip not in cand:
            cand.append(ip)
    gemini = None
    ai_only = None
    for ip in cand:
        t = test_gemini(ip)
        m = 'not-tested'
        if t['ok']:
            m = test_gemini_model(ip)
        log('  Gemini %s : %s, модель без входа: %s' % (ip, t['info'], m))
        if t['ok'] and m == 'answered':
            gemini = ip
            break
        if t['ai'] and not ai_only:
            ai_only = ip
    gemini_state = 'dead'
    if gemini:
        gemini_state = 'clean'
        log('Gemini %s: страницы открываются, модель без входа отвечает' % gemini)
    elif ai_only:
        gemini_state = 'ai-only'
        gemini = ai_only
        log('Gemini: выбран %s только для страницы AI Studio (модель не ответила)' % ai_only)
        alert('gemini-sorry', 'ai-hosts: модель Gemini не отвечает',
              'Подходящий адрес найден только для страницы AI Studio, модель без входа заблокирована или не ответила.')
    else:
        log('Gemini: подходящего адреса нет, оставляю прежний')
        alert('gemini-dead', 'ai-hosts: Gemini лёг',
              'Ни веб-чат, ни AI Studio не отвечают ни на одном адресе. Нужен свежий адрес через DoH.')
    if not gemini:
        gemini = cur['GEMINI']
    model_state = test_gemini_model()
    log('gemini.google.com через текущий DNS: модель без входа: %s' % model_state)

    # --- 3. нужно ли обновлять health.txt ---
    if not FORCE_COMMIT and main_ip == cur['MAIN'] and alt_ip == cur['ALT'] and gemini == cur['GEMINI']:
        log('Без изменений: MAIN=%s ALT=%s GEMINI=%s (страницы: %s, модель: %s)' % (
            main_ip, alt_ip, gemini, gemini_state, model_state))
        if pin_changes:
            if wait_pins_built(token, pin_changes):
                log('hosts-ai.txt пересобран с новыми пинами')
            else:
                log('Пересборка пинов не успела за 4 минуты, запускаю DnsConf на том, что есть')
            send_dispatch(token, main_ip, alt_ip, gemini, gemini_state)
        check_built(token, main_ip)
        return 0

    checked = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    body = [
        '# Пишется tools/geohide-probe.ps1 с ПК пользователя (проверка с его провайдера).',
        '# checked %s' % checked,
        '# source: %s' % source,
        '# coverage: %d/%d' % (cov_main['ok'], cov_main['total']),
        '# gemini: %s' % gemini_state,
        '# gemini-model: %s' % model_state,
        'MAIN %s %d' % (main_ip, scores[main_ip]),
        'ALT %s %d' % (alt_ip, scores[alt_ip]),
    ]
    if gemini:
        body.append('GEMINI %s' % gemini)
    text = '\n'.join(body) + '\n'
    log('Изменение: MAIN %s -> %s, ALT %s -> %s, GEMINI %s -> %s' % (
        cur['MAIN'], main_ip, cur['ALT'], alt_ip, cur['GEMINI'], gemini))
    if DRY_RUN:
        log('DryRun: коммит не делаю')
        print(text)
        return 0

    try:
        gh_put_contents(token, 'health.txt',
                        'health: MAIN %s, ALT %s, GEMINI %s (%s)' % (main_ip, alt_ip, gemini or '', gemini_state),
                        text.encode('utf-8'), sha=sha)
        log('health.txt обновлён, сборка в Actions запущена')
    except Exception as e:
        log('Не удалось записать health.txt: %s' % e)
        alert('commit-fail', 'ai-hosts: не удалось обновить health.txt',
              'Проверь токен: %s' % e)
        return 1

    # --- 4. ждём, пока бот пересоберёт hosts-ai.txt ---
    need_main_chg = (main_ip != cur['MAIN'])
    need_alt_chg = (alt_ip != cur['ALT'])
    need_gem_chg = (gemini != cur['GEMINI'])
    if need_main_chg or need_alt_chg or need_gem_chg:
        deadline = time.time() + 4 * 60
        ready = False
        while time.time() < deadline:
            time.sleep(10)
            try:
                content, _ = gh_get_contents(token, 'hosts-ai.txt')
                ht = content.decode('utf-8', errors='replace')
                ok = True
                if need_main_chg:
                    ok = ok and len(re.findall(r'(?m)^%s\s' % re.escape(main_ip), ht)) >= 200
                if need_alt_chg:
                    ok = ok and bool(re.search(r'(?m)^%s\s+last\.fm\s*$' % re.escape(alt_ip), ht))
                if need_gem_chg:
                    ok = ok and bool(re.search(r'(?m)^%s\s+gemini\.google\.com\s*$' % re.escape(gemini), ht))
                if ok:
                    ready = True
                    break
            except Exception:
                pass
        if ready:
            log('hosts-ai.txt пересобран с новыми адресами')
        else:
            log('Пересборка не успела за 4 минуты, запускаю DnsConf на том, что есть')
            check_built(token, main_ip)

    # --- 5. запускаем DnsConf ---
    send_dispatch(token, main_ip, alt_ip, gemini, gemini_state)
    return 0


if __name__ == '__main__':
    sys.exit(main())
