#!/usr/bin/env python3
"""
NetPeek - Fast web recon & vulnerability scanner
Usage: python netpeek.py -t <target> [--html]
"""

import argparse, json, os, re, socket, sys, time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlparse, parse_qs

import requests, dns.resolver
from bs4 import BeautifulSoup

requests.packages.urllib3.disable_warnings()

# ── Config ────────────────────────────────────────────────────────────────────
VERSION = "1.0.0"
TIMEOUT = 7
THREADS = 12

PORTS = {
    21:"FTP", 22:"SSH", 23:"Telnet", 25:"SMTP",
    80:"HTTP", 443:"HTTPS", 8080:"HTTP-Alt",
    8443:"HTTPS-Alt", 3306:"MySQL", 3389:"RDP",
}

SUBS = [
    "www","mail","api","admin","dev","test","staging",
    "app","cdn","static","vpn","blog","shop","portal","git",
]

PATHS = [
    "/robots.txt", "/sitemap.xml", "/.env", "/.git/HEAD",
    "/admin", "/login", "/api/v1", "/phpinfo.php",
    "/wp-admin", "/backup", "/uploads", "/swagger-ui",
    "/actuator", "/server-status", "/config",
]

TECH = {
    "WordPress" : r"wp-content|wp-includes",
    "React"     : r"__reactFiber|react\.production",
    "Angular"   : r"ng-version|angular\.js",
    "Vue.js"    : r"__vue__|vue\.min\.js",
    "jQuery"    : r"jquery(?:\.min)?\.js",
    "Laravel"   : r"laravel_session|laravel",
    "Django"    : r"csrfmiddlewaretoken",
    "Next.js"   : r"__NEXT_DATA__|_next/static",
    "Drupal"    : r"Drupal\.settings|sites/default",
    "Nginx"     : r"nginx",
    "Apache"    : r"Apache",
    "PHP"       : r"X-Powered-By: PHP",
    "Node.js"   : r"X-Powered-By: Express",
    "Cloudflare": r"CF-Cache-Status|cloudflare",
}

# ── Terminal colors ───────────────────────────────────────────────────────────
C = {
    "r":"\033[91m","g":"\033[92m","y":"\033[93m",
    "b":"\033[94m","m":"\033[95m","c":"\033[96m",
    "d":"\033[90m","w":"\033[0m","B":"\033[1m",
}

def p(color, label, msg): print(f"{C[color]}[{label}]{C['w']} {msg}")
def info(m):  p("b","*",m)
def ok(m):    p("g","+",m)
def warn(m):  p("y","!",m)
def err(m):   p("r","-",m)
def dim(m):   print(f"{C['d']}    {m}{C['w']}")
def sep(t):   print(f"\n{C['d']}{'━'*54}{C['w']}\n{C['m']}  {t}{C['w']}")

SEV = {"critical":C["r"],"high":C["r"],"medium":C["y"],"low":C["g"],"info":C["d"]}
def hit(sev, msg): print(f"  {SEV.get(sev,C['w'])}[{sev[:4].upper()}]{C['w']} {msg}")

# ── HTTP ──────────────────────────────────────────────────────────────────────
SES = requests.Session()
SES.headers["User-Agent"] = "Mozilla/5.0 (NetPeek/1.0)"
SES.verify = False

def get(url, **kw):
    try: return SES.get(url, timeout=TIMEOUT, allow_redirects=True, **kw)
    except: return None

# ── Target ────────────────────────────────────────────────────────────────────
def parse_target(raw):
    raw = raw.strip()
    if not raw.startswith(("http://","https://")): raw = "https://"+raw
    p2  = urlparse(raw)
    h   = p2.hostname or ""
    if not h: return None
    ip = None
    try: ip = socket.gethostbyname(h)
    except: pass
    return {"host":h, "url":f"{p2.scheme}://{h}", "scheme":p2.scheme, "ip":ip}

# ═════════════════════════════════════════════════════════════════════════════
# RECON
# ═════════════════════════════════════════════════════════════════════════════
def do_recon(t):
    sep("Reconnaissance")
    host = t["host"]
    out  = {"dns":{}, "subdomains":[], "headers":{}, "techs":[], "ports":[]}

    # DNS records
    info("DNS records")
    r = dns.resolver.Resolver(); r.lifetime = TIMEOUT
    for rt in ["A","MX","NS","TXT"]:
        try:    out["dns"][rt] = [x.to_text() for x in r.resolve(host, rt)]
        except: out["dns"][rt] = []
    ok(f"A={len(out['dns']['A'])}  MX={len(out['dns']['MX'])}  NS={len(out['dns']['NS'])}")

    # Subdomain enum
    info("Subdomain enumeration")
    def probe_sub(s):
        try:
            socket.setdefaulttimeout(2)
            socket.gethostbyname(f"{s}.{host}")
            return f"{s}.{host}"
        except: return None
    with ThreadPoolExecutor(THREADS) as ex:
        found = sorted(filter(None, ex.map(probe_sub, SUBS)))
    out["subdomains"] = found
    for s in found: dim(s)
    ok(f"Subdomains found: {len(found)}")

    # HTTP headers + tech fingerprint
    info("HTTP fingerprint")
    resp = get(t["url"])
    if resp:
        out["headers"] = dict(resp.headers)
        blob = resp.text[:30_000] + str(resp.headers)
        out["techs"] = [k for k,v in TECH.items() if re.search(v, blob, re.I)]
        out["status_code"] = resp.status_code
        ok(f"Status: {resp.status_code}  Tech: {', '.join(out['techs']) or 'none'}")

    # Port scan
    info(f"Port scanning ({len(PORTS)} ports)")
    def probe_port(port):
        try:
            s = socket.socket(); s.settimeout(1.3)
            if s.connect_ex((host, port)) == 0: s.close(); return port
            s.close()
        except: pass
        return None
    with ThreadPoolExecutor(THREADS) as ex:
        for port in sorted(filter(None, ex.map(probe_port, PORTS))):
            e = {"port":port,"service":PORTS[port]}
            out["ports"].append(e)
            dim(f"{port}/tcp  {PORTS[port]}")
    ok(f"Open ports: {len(out['ports'])}")
    return out

# ═════════════════════════════════════════════════════════════════════════════
# CRAWL
# ═════════════════════════════════════════════════════════════════════════════
def do_crawl(t):
    sep("Web Crawl")
    host = t["host"]; base = t["url"]
    visited = set(); urls = set(); js = set(); params = set(); forms = []

    def norm(src, href):
        if not href or href.startswith(("javascript:","mailto:","#","data:")): return None
        try:
            full = urljoin(src, href)
            u    = urlparse(full)
            if u.hostname != host: return None
            if any(u.path.lower().endswith(e) for e in
                   [".png",".jpg",".gif",".css",".ico",".svg",".woff",".mp4",".pdf"]): return None
            return f"{u.scheme}://{u.netloc}{u.path}"
        except: return None

    def fetch(url):
        resp = get(url)
        if not resp or "html" not in resp.headers.get("Content-Type",""): return []
        urls.add(url)
        kids = []
        soup = BeautifulSoup(resp.text[:80_000], "html.parser")
        for a in soup.find_all(["a","link"], href=True):
            c = norm(url, a["href"])
            if c: kids.append(c); urls.add(c)
        for s in soup.find_all("script", src=True):
            c = norm(url, s["src"])
            if c: js.add(c)
        for k in parse_qs(urlparse(url).query): params.add(k)
        for inp in soup.find_all(["input","textarea","select"]):
            if inp.get("name"): params.add(inp["name"])
        for f in soup.find_all("form"):
            action = norm(url, f.get("action","")) or url
            fields = [inp.get("name") for inp in f.find_all(["input","textarea"])
                      if inp.get("name")]
            if fields: forms.append({"action":action,"method":f.get("method","GET").upper(),"fields":fields})
        return kids

    info("Crawling (depth 2)")
    queue = [base]; visited.add(base)
    for _ in range(2):
        nxt = []
        with ThreadPoolExecutor(THREADS) as ex:
            for kids in ex.map(fetch, queue):
                for k in kids:
                    if k not in visited: visited.add(k); nxt.append(k)
        queue = nxt[:50]

    info("Probing interesting paths")
    found_paths = []
    def probe_path(path):
        url = base.rstrip("/")+path
        r   = get(url)
        if r and r.status_code not in (404,410):
            return {"url":url,"status":r.status_code}
        return None
    with ThreadPoolExecutor(THREADS) as ex:
        for res in filter(None, ex.map(probe_path, PATHS)):
            found_paths.append(res)
            dim(f"{res['url']}  [{res['status']}]")

    ok(f"URLs:{len(urls)}  JS:{len(js)}  Params:{len(params)}  Paths:{len(found_paths)}")
    return {"urls":sorted(urls),"js":sorted(js),
            "params":sorted(params),"forms":forms,"paths":found_paths}

# ═════════════════════════════════════════════════════════════════════════════
# VULN SCAN
# ═════════════════════════════════════════════════════════════════════════════
def do_vulns(t):
    sep("Vulnerability Checks")
    base  = t["url"]
    hits  = []

    def add(sev, title, url=base, desc="", evidence="", cwe="", fix=""):
        hit(sev, title)
        hits.append({"severity":sev,"title":title,"url":url,
                     "description":desc,"evidence":evidence,"cwe":cwe,"remediation":fix})

    # Security headers
    info("Security headers")
    resp = get(base)
    if resp:
        h = {k.lower():v for k,v in resp.headers.items()}
        for hdr, title, sev, cwe in [
            ("strict-transport-security","Missing HSTS",              "medium","CWE-319"),
            ("content-security-policy",  "Missing Content-Security-Policy","medium","CWE-693"),
            ("x-frame-options",          "Missing X-Frame-Options",   "medium","CWE-1021"),
            ("x-content-type-options",   "Missing X-Content-Type-Options","low","CWE-16"),
            ("referrer-policy",          "Missing Referrer-Policy",   "low",  "CWE-200"),
        ]:
            if hdr not in h:
                add(sev, title, cwe=cwe, fix=f"Add the {hdr} header.")
        sv = h.get("server","")
        if re.search(r"\d+\.\d+", sv):
            add("low","Server Version Disclosed",evidence=sv,cwe="CWE-200",fix="Hide server version.")
        xpb = h.get("x-powered-by","")
        if xpb:
            add("info","X-Powered-By Header Present",evidence=xpb,cwe="CWE-200",fix="Remove X-Powered-By.")

    # HTTPS
    info("HTTPS enforcement")
    if t["scheme"] != "https":
        add("high","No HTTPS",desc="Traffic sent in cleartext.",cwe="CWE-319",
            fix="Enable TLS and redirect HTTP → HTTPS.")
    else:
        r = get(t["url"].replace("https://","http://"), allow_redirects=False)
        if r and r.status_code == 200:
            add("medium","HTTP Not Redirected to HTTPS",
                url=t["url"].replace("https://","http://"),
                cwe="CWE-319", fix="Add 301 redirect from HTTP to HTTPS.")

    # CORS
    info("CORS policy")
    r = get(base, headers={"Origin":"https://evil.example.com"})
    if r:
        acao = r.headers.get("Access-Control-Allow-Origin","")
        acac = r.headers.get("Access-Control-Allow-Credentials","")
        if acao == "*":
            add("medium","CORS Wildcard (ACAO: *)",evidence="ACAO: *",cwe="CWE-942",
                fix="Restrict CORS to trusted origins.")
        elif "evil.example.com" in acao and acac.lower()=="true":
            add("high","CORS Reflected + Credentials",evidence=f"ACAO:{acao} ACAC:{acac}",
                cwe="CWE-942",fix="Whitelist CORS origins; never reflect arbitrary origins.")
        elif "evil.example.com" in acao:
            add("medium","CORS Origin Reflected",evidence=f"ACAO: {acao}",cwe="CWE-942")

    # Clickjacking
    info("Clickjacking")
    r = get(base)
    if r:
        h2 = {k.lower():v for k,v in r.headers.items()}
        xfo = h2.get("x-frame-options","")
        csp = h2.get("content-security-policy","")
        if not xfo and "frame-ancestors" not in csp:
            add("medium","Clickjacking – No Anti-Framing Header",cwe="CWE-1021",
                fix="Set X-Frame-Options: DENY or CSP frame-ancestors 'none'.")

    # Sensitive files
    info("Sensitive file exposure")
    targets = [
        ("/.env",         "critical","Env File Exposed",       "CWE-538"),
        ("/.git/HEAD",    "high",    "Git Repo Exposed",        "CWE-538"),
        ("/phpinfo.php",  "high",    "PHPInfo Page Exposed",    "CWE-538"),
        ("/web.config",   "high",    "web.config Exposed",      "CWE-538"),
        ("/server-status","medium",  "Apache Status Exposed",   "CWE-538"),
        ("/actuator/env", "high",    "Spring Actuator Exposed", "CWE-538"),
    ]
    def chk_file(item):
        path,sev,title,cwe = item
        url = base.rstrip("/")+path
        r   = get(url)
        if r and r.status_code == 200:
            add(sev,title,url=url,evidence=f"HTTP 200",cwe=cwe,fix=f"Block {path}.")
    with ThreadPoolExecutor(THREADS) as ex: list(ex.map(chk_file, targets))

    # HTTP methods
    info("HTTP methods")
    try:
        r = SES.options(base, timeout=TIMEOUT, verify=False)
        allow = r.headers.get("Allow","")
        bad   = [m for m in ["TRACE","PUT","DELETE","CONNECT"] if m in allow]
        if bad:
            add("medium",f"Dangerous HTTP Methods: {', '.join(bad)}",
                evidence=f"Allow: {allow}",cwe="CWE-650",
                fix="Disable unused HTTP methods in server config.")
    except: pass

    # Cookie flags
    info("Cookie flags")
    r = get(base)
    if r:
        for ck in r.cookies:
            issues = []
            if not ck.secure:                            issues.append("no Secure")
            if not ck.has_nonstandard_attr("HttpOnly"):  issues.append("no HttpOnly")
            if not ck.has_nonstandard_attr("SameSite"):  issues.append("no SameSite")
            if issues:
                add("medium",f"Insecure Cookie: {ck.name} ({', '.join(issues)})",
                    evidence=f"Cookie: {ck.name}",cwe="CWE-614",
                    fix="Set Secure; HttpOnly; SameSite=Strict on all cookies.")

    # Directory listing
    info("Directory listing")
    for path in ["/images/","/uploads/","/files/","/static/"]:
        url = base.rstrip("/")+path
        r   = get(url)
        if r and r.status_code==200 and re.search(r"index of|parent directory", r.text, re.I):
            add("medium","Directory Listing Enabled",url=url,cwe="CWE-548",
                fix="Disable directory listing in server config.")
            break

    # SQLi
    info("SQL injection probe")
    r = get(f"{base}?id=1'")
    if r and re.search(r"sql syntax|mysql_fetch|ora-\d{4}|sqlite3\.|pg_query", r.text, re.I):
        add("high","SQL Injection (Error-Based)",url=f"{base}?id=1'",
            evidence="SQL error in response",cwe="CWE-89",fix="Use parameterised queries.")

    # XSS
    info("Reflected XSS probe")
    xp = "<script>alert(1)</script>"
    r  = get(f"{base}?q={xp}&search={xp}")
    if r and xp in r.text:
        add("high","Reflected XSS",url=f"{base}?q=...",
            evidence="Payload reflected unencoded",cwe="CWE-79",fix="Encode all user output.")

    # Open redirect
    info("Open redirect probe")
    r = get(f"{base}?next=https://evil.example.com", allow_redirects=False)
    if r and r.status_code in (301,302,303,307,308):
        if "evil.example.com" in r.headers.get("Location",""):
            add("medium","Open Redirect",url=f"{base}?next=...",cwe="CWE-601",
                fix="Validate redirect destinations against an allowlist.")

    # Nikto
    info("Nikto")
    _nikto(t, add)

    # Nuclei
    info("Nuclei")
    _nuclei(t, add)

    # Dedupe + sort
    order = ["critical","high","medium","low","info"]
    seen  = set(); deduped = []
    for f in hits:
        k = f"{f['title']}|{f['url']}"
        if k not in seen: seen.add(k); deduped.append(f)
    deduped.sort(key=lambda x: order.index(x["severity"]) if x["severity"] in order else 9)
    grouped = {s:[f for f in deduped if f["severity"]==s] for s in order}
    counts  = {s:len(v) for s,v in grouped.items()}
    ok(f"Critical:{counts['critical']}  High:{counts['high']}  "
       f"Medium:{counts['medium']}  Low:{counts['low']}  Info:{counts['info']}")
    return grouped

def _nikto(t, add):
    import shutil, subprocess, tempfile
    if not shutil.which("nikto"): dim("nikto not installed — skipped"); return
    port = 443 if t["scheme"]=="https" else 80
    ssl  = ["-ssl"] if t["scheme"]=="https" else []
    out  = tempfile.mktemp(suffix=".txt")
    try:
        subprocess.run(["nikto","-h",t["host"],"-p",str(port),"-output",out,
                        "-Format","txt","-nointeractive","-timeout",str(TIMEOUT)]+ssl,
                       capture_output=True,timeout=180)
        for line in open(out,errors="ignore"):
            line = line.strip()
            if not line.startswith("+"): continue
            sev = "high" if re.search(r"osvdb|cve|inject|exec|shell", line, re.I) else "info"
            add(sev, f"Nikto: {line[:70]}", tool="nikto")
    except Exception as e: dim(f"nikto error: {e}")

def _nuclei(t, add):
    import shutil, subprocess, tempfile
    if not shutil.which("nuclei"): dim("nuclei not installed — skipped"); return
    out = tempfile.mktemp(suffix=".json")
    try:
        subprocess.run(["nuclei","-u",t["url"],"-o",out,"-j",
                        "-severity","info,low,medium,high,critical",
                        "-silent","-rate-limit","10","-timeout",str(TIMEOUT)],
                       capture_output=True,timeout=300)
        for line in open(out,errors="ignore"):
            try:
                d = json.loads(line); i = d.get("info",{})
                add(i.get("severity","info"), f"Nuclei: {i.get('name','')}",
                    url=d.get("matched-at",t["url"]),desc=i.get("description",""))
            except: pass
    except Exception as e: dim(f"nuclei error: {e}")

# ═════════════════════════════════════════════════════════════════════════════
# REPORT
# ═════════════════════════════════════════════════════════════════════════════
def save_json(data, path):
    with open(path,"w") as f: json.dump(data, f, indent=2, default=str)

def save_html(data, path):
    meta = data["meta"]; rc = data["recon"]; cr = data["crawl"]; vl = data["vulns"]
    t    = meta["target"]
    cnt  = {s:len(v) for s,v in vl.items()}; total = sum(cnt.values())
    all_f = [f for v in vl.values() for f in v]

    SC = {"critical":"#ff4560","high":"#ff7043","medium":"#ffca28","low":"#00e676","info":"#546e7a"}

    def e(s): return str(s).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")

    frows = "".join(f"""<tr>
      <td><span class="pill" style="background:{SC.get(f['severity'],'#546e7a')}">{f['severity'][:4].upper()}</span></td>
      <td class="bold">{e(f['title'])}</td>
      <td class="code tiny">{e(f['url'])}</td>
      <td class="muted">{e(f['description'][:90])}</td>
      <td class="code tiny">{e(f.get('cwe',''))}</td>
    </tr>""" for f in all_f)

    dns_rows = "".join(
        f"<tr><td class='code label'>{rt}</td><td class='code tiny'>{e(v)}</td></tr>"
        for rt,vals in rc.get("dns",{}).items() for v in vals)

    port_rows = "".join(
        f"<tr><td class='code'>{p['port']}/tcp</td><td class='muted'>{p['service']}</td></tr>"
        for p in rc.get("ports",[]))

    sub_items = "".join(f"<li class='code tiny'>{e(s)}</li>" for s in rc.get("subdomains",[]))
    url_items = "".join(f"<li class='code tiny'>{e(u)}</li>" for u in cr.get("urls",[])[:60])
    path_items = "".join(
        f"<li class='code tiny'>{e(p['url'])} <span class='muted'>[{p['status']}]</span></li>"
        for p in cr.get("paths",[]))
    tech_tags = "".join(f"<span class='tag'>{e(t2)}</span>" for t2 in rc.get("techs",[]))
    param_tags = "".join(f"<span class='tag param'>{e(p)}</span>" for p in cr.get("params",[])[:60])

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>NetPeek — {e(t['host'])}</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Roboto+Mono:wght@400;600&family=Inter:ital,wght@0,300;0,400;0,600;0,700;1,400&display=swap');
*{{box-sizing:border-box;margin:0;padding:0}}
:root{{
  --bg:#07080f; --s1:#0d0e1c; --s2:#11132a;
  --border:#1a1c36; --text:#c4c6e4; --muted:#4a4c6a;
  --accent:#5c6bc0; --hi:#7c8fe8; --dim:#2a2d50;
}}
body{{background:var(--bg);color:var(--text);font-family:'Inter',sans-serif;font-size:14px;line-height:1.7}}
.code{{font-family:'Roboto Mono',monospace}} .tiny{{font-size:11px}} .muted{{color:var(--muted)}}
.bold{{font-weight:600}} .label{{font-size:10px;letter-spacing:.8px;text-transform:uppercase;color:var(--muted)}}

/* ── Header ── */
header{{
  padding:48px 48px 36px;
  background:linear-gradient(135deg,#080910 0%,#0d0f22 50%,#080910 100%);
  border-bottom:1px solid var(--border);
}}
.logotype{{
  font-family:'Roboto Mono',monospace;font-size:11px;font-weight:600;
  letter-spacing:5px;text-transform:uppercase;color:var(--accent);margin-bottom:18px;
}}
h1{{font-size:30px;font-weight:700;letter-spacing:-.5px;color:#e8eaf6}}
h1 em{{color:var(--hi);font-style:normal}}
.hmeta{{margin-top:14px;font-family:'Roboto Mono',monospace;font-size:11px;color:var(--muted)}}
.hmeta span{{margin-right:24px}}

/* ── Stat bar ── */
.statbar{{display:grid;grid-template-columns:repeat(5,1fr);gap:1px;background:var(--border)}}
.sc{{background:var(--s1);padding:18px 14px;text-align:center}}
.sc .n{{font-family:'Roboto Mono',monospace;font-size:26px;font-weight:600;display:block}}
.sc .l{{font-size:9px;letter-spacing:1.5px;text-transform:uppercase;color:var(--muted);margin-top:4px}}

/* ── Layout ── */
.wrap{{max-width:1280px;margin:0 auto;padding:0 40px 64px}}
section{{margin-top:44px}}
h2{{font-size:11px;font-weight:600;letter-spacing:2px;text-transform:uppercase;
    color:var(--muted);border-bottom:1px solid var(--border);padding-bottom:10px;margin-bottom:16px}}
.card{{background:var(--s1);border:1px solid var(--border);border-radius:8px;
       padding:18px 22px;margin-bottom:14px}}
.card.flush{{padding:0;overflow:hidden}}
.grid2{{display:grid;grid-template-columns:1fr 1fr;gap:20px}}
.grid3{{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}}

/* ── Tables ── */
table{{width:100%;border-collapse:collapse;font-size:13px}}
thead tr{{background:var(--s2);border-bottom:1px solid var(--border)}}
th{{padding:9px 14px;text-align:left;font-size:10px;letter-spacing:1px;
    text-transform:uppercase;color:var(--muted);font-weight:600}}
tbody tr{{border-bottom:1px solid var(--dim)}} tbody tr:hover{{background:var(--s2)}}
td{{padding:9px 14px;vertical-align:top}}

/* ── Badges ── */
.pill{{display:inline-block;padding:2px 7px;border-radius:99px;font-size:10px;
       font-weight:700;font-family:'Roboto Mono',monospace;color:#fff;letter-spacing:.5px}}
.tag{{display:inline-block;background:var(--s2);border:1px solid var(--border);
      border-radius:4px;padding:3px 10px;font-size:12px;margin:2px;color:var(--hi)}}
.tag.param{{color:#80cbc4;border-color:#1a3a38}}

/* ── Stat cards ── */
.stat-card{{background:var(--s1);border:1px solid var(--border);border-radius:8px;
            padding:18px;text-align:center}}
.stat-card .num{{font-family:'Roboto Mono',monospace;font-size:28px;font-weight:600;
                  display:block;color:var(--hi)}}
.stat-card .lbl{{font-size:10px;letter-spacing:1px;text-transform:uppercase;
                  color:var(--muted);margin-top:4px}}

/* ── Lists ── */
ul{{list-style:none;padding:0}}
ul li{{padding:4px 0;border-bottom:1px solid var(--dim);word-break:break-all}}
.scroll{{max-height:220px;overflow-y:auto}}

footer{{text-align:center;font-family:'Roboto Mono',monospace;font-size:11px;
        color:var(--dim);padding:28px;border-top:1px solid var(--border);margin-top:48px}}
</style>
</head>
<body>

<header>
  <div class="logotype">◈ NetPeek</div>
  <h1>Security Report — <em>{e(t['host'])}</em></h1>
  <div class="hmeta">
    <span>IP: {e(str(t.get('ip','N/A')))}</span>
    <span>Scheme: {e(t['scheme'])}</span>
    <span>Start: {meta['start_time'][:19]}</span>
    <span>Duration: {meta.get('duration','?')}</span>
  </div>
</header>

<div class="statbar">
  <div class="sc"><span class="n" style="color:#ff4560">{cnt['critical']}</span><div class="l">Critical</div></div>
  <div class="sc"><span class="n" style="color:#ff7043">{cnt['high']}</span><div class="l">High</div></div>
  <div class="sc"><span class="n" style="color:#ffca28">{cnt['medium']}</span><div class="l">Medium</div></div>
  <div class="sc"><span class="n" style="color:#00e676">{cnt['low']}</span><div class="l">Low</div></div>
  <div class="sc"><span class="n" style="color:var(--hi)">{total}</span><div class="l">Total</div></div>
</div>

<div class="wrap">

  <!-- Technologies -->
  <section>
    <h2>Detected Technologies</h2>
    <div class="card">{tech_tags or '<span class="muted">None detected</span>'}</div>
  </section>

  <!-- Findings -->
  <section>
    <h2>Vulnerability Findings ({total})</h2>
    <div class="card flush">
      <table>
        <thead><tr><th>Sev</th><th>Title</th><th>URL</th><th>Description</th><th>CWE</th></tr></thead>
        <tbody>{frows or '<tr><td colspan="5" class="muted" style="text-align:center;padding:22px">No findings recorded</td></tr>'}</tbody>
      </table>
    </div>
  </section>

  <div class="grid2">

    <!-- Recon -->
    <section>
      <h2>Reconnaissance</h2>

      <div class="grid3" style="margin-bottom:14px">
        <div class="stat-card"><span class="num">{len(rc.get('subdomains',[]))}</span><div class="lbl">Subdomains</div></div>
        <div class="stat-card"><span class="num">{len(rc.get('ports',[]))}</span><div class="lbl">Open Ports</div></div>
        <div class="stat-card"><span class="num">{len(rc.get('techs',[]))}</span><div class="lbl">Technologies</div></div>
      </div>

      <div class="card flush">
        <table>
          <thead><tr><th>Type</th><th>DNS Value</th></tr></thead>
          <tbody>{dns_rows or '<tr><td colspan="2" class="muted" style="text-align:center;padding:12px">—</td></tr>'}</tbody>
        </table>
      </div>

      <div class="card flush" style="margin-top:12px">
        <table>
          <thead><tr><th>Port</th><th>Service</th></tr></thead>
          <tbody>{port_rows or '<tr><td colspan="2" class="muted" style="text-align:center;padding:12px">None open</td></tr>'}</tbody>
        </table>
      </div>

      <div style="margin-top:14px">
        <h2>Subdomains</h2>
        <div class="card"><ul>{sub_items or '<li class="muted">None found</li>'}</ul></div>
      </div>
    </section>

    <!-- Crawl -->
    <section>
      <h2>Crawl Results</h2>

      <div class="grid3" style="margin-bottom:14px">
        <div class="stat-card"><span class="num">{len(cr.get('urls',[]))}</span><div class="lbl">URLs</div></div>
        <div class="stat-card"><span class="num">{len(cr.get('params',[]))}</span><div class="lbl">Params</div></div>
        <div class="stat-card"><span class="num">{len(cr.get('paths',[]))}</span><div class="lbl">Paths</div></div>
      </div>

      <h2>Interesting Paths</h2>
      <div class="card"><ul>{path_items or '<li class="muted">None found</li>'}</ul></div>

      <div style="margin-top:14px">
        <h2>Parameters</h2>
        <div class="card">{param_tags or '<span class="muted">None</span>'}</div>
      </div>

      <div style="margin-top:14px">
        <h2>URLs (first 60)</h2>
        <div class="card scroll"><ul>{url_items}</ul></div>
      </div>
    </section>

  </div>
</div>

<footer>netpeek · {e(t['host'])} · {meta['start_time'][:10]} · for authorized use only</footer>
</body>
</html>"""
    with open(path,"w") as f: f.write(html)

# ═════════════════════════════════════════════════════════════════════════════
# MAIN
# ═════════════════════════════════════════════════════════════════════════════
def main():
    ap = argparse.ArgumentParser(
        prog="netpeek",
        description="NetPeek — fast web recon & vulnerability scanner",
        epilog="  python netpeek.py -t example.com\n  python netpeek.py -t 10.0.0.1 --html",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("-t","--target",  required=True, help="Domain, URL, or IP")
    ap.add_argument("--html",         action="store_true", help="Generate HTML report")
    ap.add_argument("--out",          default="./reports",  help="Output directory")
    ap.add_argument("--skip-vuln",    action="store_true",  help="Skip vuln checks")
    ap.add_argument("--skip-crawl",   action="store_true",  help="Skip crawling")
    ap.add_argument("--threads",      type=int, default=12, help="Thread count (default: 12)")
    args = ap.parse_args()

    global THREADS; THREADS = args.threads

    print(f"\n{C['m']}{C['B']}  ◈ NetPeek{C['w']}  {C['d']}fast web recon & vulnerability scanner  v{VERSION}{C['w']}\n")

    t = parse_target(args.target)
    if not t: err("Invalid target."); sys.exit(1)

    ok(f"Target  → {t['url']}")
    if t["ip"]: ok(f"Resolved → {t['ip']}")

    t0 = datetime.now()
    os.makedirs(args.out, exist_ok=True)
    slug = t["host"].replace(".","_")
    ts   = t0.strftime("%Y%m%d_%H%M%S")

    rc = do_recon(t)
    cr = do_crawl(t)  if not args.skip_crawl else {}
    vl = do_vulns(t)  if not args.skip_vuln  else {}

    dur  = str(datetime.now()-t0).split(".")[0]
    data = {"meta":{"target":t,"start_time":t0.isoformat(),
                    "end_time":datetime.now().isoformat(),"duration":dur},
            "recon":rc,"crawl":cr,"vulns":vl}

    jp = os.path.join(args.out, f"netpeek_{slug}_{ts}.json")
    save_json(data, jp)
    hp = None
    if args.html:
        hp = os.path.join(args.out, f"netpeek_{slug}_{ts}.html")
        save_html(data, hp)

    total_v = sum(len(v) for v in vl.values() if isinstance(v,list))
    sep("Summary")
    for label, val in [
        ("Subdomains", len(rc.get("subdomains",[]))),
        ("Open ports",  len(rc.get("ports",[]))),
        ("URLs found",  len(cr.get("urls",[]))),
        ("Parameters",  len(cr.get("params",[]))),
        ("Findings",    total_v),
        ("Duration",    dur),
    ]: print(f"  {C['d']}{label:<14}{C['w']}{val}")

    print(f"\n{C['g']}[+]{C['w']} JSON  {jp}")
    if hp: print(f"{C['g']}[+]{C['w']} HTML  {hp}")
    print()

if __name__ == "__main__":
    main()
