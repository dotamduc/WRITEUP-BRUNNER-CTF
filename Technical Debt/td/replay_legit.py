#!/usr/bin/env python3
"""Full legit login replay against the live app: validates wctx flow, wresult POST, cookie issuance, and role enforcement (expect 403 on /News/Admin for john.doe)."""
import re, html, sys, urllib.parse
import requests

BASE = "https://web-technical-debt-a5c23b341b7bcd8e-global.challs.brunnerne.xyz"
ADFS = "https://adfs-technical-debt-a5c23b341b7bcd8e-global.challs.brunnerne.xyz"

s = requests.Session()
s.headers["User-Agent"] = "Mozilla/5.0"

r = s.get(BASE + "/", allow_redirects=False, timeout=120)
loc = r.headers.get("Location", "")
qs = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
wctx = qs["wctx"][0]
wtrealm = qs.get("wtrealm", [""])[0]
print("[+] wtrealm:", wtrealm)
print("[+] wctx ok, len:", len(wctx))

r = s.post(ADFS + "/adfs/ls/", data={
    "wa": "wsignin1.0", "wreply": wtrealm, "wctx": wctx, "wtrealm": wtrealm,
    "username": "john.doe@brunnerne.local", "password": "Summer2026!",
}, timeout=120)
m = re.search(r'name="wresult" value="([^"]*)"', r.text)
if not m:
    print("[-] login failed:", r.status_code); sys.exit(1)
wresult = html.unescape(m.group(1))
print("[+] fresh wresult, len:", len(wresult))
open("/home/kali/.openclaw/workspace/td/wresult_fresh.xml", "w").write(wresult)

r = s.post(BASE + "/", data={"wa": "wsignin1.0", "wctx": wctx, "wresult": wresult},
           allow_redirects=False, timeout=120)
print("[*] app POST status:", r.status_code)
print("[*] Location:", r.headers.get("Location"))
print("[*] Set-Cookie:", (r.headers.get("Set-Cookie") or "")[:200])
for c in s.cookies:
    print("    cookie:", c.name, "=", c.value[:40], "domain:", c.domain)

if r.status_code in (301, 302) and r.headers.get("Location"):
    loc2 = r.headers["Location"]; loc2 = urllib.parse.urljoin(BASE + "/", loc2); r = s.get(loc2, allow_redirects=True, timeout=120)
    print("[*] after redirect:", r.status_code, "len:", len(r.text))
    open("/home/kali/.openclaw/workspace/td/home.html", "w").write(r.text)
    print("[*] logged in as:", re.findall(r'john\.doe[^<"]*', r.text)[:3])

r = s.get(BASE + "/News/Admin", timeout=120)
print("[*] /News/Admin as john.doe:", r.status_code, "(expect 403)")
r = s.get(BASE + "/Account", timeout=120)
print("[*] /Account:", r.status_code, "len:", len(r.text))
open("/home/kali/.openclaw/workspace/td/account.html", "w").write(r.text)
