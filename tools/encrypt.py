#!/usr/bin/env python3
"""Build the password-protected index.html from source/dashboard.html.

The readable dashboard lives in source/ (git-ignored, never pushed).
This script encrypts it with the password and writes index.html, which is
the only version that goes to GitHub.

Usage (from the PAP folder):
    python3 tools/encrypt.py            # reads the password from .password
    PAP_PASSWORD=... python3 tools/encrypt.py

Crypto: PBKDF2-SHA256 (600k rounds) -> AES-256-CBC + HMAC-SHA256.
The browser decrypts with the built-in Web Crypto API.
"""
import base64, hashlib, hmac, os, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "source" / "dashboard.html"
OUT = ROOT / "index.html"
ITER = 600_000

password = os.environ.get("PAP_PASSWORD")
if not password:
    pw_file = ROOT / ".password"
    if not pw_file.exists():
        sys.exit("No password: set PAP_PASSWORD or create .password")
    password = pw_file.read_text().strip()
password = password.lower()  # the gate lowercases what people type, so any capitalisation works

plain = SRC.read_bytes()
# Salt is fixed (public is fine) so the same password always gives the same key;
# that keeps "Keep me signed in" working across monthly updates.
SALT_FILE = ROOT / "tools" / "salt.b64"
if not SALT_FILE.exists():
    SALT_FILE.write_text(base64.b64encode(os.urandom(16)).decode())
salt, iv = base64.b64decode(SALT_FILE.read_text().strip()), os.urandom(16)
keys = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITER, 64)
enc_key, mac_key = keys[:32], keys[32:]
cipher = subprocess.run(
    ["openssl", "enc", "-aes-256-cbc", "-K", enc_key.hex(), "-iv", iv.hex()],
    input=plain, capture_output=True, check=True,
).stdout
mac = hmac.new(mac_key, iv + cipher, hashlib.sha256).digest()
b64 = lambda b: base64.b64encode(b).decode()

LOGO = ('<svg viewBox="0 0 291 425" aria-hidden="true">'
 '<path d="M290.314 424.475H195.696L146.211 289.052L94.6297 424.475H0C0.180354 328.628 86.9759 262.292 180.647 283.675C243.343 297.991 292.298 359.864 290.314 424.475Z"/>'
 '<path d="M283.855 111.594V213.81C237.11 241.494 187.625 260.127 132.143 256.903C86.1757 254.243 45.7199 236.016 6.44775 213.81V111.594L59.6748 137.542C113.623 163.852 176.68 163.852 230.639 137.542L283.855 111.594Z"/>'
 '<circle cx="145.639" cy="43.2279" r="43.2279"/></svg>')

page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex, nofollow">
<title>Premier Asset Partners | Digital Dashboard</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Bona+Nova:wght@400&family=Hanken+Grotesk:wght@400;500;600&display=swap" rel="stylesheet">
<style>
  *{{box-sizing:border-box;margin:0;padding:0;}}
  body{{background:#151516;color:#fff;font-family:'Hanken Grotesk',system-ui,sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;}}
  .gate{{width:100%;max-width:380px;background:rgba(40,52,40,0.55);border:1px solid rgba(215,245,145,0.10);border-radius:16px;padding:40px 32px;text-align:center;}}
  .gate svg{{height:64px;width:auto;fill:#D7F591;margin-bottom:20px;}}
  h1{{font-family:'Bona Nova',Georgia,serif;font-weight:400;font-size:26px;margin-bottom:4px;}}
  .sub{{font-size:11px;letter-spacing:1px;text-transform:uppercase;color:rgba(255,255,255,0.45);margin-bottom:28px;}}
  label{{display:block;text-align:left;font-size:12px;color:rgba(255,255,255,0.7);margin-bottom:6px;}}
  input{{width:100%;padding:12px 14px;border-radius:10px;border:1px solid rgba(215,245,145,0.18);background:rgba(0,0,0,0.25);color:#fff;font:inherit;font-size:15px;outline:none;}}
  input:focus{{border-color:#D7F591;}}
  button{{width:100%;margin-top:14px;padding:12px;border:0;border-radius:10px;background:#D7F591;color:#151516;font:inherit;font-weight:600;font-size:15px;cursor:pointer;}}
  button:disabled{{opacity:0.6;cursor:wait;}}
  .remember{{display:flex;align-items:center;gap:8px;margin-top:12px;font-size:13px;color:rgba(255,255,255,0.7);justify-content:flex-start;}}
  .remember input{{width:auto;}}
  .err{{min-height:20px;margin-top:12px;font-size:13px;color:#FF8A80;}}
</style>
</head>
<body>
<form class="gate" id="gate" autocomplete="on">
  {LOGO}
  <h1>Premier Asset Partners</h1>
  <div class="sub">Digital Dashboard</div>
  <label for="pw">Password</label>
  <input id="pw" type="password" autocomplete="current-password" required autofocus>
  <label class="remember"><input type="checkbox" id="remember" checked> Keep me signed in on this device</label>
  <button type="submit" id="go">Enter</button>
  <div class="err" id="err" role="alert"></div>
</form>
<script>
const P = {{salt:"{b64(salt)}", iv:"{b64(iv)}", mac:"{b64(mac)}", iter:{ITER}, data:"{b64(cipher)}"}};
const KEY_STORE = 'pap-dashboard-key';
const un64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const to64 = b => btoa(String.fromCharCode(...new Uint8Array(b)));

async function deriveBits(pw) {{
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  return crypto.subtle.deriveBits({{name:'PBKDF2', hash:'SHA-256', salt:un64(P.salt), iterations:P.iter}}, base, 512);
}}

async function unlock(bits) {{
  bits = new Uint8Array(bits);
  const iv = un64(P.iv), data = un64(P.data);
  const macKey = await crypto.subtle.importKey('raw', bits.slice(32), {{name:'HMAC', hash:'SHA-256'}}, false, ['verify']);
  const signed = new Uint8Array(iv.length + data.length); signed.set(iv); signed.set(data, iv.length);
  if (!await crypto.subtle.verify('HMAC', macKey, un64(P.mac), signed)) return null;
  const aes = await crypto.subtle.importKey('raw', bits.slice(0, 32), 'AES-CBC', false, ['decrypt']);
  return new TextDecoder().decode(await crypto.subtle.decrypt({{name:'AES-CBC', iv}}, aes, data));
}}

function show(html) {{
  const go = () => {{ document.open(); document.write(html); document.close(); }};
  if (document.readyState === 'complete') setTimeout(go, 0); else window.addEventListener('load', () => setTimeout(go, 0), {{once:true}});
}}

(async () => {{
  const saved = localStorage.getItem(KEY_STORE);
  if (saved) {{
    document.documentElement.style.visibility = 'hidden';
    try {{ const html = await unlock(un64(saved)); if (html) return show(html); }} catch (e) {{}}
    localStorage.removeItem(KEY_STORE);
    document.documentElement.style.visibility = '';
  }}
}})();

document.getElementById('gate').addEventListener('submit', async e => {{
  e.preventDefault();
  const go = document.getElementById('go'), err = document.getElementById('err');
  go.disabled = true; go.textContent = 'Checking…'; err.textContent = '';
  try {{
    const bits = await deriveBits(document.getElementById('pw').value.trim().toLowerCase());
    const html = await unlock(bits);
    if (!html) throw 0;
    if (document.getElementById('remember').checked) localStorage.setItem(KEY_STORE, to64(bits));
    show(html);
  }} catch (x) {{
    err.textContent = "That password isn't right. Please try again.";
    go.disabled = false; go.textContent = 'Enter';
  }}
}});
</script>
</body>
</html>
"""
OUT.write_text(page)
print(f"Wrote {OUT.name}: {len(page):,} bytes (source {len(plain):,} bytes)")
