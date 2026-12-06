import atexit, base64, gzip, http.client, io, ipaddress, json, os, platform, re, secrets, shutil, socket, subprocess
import logging, sys, threading, time, urllib.error, urllib.request, uuid, webbrowser
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from urllib.parse import parse_qs, quote, unquote, urlsplit

import sources as sx
from sources import SourceError, join_link, parse_link

from flask import Blueprint, Flask, Response, abort, current_app, jsonify, redirect, request, send_from_directory, session
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.serving import make_server

if getattr(sys, "frozen", False):
    BASE = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(sys.executable)))
    APP_DIR = os.path.dirname(os.path.abspath(sys.executable))
else:
    BASE = APP_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR", os.path.join(APP_DIR, "data"))
UI_DIR = os.path.join(BASE, "ui")
TOKENS_FILE = os.path.join(DATA_DIR, "tokens.json")
SETTINGS_FILE = os.path.join(DATA_DIR, "settings.json")
SECRET_FILE = os.path.join(DATA_DIR, "secret.key")
SESSIONS_FILE = os.path.join(DATA_DIR, "sessions.json")
RELAYS_FILE = os.path.join(DATA_DIR, "relays.json")
ADBOARD_FILE = os.path.join(DATA_DIR, "adboard.json")
RELAY_XRAY_DIR = os.path.join(DATA_DIR, "relay_xray")
os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(RELAY_XRAY_DIR, exist_ok=True)
_adboard_lock = threading.RLock()
REMEMBER_DAYS = 15
SESSION_IDLE_HOURS = 24

DEFAULT_SETTINGS = {
    "public_url": "http://127.0.0.1:53917",
    "public_port": 53917,
    "panel_port": 8765,
    "default_hwid": "",
    "happ_version": "4.4.0",
    "device_os": "Android",
    "os_version": "14",
    "device_model": "",
    "refresh_minutes": 60,
    "update_interval_hours": 12,
    "rate_limit_per_minute": 10,
    "rate_limit_burst": 3,
    "geoip": False,
    "auto_start_public": True,
    "open_browser": False,
    "health_enabled": True,
    "health_interval_minutes": 15,
    "health_auto_remove": True,
    "health_fail_threshold": 2,
    "health_timeout_sec": 4,
    "health_attempts": 2,
    "health_restore": True,
    "health_safety": True,
    "max_configs": 50,
    "admin_on_public": True,
    "admin_allow_ips": "",
    "admin_user": "admin",
    "admin_password_hash": "",
    "auth_version": 1,
    "relay_public_ip": "",
    "relay_port_start": 20000,
    "relay_xray_path": "",
}
LOCKED_KEYS = ("admin_user", "admin_password_hash", "auth_version")
LIMITS = {"public_port": (1, 65535), "panel_port": (1, 65535), "refresh_minutes": (1, 10080),
          "update_interval_hours": (1, 720), "rate_limit_per_minute": (1, 10000), "rate_limit_burst": (1, 1000),
          "health_interval_minutes": (1, 1440), "health_fail_threshold": (1, 20), "health_timeout_sec": (1, 30),
          "health_attempts": (1, 5), "max_configs": (5, 500)}
MIN_PASSWORD = 6
BACKUP_DIR = os.path.join(DATA_DIR, "backups")
TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{16,128}")
INFO_LINK = "vless://00000000-0000-0000-0000-000000000000@127.0.0.1:1?encryption=none&security=none&type=tcp"

_lock = threading.RLock()
settings = dict(DEFAULT_SETTINGS)
tokens = {}
active_sessions = {}
relays = {}
_relay_proc = None
_relay_lock = threading.RLock()


def _atomic_write(path, obj, backup=False):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
        f.flush()
        os.fsync(f.fileno())
    if backup and os.path.exists(path):
        try:
            shutil.copy2(path, path + ".bak")
        except OSError:
            pass
    os.replace(tmp, path)


def save_tokens():
    with _lock:
        _atomic_write(TOKENS_FILE, {"tokens": tokens}, backup=True)


def save_settings():
    with _lock:
        _atomic_write(SETTINGS_FILE, settings, backup=True)


def save_relays():
    with _lock:
        clean = {}
        for rid, r in relays.items():
            c = {k: v for k, v in r.items() if k not in ("proc",)}
            c["open"] = bool(r.get("open"))
            clean[rid] = c
        _atomic_write(RELAYS_FILE, {"relays": clean}, backup=True)


def new_relay_record(**kw):
    rec = {
        "id": "",
        "token": "",
        "item_id": "",
        "name": "",
        "port": 0,
        "uuid": "",
        "enabled": True,
        "open": False,
        "created": int(time.time()),
        "expire_at": 0,
        "max_users": 0,
        "volume_mb": 0,
        "used_bytes": 0,
        "users": [],
        "note": "",
        "base": "",
        "host": "",
        "proto": "",
    }
    rec.update(kw)
    if not rec["id"]:
        rec["id"] = secrets.token_hex(8)
    if not rec["uuid"]:
        rec["uuid"] = str(uuid.uuid4())
    return rec


def daily_snapshot():
    day = datetime.now().strftime("%Y%m%d")
    os.makedirs(BACKUP_DIR, exist_ok=True)
    with _lock:
        for name in ("tokens", "settings"):
            srcp, dst = os.path.join(DATA_DIR, name + ".json"), os.path.join(BACKUP_DIR, f"{name}-{day}.json")
            if os.path.exists(srcp) and not os.path.exists(dst):
                shutil.copy2(srcp, dst)
    for prefix in ("tokens-", "settings-"):
        old = sorted(f for f in os.listdir(BACKUP_DIR) if f.startswith(prefix))[:-14]
        for f in old:
            try:
                os.remove(os.path.join(BACKUP_DIR, f))
            except OSError:
                pass


def save_sessions():
    with _lock:
        _atomic_write(SESSIONS_FILE, active_sessions)


def load_sessions():
    global active_sessions
    try:
        with open(SESSIONS_FILE, encoding="utf-8") as f:
            raw = json.load(f)
            active_sessions = raw if isinstance(raw, dict) else {}
    except Exception:
        active_sessions = {}
    now = time.time()
    dead = [sid for sid, s in active_sessions.items() if _session_expired(s, now)]
    if dead:
        for sid in dead:
            active_sessions.pop(sid, None)
        save_sessions()


def _session_expired(rec, now=None):
    now = now if now is not None else time.time()
    if rec.get("expires") and now > float(rec["expires"]):
        return True
    if not rec.get("remember"):
        last = float(rec.get("last_seen") or rec.get("created") or 0)
        if now - last > SESSION_IDLE_HOURS * 3600:
            return True
    return False


def _parse_ua(ua):
    ua = ua or ""
    low = ua.lower()
    browser = "Browser"
    if "edg/" in low or "edgios" in low:
        browser = "Edge"
    elif "chrome" in low and "chromium" not in low:
        browser = "Chrome"
    elif "firefox" in low:
        browser = "Firefox"
    elif "safari" in low and "chrome" not in low:
        browser = "Safari"
    elif "opr/" in low or "opera" in low:
        browser = "Opera"
    device = "Desktop"
    if "mobile" in low or "android" in low or "iphone" in low or "ipad" in low:
        device = "Mobile"
        if "ipad" in low:
            device = "iPad"
        elif "iphone" in low:
            device = "iPhone"
        elif "android" in low:
            device = "Android"
    os_name = ""
    if "windows" in low:
        os_name = "Windows"
    elif "mac os" in low or "macintosh" in low:
        os_name = "macOS"
    elif "android" in low:
        os_name = "Android"
    elif "iphone" in low or "ipad" in low or "ios" in low:
        os_name = "iOS"
    elif "linux" in low:
        os_name = "Linux"
    parts = [p for p in (browser, device if device != "Desktop" else "", os_name) if p]
    return " · ".join(parts) if parts else "Unknown device"


def create_session(remember, ip, ua):
    sid = secrets.token_urlsafe(24)
    now = time.time()
    rec = {
        "user": settings.get("admin_user", "admin"),
        "created": now,
        "last_seen": now,
        "expires": (now + REMEMBER_DAYS * 86400) if remember else None,
        "remember": bool(remember),
        "ip": ip or "",
        "ua": (ua or "")[:300],
        "device": _parse_ua(ua),
        "auth_version": int(settings.get("auth_version") or 1),
    }
    with _lock:
        active_sessions[sid] = rec
        save_sessions()
    return sid


def touch_session(sid):
    with _lock:
        rec = active_sessions.get(sid)
        if not rec:
            return False
        if _session_expired(rec):
            active_sessions.pop(sid, None)
            save_sessions()
            return False
        if rec.get("auth_version") != int(settings.get("auth_version") or 1):
            active_sessions.pop(sid, None)
            save_sessions()
            return False
        rec["last_seen"] = time.time()
        if time.time() - float(rec.get("_saved", 0)) > 60:
            rec["_saved"] = time.time()
            save_sessions()
        return True


def revoke_session(sid):
    with _lock:
        if sid in active_sessions:
            active_sessions.pop(sid, None)
            save_sessions()
            return True
    return False


def revoke_other_sessions(keep_sid):
    with _lock:
        drop = [s for s in active_sessions if s != keep_sid]
        for s in drop:
            active_sessions.pop(s, None)
        if drop:
            save_sessions()
        return len(drop)


def new_token_record(**kw):
    rec = {
        "enabled": True, "title": "", "note": "", "upstream_url": "", "hwid": "", "ua": "", "happ_version": "", "device_os": "", "os_version": "", "device_model": "",
        "interval_hours": 0, "refresh_minutes": 0, "announce": "", "support_url": "",
        "translate": True, "link_to": "", "created": int(time.time()), "last_ok": 0, "last_try": 0,
        "last_status": "", "last_error": "", "upstream_title": "", "items": [],
        "fail_count": 0, "passthrough": True, "upstream_userinfo": "", "upstream_web": "", "upstream_support": "",
        "upstream_announce": "", "health_mode": "inherit", "health_interval": 0, "health_last": 0, "health_note": "",
        "random_names": False, "max_configs": 0,
        "max_users": 0,
        "expire_days": 0,
        "expire_at": 0,
        "users": [],
        "test_mode": False,
    }
    rec.update(kw)
    return rec


def _read_json(path, what):
    for p in (path, path + ".bak"):
        if not os.path.exists(p):
            continue
        try:
            with open(p, encoding="utf-8") as f:
                data = json.load(f)
            if p != path:
                print(f"[warn] {what} was damaged, restored from {os.path.basename(p)}", flush=True)
            return data
        except (OSError, ValueError) as e:
            print(f"[warn] cannot read {p}: {e}", flush=True)
    if os.path.exists(path):
        bad = f"{path}.corrupt-{int(time.time())}"
        os.replace(path, bad)
        sys.exit(f"\n{what} is damaged and there is no usable backup.\nIt was moved to {bad}\n"
                 f"Repair it (or look in data/backups) and start again.")
    return None


def load_all():
    global settings, tokens, relays
    raw_s = _read_json(SETTINGS_FILE, "settings.json")
    settings = {**DEFAULT_SETTINGS, **(raw_s if isinstance(raw_s, dict) else {})}
    raw_t = _read_json(TOKENS_FILE, "tokens.json")
    raw = raw_t.get("tokens", {}) if isinstance(raw_t, dict) else {}
    tokens = {t: new_token_record(**(v if isinstance(v, dict) else {})) for t, v in raw.items()}
    raw_r = _read_json(RELAYS_FILE, "relays.json")
    raw_rel = raw_r.get("relays", {}) if isinstance(raw_r, dict) else {}
    relays = {}
    for rid, v in (raw_rel or {}).items():
        if isinstance(v, dict):
            r = new_relay_record(**v)
            r["id"] = rid
            r["open"] = False
            relays[rid] = r
    if not settings.get("admin_password_hash"):
        pw = secrets.token_urlsafe(9)
        settings["admin_password_hash"] = generate_password_hash(pw)
        save_settings()
        try:
            with open(os.path.join(DATA_DIR, "INITIAL_PASSWORD.txt"), "w") as f:
                f.write(f"user: {settings['admin_user']}\npassword: {pw}\n(change it in Settings, then delete this file)\n")
        except OSError:
            pass
        print(f"\n  First start - admin login:  {settings['admin_user']} / {pw}\n  (also saved in data/INITIAL_PASSWORD.txt)\n", flush=True)
    if not os.path.exists(SECRET_FILE):
        fd = os.open(SECRET_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32))
    with open(SECRET_FILE) as f:
        public_app.secret_key = f.read().strip()
    public_app.config.update(SESSION_COOKIE_NAME="ch_session", SESSION_COOKIE_HTTPONLY=True,
                             SESSION_COOKIE_SAMESITE="Strict", PERMANENT_SESSION_LIFETIME=timedelta(days=REMEMBER_DAYS))
    load_sessions()


PHRASES = {
    "белые списки": "Whitelists", "без рекламы": "without ads", "резерв": "backup",
    "оптимум": "Optimum", "быстрый": "Fast", "основной": "Main", "обход блокировок": "Bypass",
    "литва": "Lithuania", "сша": "USA", "швеция": "Sweden", "эстония": "Estonia",
    "нидерланды": "Netherlands", "финляндия": "Finland", "россия": "Russia",
    "германия": "Germany", "франция": "France", "великобритания": "United Kingdom",
    "турция": "Turkey", "польша": "Poland", "латвия": "Latvia", "казахстан": "Kazakhstan",
    "армения": "Armenia", "грузия": "Georgia", "япония": "Japan", "сингапур": "Singapore",
    "канада": "Canada", "швейцария": "Switzerland", "италия": "Italy", "испания": "Spain",
    "украина": "Ukraine", "оаэ": "UAE", "чехия": "Czechia", "норвегия": "Norway",
    "дания": "Denmark", "австрия": "Austria", "молдова": "Moldova", "болгария": "Bulgaria",
    "румыния": "Romania", "сербия": "Serbia", "израиль": "Israel", "индия": "India",
    "гонконг": "Hong Kong", "корея": "South Korea",
    "лучшая скорость": "Best speed", "все операторы": "All operators",
}
_PHRASE_RE = re.compile("|".join(re.escape(k) for k in sorted(PHRASES, key=len, reverse=True)), re.I)
CYR_RE = re.compile(r"[Ѐ-ӿ]")
TRANSLIT = dict(zip(
    "абвгдеёжзийклмнопрстуфхцчшщъыьэюя",
    ["a", "b", "v", "g", "d", "e", "yo", "zh", "z", "i", "y", "k", "l", "m", "n", "o", "p", "r", "s", "t", "u",
     "f", "kh", "ts", "ch", "sh", "sch", "", "y", "", "e", "yu", "ya"]))
FLAG_RE = re.compile(r"[\U0001F1E6-\U0001F1FF]{2}")
COUNTRY_KEYWORDS = {
    "lithuania": "LT", "usa": "US", "united states": "US", "sweden": "SE", "estonia": "EE",
    "netherlands": "NL", "finland": "FI", "russia": "RU", "germany": "DE", "france": "FR",
    "united kingdom": "GB", "turkey": "TR", "poland": "PL", "latvia": "LV", "kazakhstan": "KZ",
    "armenia": "AM", "georgia": "GE", "japan": "JP", "singapore": "SG", "canada": "CA",
    "switzerland": "CH", "italy": "IT", "spain": "ES", "ukraine": "UA", "uae": "AE",
    "czechia": "CZ", "norway": "NO", "denmark": "DK", "austria": "AT", "moldova": "MD",
    "bulgaria": "BG", "romania": "RO", "serbia": "RS", "israel": "IL", "india": "IN",
    "hong kong": "HK", "south korea": "KR",
}
_geo_cache = {}
GEO_TTL, GEO_NEG_TTL = 7 * 86400, 3600


def geo_lookup(host):
    if not host:
        return None
    ent = _geo_cache.get(host)
    if ent and isinstance(ent, tuple) and len(ent) == 2 and ent[1] > time.time():
        return ent[0]
    return None


def _host_to_ip(host):
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    try:
        return socket.gethostbyname(host)
    except OSError:
        return None


def _geo_from_providers(ip):
    endpoints = [
        f"http://ip-api.com/json/{ip}?fields=status,countryCode",
        f"https://ipwho.is/{ip}",
        f"https://ipapi.co/{ip}/country_code/",
    ]
    for url in endpoints:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "ConfigHub/1.0", "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=5) as r:
                raw = r.read(4000).decode("utf-8", "replace").strip()
            if "ip-api.com" in url:
                data = json.loads(raw)
                if data.get("status") == "success" and data.get("countryCode"):
                    return str(data["countryCode"]).upper()
            elif "ipwho.is" in url:
                data = json.loads(raw)
                if data.get("success") is not False and data.get("country_code"):
                    return str(data["country_code"]).upper()
            elif "ipapi.co" in url:
                code = raw.strip().strip('"')
                if len(code) == 2 and code.isalpha():
                    return code.upper()
        except Exception:
            continue
    return None


def geo_prefetch(hosts):
    now = time.time()

    def _fresh(h):
        ent = _geo_cache.get(h)
        return isinstance(ent, tuple) and len(ent) == 2 and ent[1] > now

    todo = [h for h in dict.fromkeys(hosts) if h and not _fresh(h)]
    if not todo:
        return

    with ThreadPoolExecutor(max_workers=16) as ex:
        pairs = list(ex.map(lambda h: (h, _host_to_ip(h)), todo))
    by_ip = {}
    for h, ip in pairs:
        if ip:
            by_ip.setdefault(ip, []).append(h)
        else:
            _geo_cache[h] = (None, now + GEO_NEG_TTL)

    ips = list(by_ip)
    remaining = set(ips)

    for i in range(0, len(ips), 100):
        chunk = ips[i:i + 100]
        try:
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=query,countryCode,status",
                data=json.dumps(chunk).encode(),
                headers={"Content-Type": "application/json", "User-Agent": "ConfigHub/1.0"},
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                res = json.loads(r.read(1_000_000).decode("utf-8", "replace"))
        except Exception:
            res = []
        if not isinstance(res, list):
            res = []
        for x in res:
            if not isinstance(x, dict):
                continue
            ip = x.get("query")
            code = (x.get("countryCode") or "").upper() or None
            if ip in by_ip:
                for h in by_ip[ip]:
                    _geo_cache[h] = (code, now + (GEO_TTL if code else GEO_NEG_TTL))
                remaining.discard(ip)

    def one(ip):
        code = _geo_from_providers(ip)
        return ip, code

    if remaining:
        with ThreadPoolExecutor(max_workers=8) as ex:
            for ip, code in ex.map(one, list(remaining)):
                for h in by_ip.get(ip, []):
                    _geo_cache[h] = (code, now + (GEO_TTL if code else GEO_NEG_TTL))


def translit(text):
    out = []
    for ch in text:
        low = ch.lower()
        if low in TRANSLIT:
            t = TRANSLIT[low]
            out.append(t.capitalize() if ch.isupper() else t)
        else:
            out.append(ch)
    return "".join(out)


def translate_name(name):
    if not CYR_RE.search(name):
        return name
    name = _PHRASE_RE.sub(lambda m: PHRASES[m.group(0).lower()], name)
    if CYR_RE.search(name):
        name = translit(name)
    return re.sub(r"\s+", " ", name).strip()


def flag(code):
    if not code or len(code) != 2 or not code.isalpha():
        return ""
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code.upper())


def strip_flags(name):
    return re.sub(r"\s+", " ", FLAG_RE.sub("", name or "")).strip()


def detect_keyword(name):
    low = (name or "").lower()
    for key, code in COUNTRY_KEYWORDS.items():
        if re.search(rf"\b{re.escape(key)}\b", low):
            return code
    return None


def country_for_item(it):
    code = (it.get("country") or "").upper()
    if len(code) == 2 and code.isalpha():
        return code
    for key in ("orig_name", "name"):
        code = detect_keyword(it.get(key) or "")
        if code:
            return code
    return geo_lookup(it.get("host") or "")


def apply_country_flags(rec):
    if not settings.get("geoip"):
        return 0
    items = [i for i in src(rec)["items"] if i.get("kind") == "config" and not i.get("deleted")]
    if not items:
        return 0
    need = [i.get("host") for i in items if i.get("host") and not country_for_item(i)]
    need = [i.get("host") for i in items if i.get("host")]
    geo_prefetch(need)
    n = 0
    for i in items:
        code = country_for_item(i)
        if not code:
            continue
        i["country"] = code
        core = strip_flags(i.get("name") or "") or "node"
        new_name = f"{flag(code)} {core}".strip()
        if i.get("name") != new_name:
            i["name"] = new_name
            n += 1
    return n


def detect_geoip(host):
    code = geo_lookup(host)
    if code is not None or (host in _geo_cache and isinstance(_geo_cache.get(host), tuple)
                            and _geo_cache[host][1] > time.time()):
        return code
    ip = _host_to_ip(host)
    if not ip:
        _geo_cache[host] = (None, time.time() + GEO_NEG_TTL)
        return None
    code = _geo_from_providers(ip)
    _geo_cache[host] = (code, time.time() + (GEO_TTL if code else GEO_NEG_TTL))
    return code


def fix_name(name, host, translate=True):
    if translate:
        name = translate_name(name)
    if settings.get("geoip") and not FLAG_RE.search(name or ""):
        code = detect_keyword(name) or geo_lookup(host)
        if code:
            name = f"{flag(code)} {strip_flags(name)}".strip()
    return name


def make_item(link, name=None, source="custom", kind="config"):
    base, orig, key, host, port = parse_link(link)
    proto, udp = sx.link_info(base)
    nm = orig if name in (None, "") else name
    return {"id": uuid.uuid4().hex[:8], "key": key, "base": base, "name": nm, "orig_name": orig,
            "source": source, "kind": kind, "deleted": False, "host": host, "port": port,
            "proto": proto, "udp": udp, "alive": None, "ping": None, "fails": 0, "checked": 0,
            "auto_removed": False, "dead_since": 0, "country": ""}


def finalize_links(links, translate=True):
    parsed = [parse_link(l) for l in links]
    if settings.get("geoip"):
        need = []
        for _b, n, _k, h, _p in parsed:
            n = translate_name(n) if translate else n
            if h and not FLAG_RE.search(n or "") and not detect_keyword(n):
                need.append(h)
        geo_prefetch(need)
    return [join_link(b, fix_name(n, h, translate)) for b, n, _k, h, _p in parsed]


def client_headers(rec):
    g = lambda k: (rec.get(k) or settings.get(k) or "").strip()
    ver = g("happ_version")
    h = {"User-Agent": (rec.get("ua") or "").strip() or (f"Happ/{ver}" if ver else "Happ/1.0"),
         "x-hwid": (rec.get("hwid") or settings["default_hwid"]).strip(), "Accept": "*/*"}
    for hdr, key in (("x-device-os", "device_os"), ("x-ver-os", "os_version"), ("x-device-model", "device_model")):
        if g(key):
            h[hdr] = g(key)
    return h


MAX_BODY = 10 * 1024 * 1024
_USERINFO_RE = re.compile(r"^\s*(?:\w+\s*=\s*\d+\s*;?\s*)+$")


def userinfo_unlimited_total(info):
    info = (info or "").strip()
    if not info or not _USERINFO_RE.match(info):
        return "upload=0; download=0; total=0; expire=0"
    parts = {}
    for chunk in info.split(";"):
        chunk = chunk.strip()
        if not chunk or "=" not in chunk:
            continue
        k, v = chunk.split("=", 1)
        k, v = k.strip().lower(), v.strip()
        if k in ("upload", "download", "total", "expire") and v.isdigit():
            parts[k] = v
    parts["total"] = "0"
    parts.setdefault("upload", "0")
    parts.setdefault("download", "0")
    parts.setdefault("expire", "0")
    return f"upload={parts['upload']}; download={parts['download']}; total={parts['total']}; expire={parts['expire']}"


def _dec_hdr(v):
    v = (v or "").strip()
    if v.startswith("base64:"):
        try:
            return base64.b64decode(v[7:]).decode("utf-8", "replace")
        except Exception:
            return v
    return v


def _clean(v, limit=2000):
    return (v or "").replace("\r", " ").replace("\n", " ").strip()[:limit]


def fetch_upstream(url, headers, translate=True):
    if urlsplit(url).scheme not in ("http", "https"):
        raise ValueError("Subscription URL must start with http or https")
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read(MAX_BODY + 1)
        hd = {k.lower(): v for k, v in resp.headers.items()}
    if hd.get("content-encoding", "").lower() == "gzip":
        raw = gzip.GzipFile(fileobj=io.BytesIO(raw)).read(MAX_BODY + 1)
    if len(raw) > MAX_BODY:
        raise ValueError("Upstream response is too large")
    meta = {k: v for k, v in sx.inline_meta(raw).items()}
    meta.update({k: v for k, v in hd.items() if k in ("profile-title", "subscription-userinfo", "support-url",
                                                      "profile-web-page-url", "announce")})
    links = finalize_links(sx.content_to_links(raw), translate)
    info = meta.get("subscription-userinfo", "")
    return links, {"title": _clean(_dec_hdr(meta.get("profile-title", "")), 200),
                   "userinfo": _clean(info, 300) if _USERINFO_RE.match(info or "") else "",
                   "web": _clean(meta.get("profile-web-page-url", ""), 500),
                   "support": _clean(meta.get("support-url", ""), 500),
                   "announce": _clean(_dec_hdr(meta.get("announce", "")), 1000)}


def merge_upstream(rec, links):
    old = {it["key"]: it for it in rec["items"] if it["source"] == "upstream"}
    fresh, seen = [], set()
    for link in links:
        base, name, key, host, port = parse_link(link)
        if key in seen:
            continue
        seen.add(key)
        it = old.get(key)
        if it:
            if it["name"] == it.get("orig_name"):
                it["name"] = name
            it.update(orig_name=name, base=base, host=host, port=port)
        else:
            it = make_item(link, source="upstream")
            fresh.append(it)
    keep = [it for it in rec["items"] if it["source"] != "upstream" or it["key"] in seen]
    rec["items"] = keep + fresh


def refresh_token(tok):
    with _lock:
        rec = tokens.get(tok)
        if rec and rec["link_to"] in tokens:
            tok = rec["link_to"]
            rec = tokens[tok]
        if not rec:
            return {"ok": False, "error": "Token not found"}
        url = rec["upstream_url"]
        headers = client_headers(rec)
        translate = rec["translate"]
    if not url:
        return {"ok": False, "error": "This token has no upstream URL"}
    try:
        links, meta = fetch_upstream(url, headers, translate)
    except (urllib.error.URLError, ValueError, OSError, http.client.HTTPException) as e:
        with _lock:
            if tok in tokens:
                tokens[tok].update(last_try=int(time.time()), last_status="error", last_error=str(e)[:300],
                                   fail_count=int(tokens[tok].get("fail_count") or 0) + 1)
                save_tokens()
        return {"ok": False, "error": str(e)[:300]}
    with _lock:
        rec = tokens.get(tok)
        if not rec:
            return {"ok": False, "error": "Token not found"}
        before = {it["key"] for it in rec["items"]}
        merge_upstream(rec, links)
        if rec.get("random_names"):
            apply_random_names(rec)
        if settings.get("geoip"):
            apply_country_flags(rec)
        added = any(it["key"] not in before for it in rec["items"])
        now = int(time.time())
        rec.update(last_try=now, last_ok=now, last_status="ok", last_error="", fail_count=0,
                   upstream_title=meta["title"], upstream_userinfo=meta["userinfo"], upstream_web=meta["web"],
                   upstream_support=meta["support"], upstream_announce=meta["announce"])
        prune_excess_configs(rec)
        save_tokens()
    if added:
        kick_health(tok)
    return {"ok": True, "count": len(links), "upstream_title": meta["title"]}


def refresher():
    last_snap = ""
    while True:
        time.sleep(15)
        now = time.time()
        day = datetime.now().strftime("%Y%m%d")
        if day != last_snap:
            try:
                daily_snapshot()
                last_snap = day
            except Exception as e:
                print("[backup]", e, flush=True)
        with _lock:
            due = []
            for t, r in tokens.items():
                if not (r["enabled"] and r["upstream_url"]):
                    continue
                every = (r["refresh_minutes"] or settings["refresh_minutes"]) * 60
                if r["last_status"] == "error":
                    wait = min(every, 300 * 2 ** min(max(int(r.get("fail_count") or 1), 1) - 1, 6))
                else:
                    wait = every
                if now - r["last_try"] >= wait:
                    due.append(t)
        for t in due:
            try:
                refresh_token(t)
            except Exception as e:
                print("[refresher]", e, flush=True)


_health_busy = set()
_health_guard = threading.Lock()


def owner_of(tok):
    rec = tokens.get(tok)
    return rec["link_to"] if rec and rec["link_to"] in tokens else tok


def effective_health(rec):
    mode = rec.get("health_mode") or "inherit"
    if mode not in ("off", "monitor", "remove"):
        if not settings["health_enabled"]:
            mode = "off"
        else:
            mode = "remove" if settings["health_auto_remove"] else "monitor"
    every = int(rec.get("health_interval") or 0) or int(settings["health_interval_minutes"])
    return mode, max(1, every)


def item_testable(it):
    if it.get("kind") != "config" or not it.get("host") or not it.get("port"):
        return False
    udp = it.get("udp")
    if udp is None:
        udp = sx.link_info(it["base"])[1]
    return not udp


def test_endpoint(host, port, timeout, attempts):
    for _ in range(max(1, attempts)):
        t0 = time.time()
        try:
            with socket.create_connection((host, int(port)), timeout=timeout):
                return max(1, int((time.time() - t0) * 1000))
        except (OSError, ValueError, OverflowError):
            continue
    return -1


def run_health(tok, account=True, remove=False, ids=None, immediate=False):
    with _lock:
        owner_key = owner_of(tok)
        owner = tokens.get(owner_key)
        if not owner:
            return {"ok": False, "error": "Token not found"}
        restore = account and bool(settings["health_restore"])
        targets, untestable = [], 0
        for it in owner["items"]:
            if ids and it["id"] not in ids:
                continue
            if it.get("kind") != "config":
                continue
            if it["deleted"] and not (restore and it.get("auto_removed")):
                continue
            if not item_testable(it):
                untestable += 1
                continue
            targets.append((it["id"], it["host"], it["port"]))
        timeout, attempts = float(settings["health_timeout_sec"]), int(settings["health_attempts"])
        threshold, safety = int(settings["health_fail_threshold"]), bool(settings["health_safety"])
    with _health_guard:
        if owner_key in _health_busy:
            return {"ok": False, "error": "A test is already running for this token"}
        _health_busy.add(owner_key)
    results = {}
    try:
        if targets:
            with ThreadPoolExecutor(max_workers=min(48, len(targets))) as ex:
                for (iid, _h, _p), ms in zip(targets, ex.map(lambda t: test_endpoint(t[1], t[2], timeout, attempts), targets)):
                    results[iid] = ms
    finally:
        with _health_guard:
            _health_busy.discard(owner_key)
    now = int(time.time())
    removed = restored = 0
    with _lock:
        owner = tokens.get(owner_key)
        if not owner:
            return {"ok": False, "error": "Token not found"}
        alive_n = sum(1 for v in results.values() if v >= 0)
        netdown = bool(safety and len(results) >= 3 and alive_n == 0)
        by_id = {it["id"]: it for it in owner["items"]}
        for iid, ms in results.items():
            it = by_id.get(iid)
            if not it:
                continue
            first_time = not it.get("checked")
            it["checked"] = now
            if ms >= 0:
                it["alive"], it["ping"] = True, ms
                if account:
                    it["fails"], it["dead_since"] = 0, 0
                    if it.get("auto_removed") and restore:
                        it["deleted"], it["auto_removed"] = False, False
                        restored += 1
            else:
                it["alive"], it["ping"] = False, -1
                if account and not netdown:
                    it["fails"] = int(it.get("fails") or 0) + 1
                    it["dead_since"] = it.get("dead_since") or now
                    need = 1 if (immediate is True or (immediate == "new" and first_time)) else threshold
                    if remove and not it["deleted"] and it["fails"] >= need:
                        it["deleted"], it["auto_removed"] = True, True
                        removed += 1
        owner["health_last"] = now
        owner["health_note"] = ("Every config failed at once - nothing was removed "
                                "(is this server's internet down?)") if netdown else ""
        pruned = prune_excess_configs(owner)
        removed += pruned
        save_tokens()
    return {"ok": True, "tested": len(results), "alive": alive_n, "dead": len(results) - alive_n,
            "removed": removed, "restored": restored, "untestable": untestable,
            "network_down": netdown, "results": results}


def prune_excess_configs(owner):
    try:
        tok_cap = int(owner.get("max_configs") or 0)
    except (TypeError, ValueError):
        tok_cap = 0
    try:
        global_cap = int(settings.get("max_configs") or 50)
    except (TypeError, ValueError):
        global_cap = 50
    cap = tok_cap if tok_cap > 0 else global_cap
    if cap < 5:
        cap = 5
    active = [it for it in owner["items"]
              if it.get("kind") == "config" and not it.get("deleted")]
    extra = len(active) - cap
    if extra <= 0:
        return 0
    def score(it):
        if it.get("alive") is False or (it.get("ping") is not None and it["ping"] < 0):
            return 10_000_000
        p = it.get("ping")
        if p is None:
            return 5_000_000
        return int(p)
    active.sort(key=score, reverse=True)
    n = 0
    for it in active[:extra]:
        it["deleted"] = True
        it["auto_removed"] = True
        n += 1
    return n


def kick_health(tok):
    with _lock:
        owner = tokens.get(owner_of(tok))
        if not owner:
            return
        mode, _every = effective_health(owner)
    if mode != "off":
        threading.Thread(target=lambda: run_health(tok, True, mode == "remove", immediate="new"), daemon=True).start()


def health_loop():
    while True:
        time.sleep(10)
        try:
            now = time.time()
            with _lock:
                due = []
                for t, r in tokens.items():
                    if r["link_to"] in tokens:
                        continue
                    if not (r["enabled"] or any(c["enabled"] for c in tokens.values() if c["link_to"] == t)):
                        continue
                    mode, every = effective_health(r)
                    if mode == "off" or not any(i.get("kind") == "config" for i in r["items"]):
                        continue
                    if now - float(r.get("health_last") or 0) >= every * 60:
                        due.append((t, mode))
            for t, mode in due:
                run_health(t, True, mode == "remove")
        except Exception as e:
            print("[health]", e, flush=True)


def _find_xray():
    custom = (settings.get("relay_xray_path") or "").strip()
    if custom and os.path.isfile(custom):
        return custom
    for name in ("xray", "xray.exe"):
        p = os.path.join(APP_DIR, name)
        if os.path.isfile(p):
            return p
        p = os.path.join(BASE, name)
        if os.path.isfile(p):
            return p
    import shutil as _sh
    for name in ("xray", "xray.exe"):
        w = _sh.which(name)
        if w:
            return w
    return None


def _fw_rule_name(port):
    return f"ConfigHub-Relay-{int(port)}"


def _windows_open_ports(ports):
    if os.name != "nt":
        return
    for port in ports:
        port = int(port)
        if port <= 0:
            continue
        name = _fw_rule_name(port)
        subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=0x08000000,
        )
        subprocess.run(
            ["netsh", "advfirewall", "firewall", "add", "rule",
             f"name={name}", "dir=in", "action=allow", "protocol=TCP", f"localport={port}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=0x08000000,
        )


def _windows_close_ports(ports):
    if os.name != "nt":
        return
    for port in ports:
        port = int(port)
        if port <= 0:
            continue
        name = _fw_rule_name(port)
        subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=0x08000000,
        )


def _windows_close_all_relay_rules():
    if os.name != "nt":
        return
    try:
        out = subprocess.check_output(
            ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"],
            stderr=subprocess.DEVNULL, creationflags=0x08000000,
        ).decode("utf-8", "replace")
        for line in out.splitlines():
            if "ConfigHub-Relay-" in line and line.strip().lower().startswith("rule name"):
                name = line.split(":", 1)[-1].strip()
                if name.startswith("ConfigHub-Relay-"):
                    subprocess.run(
                        ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        creationflags=0x08000000,
                    )
    except Exception:
        pass


def _relay_public_ip():
    ip = (settings.get("relay_public_ip") or "").strip()
    if ip:
        return ip
    try:
        host = urlsplit(settings.get("public_url") or "").hostname or ""
        if host and host not in ("127.0.0.1", "localhost", "0.0.0.0"):
            return host
    except Exception:
        pass
    return "YOUR_VPS_IP"


def _link_to_outbound(base_link, tag):
    base = (base_link or "").strip()
    low = base.lower()
    try:
        if low.startswith("vless://"):
            u = urlsplit(base)
            uid = u.username or ""
            host = u.hostname or ""
            port = u.port or 443
            qs = parse_qs(u.query)
            def q1(k, d=""):
                return (qs.get(k) or [d])[0]
            net = q1("type", "tcp")
            sec = q1("security", "none")
            stream = {"network": net, "security": sec}
            if net == "ws":
                stream["wsSettings"] = {"path": q1("path", "/"), "headers": {"Host": q1("host") or q1("sni") or host}}
            elif net == "httpupgrade":
                stream["httpupgradeSettings"] = {"path": q1("path", "/"), "host": q1("host") or q1("sni") or host}
            elif net in ("splithttp", "xhttp"):
                xh = {"path": q1("path", "/"), "host": q1("host") or q1("sni") or host, "mode": q1("mode") or "auto"}
                extra = q1("extra")
                if extra:
                    try:
                        xh["extra"] = json.loads(unquote(extra))
                    except Exception:
                        pass
                stream["xhttpSettings" if net == "xhttp" else "splithttpSettings"] = xh
            if net == "grpc":
                stream["grpcSettings"] = {"serviceName": q1("serviceName") or q1("servicename") or ""}
            if sec in ("tls", "reality"):
                sni = q1("sni") or q1("host") or host
                fp = q1("fp") or "chrome"
                if sec == "reality":
                    rs = {
                        "serverName": sni,
                        "fingerprint": fp,
                        "publicKey": q1("pbk"),
                        "spiderX": q1("spx") or "/",
                    }
                    sid = q1("sid")
                    if sid:
                        rs["shortId"] = sid
                    stream["realitySettings"] = rs
                else:
                    stream["tlsSettings"] = {"serverName": sni, "fingerprint": fp, "allowInsecure": False}
            flow = q1("flow", "")
            enc = q1("encryption", "none") or "none"
            user = {"id": uid, "encryption": enc}
            if flow and net == "tcp":
                user["flow"] = flow
            return {
                "tag": tag,
                "protocol": "vless",
                "settings": {"vnext": [{"address": host, "port": int(port), "users": [user]}]},
                "streamSettings": stream,
            }
        if low.startswith("vmess://"):
            d = sx._vmess_json(base)
            host = str(d.get("add", ""))
            port = int(d.get("port") or 443)
            uid = str(d.get("id", ""))
            net = str(d.get("net", "tcp")).lower()
            tls = str(d.get("tls", "")).lower()
            stream = {"network": net, "security": "tls" if tls in ("tls", "reality") else "none"}
            if net == "ws":
                stream["wsSettings"] = {"path": d.get("path") or "/", "headers": {"Host": d.get("host") or host}}
            if net == "grpc":
                stream["grpcSettings"] = {"serviceName": d.get("path") or ""}
            if stream["security"] == "tls":
                stream["tlsSettings"] = {"serverName": d.get("sni") or d.get("host") or host, "fingerprint": d.get("fp") or "chrome"}
            return {
                "tag": tag,
                "protocol": "vmess",
                "settings": {"vnext": [{"address": host, "port": port, "users": [{"id": uid, "alterId": int(d.get("aid") or 0), "security": d.get("scy") or "auto"}]}]},
                "streamSettings": stream,
            }
        if low.startswith("trojan://"):
            u = urlsplit(base)
            password = unquote(u.username or "")
            host = u.hostname or ""
            port = u.port or 443
            qs = parse_qs(u.query)
            def q1(k, d=""):
                return (qs.get(k) or [d])[0]
            net = q1("type", "tcp")
            stream = {"network": net, "security": "tls", "tlsSettings": {"serverName": q1("sni") or host, "fingerprint": q1("fp") or "chrome"}}
            if net == "ws":
                stream["wsSettings"] = {"path": q1("path", "/"), "headers": {"Host": q1("host") or host}}
            return {
                "tag": tag,
                "protocol": "trojan",
                "settings": {"servers": [{"address": host, "port": int(port), "password": password}]},
                "streamSettings": stream,
            }
        if low.startswith("ss://"):
            body = base[5:].split("#", 1)[0]
            method, password, host, port = "", "", "", 0
            if "@" in body.split("?", 1)[0]:
                userinfo, _, hostport = body.partition("@")
                userinfo = unquote(userinfo)
                if ":" in userinfo:
                    method, _, password = userinfo.partition(":")
                host, port = sx._hostport(hostport.split("?", 1)[0])
                port = port or 0
            else:
                legacy = sx._ss_legacy(base)
                if legacy and "@" in legacy:
                    userinfo, _, hostport = legacy.partition("@")
                    method, _, password = userinfo.partition(":")
                    host, port = sx._hostport(hostport)
                    port = port or 0
            if not (method and password and host and port):
                return None
            return {
                "tag": tag,
                "protocol": "shadowsocks",
                "settings": {"servers": [{"address": host, "port": int(port), "method": method, "password": password}]},
            }
    except Exception as e:
        print(f"[relay] link_to_outbound failed: {e}", flush=True)
    return None


RELAY_API_PORT = 10085
RELAY_REALITY_FILE = os.path.join(DATA_DIR, "relay_reality.json")
RELAY_REALITY_DEST = "de-access.canvaswow.top:443"
RELAY_REALITY_SNI = "de-access.canvaswow.top"


def _relay_reality_keys():
    if os.path.exists(RELAY_REALITY_FILE):
        try:
            with open(RELAY_REALITY_FILE, encoding="utf-8") as f:
                data = json.load(f)
            if data.get("privateKey") and data.get("publicKey") and data.get("shortId") and not data.get("invalid"):
                return data
        except (OSError, ValueError):
            pass
    xray = _find_xray()
    priv, pub = "", ""
    if xray:
        try:
            out = subprocess.check_output([xray, "x25519"], stderr=subprocess.STDOUT, timeout=8)
            text = out.decode("utf-8", "replace")
            for line in text.splitlines():
                low = line.lower()
                if "private" in low:
                    priv = line.split(":")[-1].strip()
                elif "public" in low:
                    pub = line.split(":")[-1].strip()
        except Exception as e:
            print(f"[relay] x25519 failed: {e}", flush=True)
    if not priv or not pub:
        return {"privateKey": "", "publicKey": "", "shortId": "", "invalid": True}
    short_id = secrets.token_hex(8)
    data = {"privateKey": priv, "publicKey": pub, "shortId": short_id}
    try:
        with open(RELAY_REALITY_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    except OSError:
        pass
    return data


def _resolve_relay_base(r):
    base = (r.get("base") or "").strip()
    if base:
        return base
    tok = r.get("token")
    iid = r.get("item_id")
    if tok and iid and tok in tokens:
        for it in (src(tokens[tok]).get("items") or []):
            if it.get("id") == iid and it.get("base"):
                r["base"] = it["base"]
                return it["base"]
    return ""


def _build_relay_xray_config(open_relays):
    keys = _relay_reality_keys()
    use_reality = bool(keys.get("privateKey") and keys.get("publicKey") and not keys.get("invalid"))
    inbounds = []
    outbounds = [
        {"tag": "direct", "protocol": "freedom", "settings": {}},
        {"tag": "block", "protocol": "blackhole", "settings": {}},
    ]
    routing_rules = []
    skipped = []
    for r in open_relays:
        tag_in = f"in-{r['id']}"
        tag_out = f"out-{r['id']}"
        base = _resolve_relay_base(r)
        ob = _link_to_outbound(base, tag_out) if base else None
        if not ob:
            skipped.append(r.get("name") or r.get("port") or r.get("id"))
            print(f"[relay] skip {r.get('name')}: cannot parse upstream: {(base or '')[:80]}", flush=True)
            continue
        stream = {"network": "tcp", "security": "none"}
        if use_reality:
            stream = {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "show": False,
                    "dest": RELAY_REALITY_DEST,
                    "xver": 0,
                    "serverNames": [RELAY_REALITY_SNI],
                    "privateKey": keys["privateKey"],
                    "shortIds": [keys.get("shortId") or ""],
                },
            }
        inbounds.append({
            "port": int(r["port"]),
            "listen": "0.0.0.0",
            "protocol": "vless",
            "settings": {
                "clients": [{"id": r["uuid"], "email": r["id"], "flow": ""}],
                "decryption": "none",
            },
            "streamSettings": stream,
            "tag": tag_in,
            "sniffing": {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": True},
        })
        outbounds.append(ob)
        routing_rules.append({
            "type": "field",
            "inboundTag": [tag_in],
            "outboundTag": tag_out,
        })
    if not inbounds:
        return None, skipped
    inbounds.append({
        "tag": "api",
        "listen": "127.0.0.1",
        "port": RELAY_API_PORT,
        "protocol": "dokodemo-door",
        "settings": {"address": "127.0.0.1"},
    })
    outbounds.append({"tag": "api", "protocol": "freedom", "settings": {}})
    routing_rules.insert(0, {"type": "field", "inboundTag": ["api"], "outboundTag": "api"})
    cfg = {
        "log": {"loglevel": "warning"},
        "stats": {},
        "api": {"tag": "api", "services": ["StatsService"]},
        "policy": {
            "levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}},
            "system": {
                "statsInboundUplink": True,
                "statsInboundDownlink": True,
                "statsOutboundUplink": True,
                "statsOutboundDownlink": True,
            },
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": routing_rules},
    }
    return cfg, skipped


def _relay_client_link(r):
    ip = _relay_public_ip()
    name = quote(r.get("name") or f"relay-{r['port']}")
    keys = _relay_reality_keys()
    if keys.get("privateKey") and keys.get("publicKey") and not keys.get("invalid"):
        q = (
            f"encryption=none&security=reality&type=tcp"
            f"&pbk={quote(keys['publicKey'])}"
            f"&fp=firefox"
            f"&sni={quote(RELAY_REALITY_SNI)}"
            f"&sid={quote(keys.get('shortId') or '')}"
            f"&spx=%2F"
        )
        return f"vless://{r['uuid']}@{ip}:{int(r['port'])}?{q}#{name}"
    return f"vless://{r['uuid']}@{ip}:{int(r['port'])}?encryption=none&security=none&type=tcp#{name}"


def _relay_query_stats():
    xray = _find_xray()
    if not xray:
        return {}
    text = ""
    for args in (
        [xray, "api", "statsquery", f"--server=127.0.0.1:{RELAY_API_PORT}", "-reset"],
        [xray, "api", "stats", f"--server=127.0.0.1:{RELAY_API_PORT}", "-reset"],
    ):
        try:
            out = subprocess.check_output(args, stderr=subprocess.STDOUT, timeout=5)
            text = out.decode("utf-8", "replace")
            if text.strip():
                break
        except Exception:
            continue
    if not text:
        return {}
    result = {}
    for m in re.finditer(
        r"(?:inbound|user)>>>([^\s>]+)>>>traffic>>>(?:uplink|downlink)\s*(?:value:)?\s*(\d+)",
        text, re.I,
    ):
        tag, val = m.group(1), int(m.group(2))
        if not tag.startswith("in-"):
            tag = f"in-{tag}" if re.fullmatch(r"[a-f0-9]+", tag) else tag
        result[tag] = result.get(tag, 0) + val
    if not result:
        try:
            data = json.loads(text)
            items = data if isinstance(data, list) else data.get("stat") or data.get("stats") or []
            for it in items or []:
                name = str(it.get("name") or "")
                val = int(it.get("value") or 0)
                m = re.search(r"inbound>>>([^>]+)>>>traffic>>>(?:uplink|downlink)", name)
                if m and val:
                    tag = m.group(1)
                    result[tag] = result.get(tag, 0) + val
        except Exception:
            pass
    return result


_relay_open_ports = set()


def relay_sync_xray():
    global _relay_proc, _relay_open_ports
    with _relay_lock:
        with _lock:
            open_list = [r for r in relays.values() if r.get("open") and r.get("enabled")]
            now = time.time()
            changed = False
            for r in list(open_list):
                exp = int(r.get("expire_at") or 0)
                if exp > 0 and now > exp:
                    r["open"] = False
                    changed = True
                    continue
                vol_mb = int(r.get("volume_mb") or 0)
                used = int(r.get("used_bytes") or 0)
                if vol_mb > 0 and used >= vol_mb * 1024 * 1024:
                    r["open"] = False
                    changed = True
            if changed:
                save_relays()
            open_list = [r for r in relays.values() if r.get("open") and r.get("enabled")]

        xray = _find_xray()
        cfg_path = os.path.join(RELAY_XRAY_DIR, "config.json")
        new_ports = {int(r["port"]) for r in open_list if r.get("port")}

        to_close = _relay_open_ports - new_ports
        to_open = new_ports - _relay_open_ports
        if to_close:
            _windows_close_ports(to_close)
        if to_open:
            _windows_open_ports(to_open)
        _relay_open_ports = set(new_ports)

        if _relay_proc is not None:
            try:
                _relay_proc.terminate()
                _relay_proc.wait(timeout=4)
            except Exception:
                try:
                    _relay_proc.kill()
                except Exception:
                    pass
            _relay_proc = None

        if not open_list:
            return {"ok": True, "running": False, "count": 0, "ports": []}

        if not xray:
            return {"ok": False, "error": "xray binary not found. Put xray.exe next to ConfigHub."}

        built = _build_relay_xray_config(open_list)
        cfg, skipped = (built if isinstance(built, tuple) else (built, []))
        if not cfg:
            msg = "Could not build Xray config from upstream links."
            if skipped:
                msg += " Skipped: " + ", ".join(str(s) for s in skipped[:5])
            return {"ok": False, "error": msg}

        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)

        log_path = os.path.join(RELAY_XRAY_DIR, "xray.log")
        try:
            test = subprocess.run(
                [xray, "run", "-test", "-c", cfg_path],
                cwd=RELAY_XRAY_DIR,
                capture_output=True,
                timeout=8,
                creationflags=0x08000000 if os.name == "nt" else 0,
            )
            if test.returncode != 0:
                err = (test.stderr or test.stdout or b"").decode("utf-8", "replace").strip()
                return {"ok": False, "error": f"xray config invalid: {err[:400]}"}
        except Exception as e:
            return {"ok": False, "error": f"xray -test failed: {e}"}

        try:
            logf = open(log_path, "ab")
            kwargs = {"cwd": RELAY_XRAY_DIR, "stdout": logf, "stderr": logf}
            if os.name == "nt":
                kwargs["creationflags"] = 0x08000000
            _relay_proc = subprocess.Popen([xray, "run", "-c", cfg_path], **kwargs)
        except Exception as e:
            return {"ok": False, "error": f"Failed to start xray: {e}"}

        time.sleep(0.4)
        if _relay_proc.poll() is not None:
            try:
                with open(log_path, "rb") as f:
                    tail = f.read()[-500:].decode("utf-8", "replace")
            except Exception:
                tail = ""
            return {"ok": False, "error": f"xray exited immediately. {tail}"}

        return {
            "ok": True,
            "running": True,
            "count": len(cfg.get("inbounds") or []),
            "pid": _relay_proc.pid,
            "ports": sorted(new_ports),
            "skipped": skipped,
        }


def _relay_pool_for_token(tok):
    group = [r for r in relays.values() if r.get("token") == tok]
    if not group:
        return 0, 0, 0
    vols = [int(r.get("volume_mb") or 0) for r in group]
    vol = next((v for v in vols if v > 0), 0)
    used = sum(int(r.get("used_bytes") or 0) for r in group)
    speed = sum(int(r.get("speed_bps") or 0) for r in group)
    return vol, used, speed


def relay_loop():
    while True:
        time.sleep(2)
        try:
            if _relay_proc is not None and _relay_proc.poll() is None:
                stats = _relay_query_stats()
                now_ts = time.time()
                with _lock:
                    for r in relays.values():
                        tag = f"in-{r['id']}"
                        add = int((stats or {}).get(tag) or 0) if r.get("open") else 0
                        prev_ts = float(r.get("_speed_ts") or 0)
                        dt = max(0.5, now_ts - prev_ts) if prev_ts else 2.0
                        if add > 0:
                            r["used_bytes"] = int(r.get("used_bytes") or 0) + add
                            r["speed_bps"] = int(add / dt)
                        else:
                            if not r.get("open"):
                                r["speed_bps"] = 0
                            else:
                                r["speed_bps"] = int(int(r.get("speed_bps") or 0) * 0.25)
                        r["_speed_ts"] = now_ts
                    save_relays()

            with _lock:
                now = time.time()
                changed = False
                tok_changed = False
                toks = {r.get("token") for r in relays.values() if r.get("token")}
                full_tokens = set()
                for tok in toks:
                    vol_mb, used, _ = _relay_pool_for_token(tok)
                    if vol_mb > 0 and used >= vol_mb * 1024 * 1024:
                        full_tokens.add(tok)
                for r in relays.values():
                    if not r.get("open"):
                        continue
                    exp = int(r.get("expire_at") or 0)
                    if exp > 0 and now > exp:
                        r["open"] = False
                        r["speed_bps"] = 0
                        changed = True
                        continue
                    if r.get("token") in full_tokens:
                        r["open"] = False
                        r["speed_bps"] = 0
                        changed = True
                for tok, rec in list(tokens.items()):
                    exp_at = int(rec.get("expire_at") or 0)
                    if exp_at > 0 and now > exp_at and rec.get("enabled", True):
                        rec["enabled"] = False
                        tok_changed = True
                        for r in relays.values():
                            if r.get("token") == tok and r.get("open"):
                                r["open"] = False
                                r["speed_bps"] = 0
                                changed = True
                if changed:
                    save_relays()
                if tok_changed:
                    save_tokens()
            if changed:
                relay_sync_xray()
        except Exception as e:
            print("[relay]", e, flush=True)


public_app = Flask("public")
_RATE, _RATE_LOCK = {}, threading.Lock()

CLIENTS = [("Happ", r"happ"), ("V2Box", r"v2box"), ("v2rayNG", r"v2rayng"), ("v2rayN", r"v2rayn"), ("v2rayU", r"v2rayu"),
           ("Hiddify", r"hiddify"), ("Streisand", r"streisand"), ("Shadowrocket", r"shadowrocket"), ("Karing", r"karing"),
           ("NekoBox", r"nekobox|nekoray"), ("sing-box", r"sing-?box|sfa/|sfi/"), ("FlClash", r"flclash"),
           ("Clash Meta", r"clash[ .\-_]?meta|mihomo"), ("Clash", r"clash"), ("Stash", r"stash"), ("Loon", r"loon"),
           ("Surge", r"surge"), ("Quantumult", r"quantumult"), ("FoXray", r"foxray"), ("Exclave", r"exclave"),
           ("Browser", r"mozilla|chrome|safari|firefox"), ("curl", r"curl"), ("wget", r"wget"), ("python", r"python|requests|aiohttp")]


def detect_client(ua):
    ua = (ua or "").strip()
    if not ua:
        return "Unknown"
    low = ua.lower()
    for name, pat in CLIENTS:
        m = re.search(pat, low)
        if m:
            v = re.search(re.escape(m.group(0)) + r"[/ ]v?(\d+(?:\.\d+){0,3})", low)
            return name + (" " + v.group(1) if v and name != "Browser" else "")
    return "Unknown (" + re.sub(r"[^\w .\-/]", "", ua)[:24] + ")"


UPDATES_LOG = os.path.join(DATA_DIR, "updates.log")


class _HideSubAccess(logging.Filter):
    def filter(self, record):
        try:
            return "/sub/" not in record.getMessage()
        except Exception:
            return True


logging.getLogger("werkzeug").addFilter(_HideSubAccess())

UPDATE_EVENTS_FILE = os.path.join(DATA_DIR, "update_events.jsonl")
_EVENTS, _EVENTS_LOCK, _EVENTS_LOADED = [], threading.Lock(), [False]
EVENTS_MAX = 3000


def _load_events():
    if _EVENTS_LOADED[0]:
        return
    _EVENTS_LOADED[0] = True
    try:
        with open(UPDATE_EVENTS_FILE, encoding="utf-8") as f:
            for ln in f.readlines()[-EVENTS_MAX:]:
                try:
                    e = json.loads(ln)
                    if isinstance(e, dict):
                        _EVENTS.append(e)
                except ValueError:
                    pass
    except OSError:
        pass


def record_update(ev):
    with _EVENTS_LOCK:
        _load_events()
        _EVENTS.append(ev)
        del _EVENTS[:-EVENTS_MAX]
        try:
            if os.path.exists(UPDATE_EVENTS_FILE) and os.path.getsize(UPDATE_EVENTS_FILE) > 1024 * 1024:
                os.replace(UPDATE_EVENTS_FILE, UPDATE_EVENTS_FILE + ".1")
            with open(UPDATE_EVENTS_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(ev, ensure_ascii=False) + "\n")
        except OSError:
            pass


def log_update(line):
    try:
        if os.path.exists(UPDATES_LOG) and os.path.getsize(UPDATES_LOG) > 512 * 1024:
            os.replace(UPDATES_LOG, UPDATES_LOG + ".1")
        with open(UPDATES_LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


STATS_FILE = os.path.join(DATA_DIR, "stats.json")
_STATS, _STATS_LOCK = {"day": "", "users": [], "hits": 0, "apps": {}, "last": {"app": "", "ts": 0}}, threading.Lock()


def stats_hit(ip, token="", ua="", hdrs=None):
    import hashlib
    day = datetime.now().strftime("%Y%m%d")
    h = hashlib.sha256((ip + str(settings.get("auth_version", 1))).encode()).hexdigest()[:10]
    app_name = detect_client(ua)
    short = app_name.split(" ")[0] if not app_name.startswith("Unknown") else "Unknown"
    with _STATS_LOCK:
        if not _STATS["day"] and os.path.exists(STATS_FILE):
            try:
                with open(STATS_FILE, encoding="utf-8") as f:
                    old = json.load(f)
                if isinstance(old, dict) and old.get("day") == day:
                    _STATS.update(day=day, users=list(old.get("users", []))[:5000], hits=int(old.get("hits", 0)),
                                  apps=dict(old.get("apps", {})), last=dict(old.get("last", {"app": "", "ts": 0})))
            except (OSError, ValueError):
                pass
        if _STATS["day"] != day:
            _STATS.update(day=day, users=[], hits=0, apps={}, last={"app": "", "ts": 0})
        _STATS["hits"] += 1
        if h not in _STATS["users"] and len(_STATS["users"]) < 5000:
            _STATS["users"].append(h)
        _STATS["apps"][short] = _STATS["apps"].get(short, 0) + 1
        _STATS["last"] = {"app": app_name, "ts": int(time.time())}
        try:
            _atomic_write(STATS_FILE, _STATS)
        except OSError:
            pass
    hd = hdrs or {}
    dev = " ".join(x for x in (hd.get("X-Device-Os", ""), hd.get("X-Device-Model", "")) if x)
    title = (tokens.get(token) or {}).get("title", "") or token[:6]
    log_update(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] UPDATE  app={app_name}  sub={_clean(title, 40)}"
               + (f"  device={_clean(dev, 40)}" if dev else "") + f"  ip={ip}")
    record_update({"ts": int(time.time()), "token": token, "title": _clean(title, 60), "app": app_name,
                   "device": _clean(dev, 60), "ip": ip})


def ip_allowed_in(rules, ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for r in rules:
        try:
            if "/" in r:
                if addr in ipaddress.ip_network(r, strict=False):
                    return True
            elif addr == ipaddress.ip_address(r):
                return True
        except ValueError:
            continue
    return False


def ip_allowed(ip):
    rules = [x for x in re.split(r"[,\s;]+", settings.get("admin_allow_ips") or "") if x]
    if not rules:
        return True
    return ip_allowed_in(rules, ip)


@public_app.before_request
def admin_gate():
    if request.path.startswith("/sub/") or request.path.startswith("/temp/"):
        return None
    if not settings.get("admin_on_public", True) or not ip_allowed(request.remote_addr or ""):
        abort(404)


def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")
    return resp


public_app.after_request(security_headers)


def src(rec):
    return tokens.get(rec.get("link_to")) or rec


def local_info_items(rec):
    return [i for i in (rec.get("items") or []) if i.get("kind") == "info"]


def shared_config_items(rec):
    owner = src(rec)
    return [i for i in (owner.get("items") or []) if i.get("kind") != "info"]


def ordered_items(rec, include_deleted=True):
    configs = shared_config_items(rec)
    infos = local_info_items(rec)
    if not include_deleted:
        configs = [i for i in configs if not i.get("deleted")]
        infos = [i for i in infos if not i.get("deleted")]
    tops = [i for i in infos if (i.get("place") or "top") != "bottom"]
    bots = [i for i in infos if (i.get("place") or "top") == "bottom"]
    return tops + configs + bots


def items_for_sub(rec):
    return ordered_items(rec, include_deleted=False)


def items_for_view(rec):
    return ordered_items(rec, include_deleted=True)


def build_body(rec):
    links = [join_link(i["base"], i["name"]) for i in items_for_sub(rec)]
    return base64.b64encode("\n".join(links).encode("utf-8")).decode("ascii")


def b64h(s):
    return "base64:" + base64.b64encode(s.encode("utf-8")).decode("ascii")


@public_app.get("/sub/<token>")
def sub(token):
    ip = request.remote_addr or "unknown"
    now = time.monotonic()
    with _RATE_LOCK:
        item = _RATE.get(ip)
        if item is None or now - item[0] >= 60:
            item = [now, 0, now, 0]
            _RATE[ip] = item
        item[1] += 1
        if item[1] > int(settings["rate_limit_per_minute"]):
            abort(429)
        if now - item[2] >= 1:
            item[2], item[3] = now, 0
        item[3] += 1
        if item[3] > int(settings["rate_limit_burst"]):
            abort(429)
        if len(_RATE) > 10000:
            for k in [k for k, v in _RATE.items() if v[0] < now - 60][:5000]:
                _RATE.pop(k, None)
    resp = serve_token(token)
    if getattr(resp, "status_code", 0) == 200:
        stats_hit(ip, token, request.headers.get("User-Agent", ""), request.headers)
    return resp


@public_app.get("/temp/<token>")
def temp_relay_sub(token):
    ip = request.remote_addr or "unknown"
    now = time.monotonic()
    with _RATE_LOCK:
        item = _RATE.get(ip)
        if item is None or now - item[0] >= 60:
            item = [now, 0, now, 0]
            _RATE[ip] = item
        item[1] += 1
        if item[1] > int(settings["rate_limit_per_minute"]):
            abort(429)
    with _lock:
        rec = tokens.get(token)
        if not rec or not rec.get("enabled"):
            abort(404)
        if _sub_expired(rec):
            return Response("subscription expired", status=403, mimetype="text/plain")
        owner_key = rec["link_to"] if rec.get("link_to") in tokens else token
        links = []
        for r in relays.values():
            if r.get("token") not in (token, owner_key):
                continue
            if not r.get("open") or not r.get("enabled"):
                continue
            exp = int(r.get("expire_at") or 0)
            if exp > 0 and time.time() > exp:
                continue
            vol_mb = int(r.get("volume_mb") or 0)
            used = int(r.get("used_bytes") or 0)
            if vol_mb > 0 and used >= vol_mb * 1024 * 1024:
                continue
            links.append(_relay_client_link(r))
        if not links:
            return Response("no open relays", status=503, mimetype="text/plain")
        body = base64.b64encode("\n".join(links).encode("utf-8")).decode("ascii")
        title = rec.get("title") or "Relay"
        headers = {
            "profile-title": b64h(title),
            "profile-update-interval": "1",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        }
        pool_vol, pool_used, _ = _relay_pool_for_token(token)
        if not pool_vol and owner_key != token:
            pool_vol, pool_used, _ = _relay_pool_for_token(owner_key)
        exps = [int(r.get("expire_at") or 0) for r in relays.values()
                if r.get("token") in (token, owner_key) and r.get("open") and int(r.get("expire_at") or 0) > 0]
        expire = min(exps) if exps else int(rec.get("expire_at") or 0)
        headers["subscription-userinfo"] = (
            f"upload=0; download={int(pool_used)}; total={int(pool_vol) * 1024 * 1024}; expire={int(expire)}")
        announce = (rec.get("announce") or "").strip()
        support = (rec.get("support_url") or "").strip()
        if announce:
            headers["announce"] = b64h(announce)
        if support:
            headers["support-url"] = _hv(support)
    stats_hit(ip, token, request.headers.get("User-Agent", ""), request.headers)
    return Response(body, status=200, mimetype="text/plain", headers=headers)


def _hv(v):
    return _clean(v, 1000).encode("latin-1", "ignore").decode("latin-1")


def _ip_hash(ip):
    import hashlib
    return hashlib.sha256((str(ip) + str(settings.get("auth_version", 1))).encode()).hexdigest()[:10]


def _client_device_id(ua="", hdrs=None):
    hd = hdrs or {}
    low = {str(k).lower(): (v if isinstance(v, str) else str(v or "")) for k, v in (hd.items() if hasattr(hd, "items") else [])}
    os_name = (low.get("x-device-os") or "").strip()
    model = (low.get("x-device-model") or "").strip()
    if os_name or model:
        label = f"{os_name} {model}".strip()
        if label:
            return _clean(label, 80)
    u = (ua or "").strip()
    m = re.search(r"\((?:Linux;\s*)?(Android[^;)]+)(?:;\s*([^)]+))?\)", u, re.I)
    if m:
        label = " ".join(x.strip() for x in m.groups() if x).strip()
        if label:
            return _clean(label, 80)
    m = re.search(r"(iPhone|iPad)[^;/)]*", u, re.I)
    if m:
        return _clean(m.group(0).strip(), 80)
    app = detect_client(u)
    if app and not app.startswith("Unknown"):
        return _clean(app.split(" ")[0], 40)
    return "Unknown"


def _sub_expired(rec):
    exp_at = int(rec.get("expire_at") or 0)
    if exp_at > 0:
        return time.time() > exp_at
    days = int(rec.get("expire_days") or 0)
    if days > 0:
        created = int(rec.get("created") or 0)
        if created and time.time() > created + days * 86400:
            return True
    return False


def serve_token(token):
    with _lock:
        rec = tokens.get(token)
        if not rec or not rec["enabled"]:
            abort(404)
        if _sub_expired(rec):
            return Response("subscription expired", status=403, mimetype="text/plain")
        if rec.get("test_mode"):
            return Response(
                "NUH UH.",
                status=403, mimetype="text/plain"
            )
        owner_key = rec["link_to"] if rec.get("link_to") in tokens else token
        owner_rec = tokens.get(owner_key) or rec
        max_u = int(owner_rec.get("max_users") or 0)
        dev = _client_device_id(request.headers.get("User-Agent", ""), request.headers)
        users = list(owner_rec.get("users") or [])
        if max_u > 0:
            if dev not in users:
                if len(users) >= max_u:
                    return Response("users full / device limit reached", status=403, mimetype="text/plain")
                users.append(dev)
                owner_rec["users"] = users[: max(max_u * 3, max_u + 5)]
                if owner_key != token and token in tokens:
                    rec["users"] = users
                save_tokens()
        owner = src(rec)
        if not any(not i.get("deleted") and i.get("kind") != "info" for i in owner.get("items") or []):
            if not items_for_sub(rec):
                return Response("configs not ready yet", status=503, mimetype="text/plain")
        body = build_body(rec)
        pt = bool(rec.get("passthrough", True))
        raw_info = (owner.get("upstream_userinfo") if pt else "") or ""
        headers = {
            "profile-title": b64h(rec["title"] or "ConfigHub"),
            "profile-update-interval": str(rec["interval_hours"] or settings["update_interval_hours"]),
            "subscription-userinfo": _hv(userinfo_unlimited_total(raw_info)),
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
        }
        announce = (rec.get("announce") or "").strip()
        support = (rec.get("support_url") or "").strip()
        if announce:
            headers["announce"] = b64h(announce)
        if support:
            headers["support-url"] = _hv(support)
    return Response(body, status=200, mimetype="text/plain", headers=headers)


class ServerCtl:
    def __init__(self, app, host_fn, port_fn):
        self.app, self.host_fn, self.port_fn = app, host_fn, port_fn
        self.srv = self.thread = None
        self.error = ""

    @property
    def running(self):
        return self.srv is not None

    def start(self):
        if self.running:
            return
        try:
            self.srv = make_server(self.host_fn(), int(self.port_fn()), self.app, threaded=True)
        except OSError as e:
            self.srv, self.error = None, str(e)
            raise
        self.error = ""
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        if self.srv:
            self.srv.shutdown()
            self.srv.server_close()
            self.srv = None


public_ctl = ServerCtl(public_app, lambda: "0.0.0.0", lambda: settings["public_port"])


panel = Flask("panel", static_folder=None)
panel.after_request(security_headers)
api = Blueprint("api", __name__)


def body():
    d = request.get_json(force=True, silent=True)
    return d if isinstance(d, dict) else {}


def is_remote():
    return current_app.name == "public"


def session_ok():
    if not session.get("auth"):
        return False
    if session.get("auth_version") != settings.get("auth_version", 1):
        session.clear()
        return False
    sid = session.get("sid")
    if not sid or not touch_session(sid):
        session.clear()
        return False
    return True


@api.before_request
def guard():
    if is_remote():
        if not session_ok():
            return jsonify({"error": "Unauthorized"}), 401
    else:
        host = (request.host or "").split(":")[0]
        if host not in ("127.0.0.1", "localhost", "[::1]"):
            abort(403)
    if request.method != "GET" and request.headers.get("X-Panel") != "1":
        abort(403)


@api.after_request
def nocache(resp):
    resp.headers["Cache-Control"] = "no-store"
    return resp


@panel.get("/")
def index():
    return send_from_directory(UI_DIR, "index.html")


_FAILS = {}
_FAILS_LOCK = threading.Lock()
MAX_FAILS = 5
LOCK_SECONDS = 900


@public_app.get("/")
def public_root():
    resp = send_from_directory(UI_DIR, "index.html" if session_ok() else "login.html")
    resp.headers["Cache-Control"] = "no-store"
    return resp


@public_app.get("/login")
def login_page():
    return redirect("/")


@panel.get("/favicon.ico")
@public_app.get("/favicon.ico")
def favicon():
    return send_from_directory(UI_DIR, "favicon.ico", mimetype="image/x-icon", max_age=86400)


@public_app.post("/login")
def login_post():
    if request.headers.get("X-Panel") != "1":
        abort(403)
    ip = request.remote_addr or "unknown"
    now = time.time()
    with _FAILS_LOCK:
        count, until = _FAILS.get(ip, (0, 0))
        if until > now:
            return jsonify({"error": f"Too many attempts. Try again in {int((until - now) // 60) + 1} min"}), 429
    d = request.get_json(silent=True) or {}
    user_ok = secrets.compare_digest(str(d.get("user", "")).encode("utf-8"), settings["admin_user"].encode("utf-8"))
    pass_ok = check_password_hash(settings["admin_password_hash"], str(d.get("password", "")))
    if user_ok and pass_ok:
        with _FAILS_LOCK:
            _FAILS.pop(ip, None)
        session.clear()
        remember = bool(d.get("remember"))
        ua = request.headers.get("User-Agent", "")
        sid = create_session(remember, ip, ua)
        session.permanent = remember
        session["auth"] = True
        session["auth_version"] = settings.get("auth_version", 1)
        session["sid"] = sid
        return jsonify({"ok": True})
    with _FAILS_LOCK:
        count += 1
        _FAILS[ip] = (0, now + LOCK_SECONDS) if count >= MAX_FAILS else (count, 0)
        if len(_FAILS) > 5000:
            _FAILS.clear()
    time.sleep(1)
    return jsonify({"error": "Wrong username or password"}), 401


@public_app.post("/logout")
def logout():
    sid = session.get("sid")
    if sid:
        revoke_session(sid)
    session.clear()
    return jsonify({"ok": True})


def _load_adboard():
    try:
        with open(ADBOARD_FILE, encoding="utf-8") as f:
            raw = json.load(f)
        if isinstance(raw, dict) and isinstance(raw.get("board"), dict):
            return {str(k)[:14].upper(): max(0, int(v or 0)) for k, v in raw["board"].items() if k}
        if isinstance(raw, dict):
            return {str(k)[:14].upper(): max(0, int(v or 0)) for k, v in raw.items() if k and k != "board"}
    except Exception:
        pass
    return {}


def _save_adboard(board):
    _atomic_write(ADBOARD_FILE, {"board": board})


def _clean_adname(s):
    s = re.sub(r"[^\w\- ]", "", str(s or "")).strip().upper()[:14]
    return s or ""


@public_app.get("/api/adboard")
def api_adboard_get():
    with _adboard_lock:
        board = _load_adboard()
    top = sorted(board.items(), key=lambda kv: (-kv[1], kv[0]))
    return jsonify({
        "board": board,
        "top": [{"name": n, "score": s} for n, s in top[:10] if s > 0],
        "leader": {"name": top[0][0], "score": top[0][1]} if top and top[0][1] > 0 else None,
    })


@public_app.post("/api/adboard/score")
def api_adboard_score():
    d = request.get_json(silent=True) or {}
    name = _clean_adname(d.get("name"))
    if not name or len(name) < 2:
        return jsonify({"error": "bad name"}), 400
    delta = max(0, min(5, int(d.get("delta") or 1)))
    with _adboard_lock:
        board = _load_adboard()
        board[name] = int(board.get(name) or 0) + delta
        if len(board) > 200:
            keep = sorted(board.items(), key=lambda kv: -kv[1])[:150]
            board = {k: v for k, v in keep}
        _save_adboard(board)
        score = board[name]
        top = sorted(board.items(), key=lambda kv: (-kv[1], kv[0]))
    return jsonify({
        "ok": True,
        "name": name,
        "score": score,
        "leader": {"name": top[0][0], "score": top[0][1]} if top and top[0][1] > 0 else None,
    })


@public_app.get("/admin")
def admin_page():
    return redirect("/")


def err(msg, code=400):
    return jsonify({"error": msg}), code


def token_summary(t, r):
    owner = src(r)
    items = owner["items"]
    act = [i for i in items if not i["deleted"]]
    cfg = [i for i in act if i.get("kind") == "config"]
    hmode, hevery = effective_health(owner)
    mode = "linked" if r["link_to"] in tokens else "upstream" if r["upstream_url"] else "manual"
    max_u = int(owner.get("max_users") or 0)
    users_n = len(owner.get("users") or [])
    exp_at = int(r.get("expire_at") or 0)
    if exp_at <= 0 and int(r.get("expire_days") or 0) > 0:
        exp_at = int(r.get("created") or 0) + int(r.get("expire_days") or 0) * 86400
    return {"token": t, "enabled": r["enabled"], "title": r["title"], "note": r["note"],
            "mode": mode, "link_to": r["link_to"] if mode == "linked" else "",
            "alive": sum(1 for i in cfg if i.get("alive") is True), "dead": sum(1 for i in cfg if i.get("alive") is False),
            "auto_removed": sum(1 for i in items if i["deleted"] and i.get("auto_removed")),
            "health_eff": hmode, "health_every": hevery, "health_last": owner.get("health_last", 0),
            "health_note": owner.get("health_note", ""),
            "total": len(items), "active": len(act),
            "last_ok": src(r)["last_ok"], "last_status": src(r)["last_status"], "last_error": src(r)["last_error"],
            "link": f"{settings['public_url'].rstrip('/')}/sub/{t}",
            "max_users": max_u, "users_count": users_n,
            "users_list": list(owner.get("users") or []),
            "expire_at": exp_at, "expire_days": int(r.get("expire_days") or 0),
            "expired": _sub_expired(r),
            "test_mode": bool(r.get("test_mode"))}


def token_full(t, r):
    d = {k: v for k, v in r.items() if k != "items"}
    d.update(token_summary(t, r))
    d["items"] = items_for_view(r)
    for i in d["items"]:
        if "udp" not in i and i.get("base"):
            i["proto"], i["udp"] = sx.link_info(i["base"])
    return d


def visible_settings():
    return {k: v for k, v in settings.items() if k != "admin_password_hash"}


def server_state():
    return {"running": public_ctl.running, "port": settings["public_port"], "error": public_ctl.error}


@api.get("/api/logs")
def api_logs():
    tok = request.args.get("token", "")
    try:
        limit = max(1, min(int(request.args.get("limit", 500)), EVENTS_MAX))
    except ValueError:
        limit = 500
    with _EVENTS_LOCK:
        _load_events()
        ev = [e for e in _EVENTS if not tok or e.get("token") == tok]
    return jsonify({"events": ev[-limit:][::-1], "total": len(ev)})


@api.delete("/api/logs")
def api_logs_clear():
    tok = request.args.get("token", "")
    with _EVENTS_LOCK:
        _load_events()
        keep = [e for e in _EVENTS if tok and e.get("token") != tok]
        _EVENTS[:] = keep
        try:
            with open(UPDATE_EVENTS_FILE, "w", encoding="utf-8") as f:
                for e in keep:
                    f.write(json.dumps(e, ensure_ascii=False) + "\n")
        except OSError:
            pass
    return jsonify({"ok": True})


@api.get("/api/stats")
def api_stats():
    day = datetime.now().strftime("%Y%m%d")
    with _STATS_LOCK:
        today = _STATS["day"] == day
        users, hits = (len(_STATS["users"]), _STATS["hits"]) if today else (0, 0)
        apps = sorted(_STATS["apps"].items(), key=lambda kv: -kv[1])[:5] if today else []
        last = dict(_STATS["last"]) if today else {"app": "", "ts": 0}
    with _lock:
        ordered = sorted(tokens.items(), key=lambda kv: kv[1]["created"])
        first = ordered[0] if ordered else None
        used = total = 0
        title = ""
        if first:
            owner = src(first[1])
            title = first[1]["title"] or first[1]["note"] or "first sub"
            for k, v in re.findall(r"(upload|download|total)=(\d+)", owner.get("upstream_userinfo") or ""):
                if k == "total":
                    total = int(v)
                else:
                    used += int(v)
        alive = sum(1 for _, r in tokens.items() for i in src(r)["items"] if not i["deleted"] and i.get("alive") is True)
        dead = sum(1 for _, r in tokens.items() for i in src(r)["items"] if not i["deleted"] and i.get("alive") is False)
        return jsonify({"users_today": users, "hits_today": hits, "first_title": title, "first_used": used,
                        "first_total": total, "tokens": len(tokens), "alive": alive, "dead": dead,
                        "apps": apps, "last_app": last["app"], "last_ts": last["ts"]})


@api.get("/api/state")
def api_state():
    with _lock:
        return jsonify({"settings": visible_settings(), "server": server_state(), "remote": is_remote(),
                        "tokens": [token_summary(t, r) for t, r in
                                   sorted(tokens.items(), key=lambda kv: kv[1]["created"])]})


@api.get("/api/tokens/<t>")
def api_token(t):
    with _lock:
        if t not in tokens:
            return err("Not found", 404)
        return jsonify(token_full(t, tokens[t]))


EDITABLE = {"enabled": bool, "title": str, "note": str, "upstream_url": str, "hwid": str, "ua": str, "happ_version": str, "device_os": str, "os_version": str, "device_model": str,
            "interval_hours": int, "refresh_minutes": int, "announce": str, "support_url": str, "translate": bool,
            "health_mode": str, "health_interval": int, "passthrough": bool, "random_names": bool, "max_configs": int,
            "max_users": int, "expire_days": int, "expire_at": int, "test_mode": bool}


def apply_fields(rec, data):
    for k, typ in EDITABLE.items():
        if k in data:
            v = data[k]
            if typ is int:
                v = max(0, int(v or 0))
            elif typ is bool:
                v = bool(v)
            else:
                v = str(v or "").strip()
            rec[k] = v
    if rec.get("health_mode") not in ("inherit", "off", "monitor", "remove"):
        rec["health_mode"] = "inherit"
    if "upstream_url" in data and rec["upstream_url"]:
        url, links = resolve_input(rec["upstream_url"])
        if links:
            raise ValueError("That is a config link, not a subscription URL. Use 'Add config' to add it.")
        rec["upstream_url"] = url


def resolve_input(*texts):
    url, links = "", []
    for text in texts:
        if not (text or "").strip():
            continue
        c = sx.classify_input(text)
        kind = c["kind"]
        if kind == "url":
            if url and url != c["url"]:
                raise ValueError("Only one subscription URL per token. Use Bulk for several.")
            url = c["url"]
        elif kind == "links":
            links += c["links"]
        elif kind == "crypt":
            raise ValueError(sx.CRYPT_MESSAGE)
        else:
            raise ValueError("Could not understand the input. Paste a subscription URL (http/https or happ://add/...) "
                             "or config links (vless://, vmess://, trojan://, ss://, hysteria2:// ...).")
    return url, links


def gen_token():
    return secrets.token_urlsafe(32)


@api.post("/api/tokens")
def api_create():
    d = body()
    tok = (d.get("token") or "").strip() or gen_token()
    if not TOKEN_RE.fullmatch(tok):
        return err("Token must be 16-128 characters: A-Z a-z 0-9 _ -")
    try:
        url, links = resolve_input(d.get("upstream_url"), d.get("manual_links"))
    except ValueError as e:
        return err(str(e))
    d["upstream_url"] = url
    with _lock:
        if tok in tokens:
            return err("Token already exists")
        rec = new_token_record()
        try:
            apply_fields(rec, d)
        except ValueError as e:
            return err(str(e))
        for line in links:
            rec["items"].append(make_item(line))
        if not rec["upstream_url"] and not rec["items"]:
            return err("Provide an upstream URL or at least one config link")
        tokens[tok] = rec
        save_tokens()
    res = refresh_token(tok) if rec["upstream_url"] else {"ok": True}
    if links and not rec["upstream_url"]:
        kick_health(tok)
    return jsonify({"token": tok, "refresh": res})


@api.post("/api/tokens/bulk")
def api_bulk():
    d = body()
    default_title = str(d.get("title") or "").strip()
    created, jobs, cfg_lines = [], [], []
    for line in str(d.get("text") or "").splitlines():
        line = line.strip()
        if not line:
            continue
        whole = sx.classify_input(line)
        if whole["kind"] == "links":
            cfg_lines += whole["links"]
            continue
        text, _, title = line.partition("|")
        try:
            url, links = resolve_input(text)
        except ValueError as e:
            created.append({"line": line, "error": str(e)})
            continue
        if not url:
            created.append({"line": line, "error": "Not a subscription URL"})
            continue
        tok = gen_token()
        with _lock:
            tokens[tok] = new_token_record(upstream_url=url, title=title.strip() or default_title)
            save_tokens()
        jobs.append((line, tok))
    if jobs:
        with ThreadPoolExecutor(max_workers=6) as ex:
            for (line, tok), res in zip(jobs, ex.map(lambda j: refresh_token(j[1]), jobs)):
                created.append({"line": line, "token": tok, "ok": res["ok"], "error": res.get("error", ""),
                                "count": res.get("count", 0)})
    if cfg_lines:
        tok = gen_token()
        with _lock:
            rec = new_token_record(title=default_title or "Imported configs")
            rec["items"] = [make_item(l) for l in cfg_lines]
            tokens[tok] = rec
            save_tokens()
        kick_health(tok)
        created.append({"line": f"{len(cfg_lines)} config link(s)", "token": tok, "ok": True, "error": "",
                        "count": len(cfg_lines)})
    return jsonify({"created": created})


@api.patch("/api/tokens/<t>")
def api_patch(t):
    d = body()
    with _lock:
        rec = tokens.get(t)
        if not rec:
            return err("Not found", 404)
        url_before = rec["upstream_url"]
        was_rand = bool(rec.get("random_names"))
        try:
            apply_fields(rec, d)
        except ValueError as e:
            return err(str(e))
        owner = src(rec)
        if d.get("clear_users"):
            owner["users"] = []
            if owner is not rec:
                rec["users"] = []
        rm = d.get("remove_user")
        if rm:
            rm = str(rm).strip()
            users = [u for u in (owner.get("users") or []) if u != rm]
            owner["users"] = users
            if owner is not rec:
                rec["users"] = users
        if not rec["upstream_url"]:
            rec["items"] = [i for i in rec["items"] if i["source"] != "upstream"] if url_before else rec["items"]
            rec["last_status"] = ""
        renamed = 0
        if rec.get("random_names") and not was_rand:
            renamed = apply_random_names(rec)
        if settings.get("geoip"):
            apply_country_flags(rec)
        save_tokens()
    return jsonify({"ok": True, "renamed": renamed})


@api.post("/api/tokens/<t>/retoken")
def api_retoken(t):
    d = body()
    new = (d.get("new") or "").strip() or gen_token()
    if not TOKEN_RE.fullmatch(new):
        return err("Token must be 16-128 characters: A-Z a-z 0-9 _ -")
    with _lock:
        if t not in tokens:
            return err("Not found", 404)
        if new in tokens:
            return err("Token already exists")
        tokens[new] = tokens.pop(t)
        for c in tokens.values():
            if c["link_to"] == t:
                c["link_to"] = new
        save_tokens()
    return jsonify({"token": new})


def detach_children(t):
    owner = tokens.get(t)
    for c in tokens.values():
        if c["link_to"] == t:
            copy_settings(owner, c)


def copy_settings(owner, c):
    for k in ("upstream_url", "hwid", "ua", "happ_version", "device_os", "os_version", "device_model",
              "translate", "refresh_minutes", "upstream_title", "last_ok", "last_try", "last_status",
              "passthrough", "upstream_userinfo", "upstream_web", "upstream_support", "upstream_announce",
              "health_mode", "health_interval", "health_last", "health_note", "fail_count", "random_names"):
        c[k] = owner[k]
    c["items"] = [dict(i, id=uuid.uuid4().hex[:8]) for i in owner["items"]]
    c["link_to"] = ""


@api.delete("/api/tokens/<t>")
def api_delete(t):
    with _lock:
        if t not in tokens:
            return err("Not found", 404)
        detach_children(t)
        tokens.pop(t)
        save_tokens()
    return jsonify({"ok": True})


@api.post("/api/tokens/<t>/clone")
def api_clone(t):
    d = body()
    try:
        count = max(1, min(20, int(d.get("count") or 1)))
    except (TypeError, ValueError):
        return err("Invalid count")
    linked = d.get("mode", "linked") == "linked"
    with _lock:
        rec = tokens.get(t)
        if not rec:
            return err("Not found", 404)
        owner_key = rec["link_to"] if rec["link_to"] in tokens else t
        owner = tokens[owner_key]
        created = []
        for _ in range(count):
            nt = gen_token()
            c = new_token_record(title=rec["title"], note=rec["note"], announce=rec["announce"],
                                 support_url=rec["support_url"], interval_hours=rec["interval_hours"])
            if linked:
                c["link_to"] = owner_key
            else:
                copy_settings(owner, c)
            tokens[nt] = c
            created.append(nt)
        save_tokens()
    return jsonify({"tokens": created})


@api.post("/api/tokens/<t>/share")
def api_share(t):
    d = body()
    nt = str(d.get("token") or "").strip() or gen_token()
    if not TOKEN_RE.fullmatch(nt):
        return err("Token must be 16-128 characters: A-Z a-z 0-9 _ -")
    max_users = max(0, int(d.get("max_users") or 0))
    expire_days = max(0, int(d.get("expire_days") or 0))
    expire_at = int(time.time()) + expire_days * 86400 if expire_days > 0 else 0
    test_mode = bool(d.get("test_mode"))
    with _lock:
        rec = tokens.get(t)
        if not rec:
            return err("Not found", 404)
        if nt in tokens:
            return err("Token already exists")
        owner_key = rec["link_to"] if rec["link_to"] in tokens else t
        tokens[nt] = new_token_record(
            title=str(d.get("title") or rec["title"]).strip(),
            note=str(d.get("note") or "").strip(),
            announce="", support_url="",
            interval_hours=rec["interval_hours"], link_to=owner_key,
            max_users=max_users, expire_days=expire_days, expire_at=expire_at,
            test_mode=test_mode,
        )
        save_tokens()
    return jsonify({"token": nt})


@api.post("/api/tokens/<t>/unlink")
def api_unlink(t):
    with _lock:
        rec = tokens.get(t)
        if not rec or rec["link_to"] not in tokens:
            return err("Token is not linked", 400)
        copy_settings(tokens[rec["link_to"]], rec)
        save_tokens()
    return jsonify({"ok": True})


FIRST_NAMES = list(dict.fromkeys([
    "Falcon", "Harbor", "River", "Comet", "Meadow", "Tiger", "Summit", "Lagoon", "Breeze", "Willow", "Pixel",
    "Nova", "Canyon", "Otter", "Aurora", "Ember", "Orbit", "Cedar", "Dolphin", "Horizon", "Atlas", "Birch",
    "Cobalt", "Delta", "Echo", "Fjord", "Glacier", "Heron", "Iris", "Jasper", "Koala", "Lotus", "Maple",
    "Nimbus", "Onyx", "Pebble", "Quartz", "Raven", "Sierra", "Tundra", "Umbra", "Velvet", "Walnut", "Zephyr",
    "Amber", "Basil", "Cinder", "Dune", "Elm", "Flint", "Garnet", "Hazel", "Indigo", "Juniper", "Kestrel",
    "Lynx", "Mosaic", "Nectar", "Opal", "Prairie", "Quill", "Ridge", "Saffron", "Thistle", "Ursa", "Vortex",
    "Wren", "Yarrow", "Zenith", "Acorn", "Bramble", "Clover", "Drift", "Fable", "Gale", "Haven", "Isle", "Jade",
    "Kite", "Sparrow", "Alder", "Aspen", "Beech", "Cypress", "Fir", "Hickory", "Larch", "Linden", "Magnolia",
    "Oak", "Pine", "Poplar", "Rowan", "Sequoia", "Spruce", "Sycamore", "Teak", "Yew", "Almond", "Cherry",
    "Albatross", "Bluebird", "Condor", "Crane", "Dove", "Eagle", "Finch", "Gull", "Hawk", "Ibis", "Jay",
    "Kingfisher", "Lark", "Magpie", "Osprey", "Owl", "Pelican", "Plover", "Robin", "Swallow", "Swan", "Tern",
    "Thrush", "Wagtail", "Agate", "Beryl", "Citrine", "Coral", "Diamond", "Emerald", "Jet", "Lapis", "Moonstone",
    "Obsidian", "Pearl", "Peridot", "Ruby", "Sapphire", "Topaz", "Turquoise", "Zircon", "Antler", "Badger",
    "Bison", "Caribou", "Cheetah", "Coyote", "Dingo", "Elk", "Fox", "Gazelle", "Hare", "Ibex", "Jaguar", "Lemur",
    "Marten", "Moose", "Narwhal", "Ocelot", "Panda", "Puma", "Quokka", "Reindeer", "Seal", "Tapir", "Walrus",
    "Yak", "Zebra", "Andromeda", "Aries", "Capella", "Corvus", "Draco", "Eridanus", "Gemini", "Hydra", "Lyra",
    "Orion", "Pegasus", "Perseus", "Phoenix", "Polaris", "Pulsar", "Quasar", "Rigel", "Sirius", "Vega", "Altair",
    "Antares", "Arcturus", "Cygnus", "Bay", "Brook", "Cliff", "Cove", "Creek", "Dale", "Dell", "Estuary",
    "Field", "Glade", "Grove", "Gully", "Heath", "Hollow", "Inlet", "Knoll", "Lake", "Marsh", "Moor", "Pond",
    "Reef", "Shoal", "Spring", "Strait", "Thicket", "Valley", "Blizzard", "Cirrus", "Cloud", "Dawn", "Dusk",
    "Eclipse", "Frost", "Gust", "Halo", "Mist", "Monsoon", "Rain", "Sleet", "Squall", "Sunrise", "Thunder",
    "Twilight", "Almanac", "Anchor", "Arrow", "Beacon", "Bell", "Bridge", "Candle", "Compass", "Crown", "Dagger",
    "Feather", "Flame", "Harp", "Helm", "Kettle", "Lantern", "Lighthouse", "Mirror", "Needle", "Prism", "Quiver",
    "Ribbon", "Sail", "Scroll", "Shield", "Spire", "Torch", "Totem", "Tower", "Trumpet", "Wheel", "Windmill"
]))
USED_FILE = os.path.join(DATA_DIR, "used_names.json")


def load_used():
    try:
        with open(USED_FILE, encoding="utf-8") as f:
            return [str(x).lower() for x in json.load(f)]
    except Exception:
        return []


def random_name(taken):
    free = [n for n in FIRST_NAMES if n.lower() not in taken]
    if free:
        return secrets.choice(free)
    for _ in range(300):
        name = f"{secrets.choice(FIRST_NAMES)} {secrets.choice(FIRST_NAMES)}"
        if name.lower() not in taken:
            return name
    return f"{secrets.choice(FIRST_NAMES)} {uuid.uuid4().hex[:6]}"


def apply_random_names(rec, only_ids=None):
    items = src(rec)["items"]
    if only_ids is not None:
        pool = [i for i in items if i["id"] in only_ids and i.get("kind") == "config"]
    else:
        pool = [i for i in items if i.get("kind") == "config" and not i.get("deleted")]
    if not pool:
        return 0
    if settings.get("geoip"):
        geo_prefetch([i.get("host") for i in pool if i.get("host")])
    current = {strip_flags(i["name"]).lower() for tk in tokens.values() for i in tk["items"]}
    history = load_used()
    taken = current | set(history)
    if all(n.lower() in taken for n in FIRST_NAMES):
        taken, history = set(current), []
    count = 0
    for i in pool:
        base = random_name(taken)
        taken.add(base.lower())
        history.append(base.lower())
        code = country_for_item(i)
        if code:
            i["country"] = code
        if settings.get("geoip") and code:
            i["name"] = f"{flag(code)} {base}".strip()
        else:
            i["name"] = base
        count += 1
    _atomic_write(USED_FILE, history[-1500:])
    return count


@api.post("/api/tokens/<t>/items/bulk")
def api_items_bulk(t):
    d = body()
    action = d.get("action")
    ids = set(d.get("ids") or [])
    with _lock:
        rec = tokens.get(t)
        if not rec:
            return err("Not found", 404)
        items = src(rec)["items"]
        chosen = [i for i in items if i["id"] in ids]
        count = 0
        if action == "delete":
            for i in chosen:
                if i["source"] == "upstream":
                    i["deleted"] = True
                else:
                    items.remove(i)
                count += 1
        elif action == "restore":
            for i in chosen:
                if i["deleted"]:
                    i.update(deleted=False, auto_removed=False, fails=0, dead_since=0)
                    count += 1
        elif action == "remove_dead":
            for i in items:
                if (i.get("kind") == "config" and not i["deleted"] and i.get("alive") is False
                        and (not ids or i["id"] in ids)):
                    i.update(deleted=True, auto_removed=False)
                    count += 1
        elif action == "randname":
            count = apply_random_names(rec, only_ids=ids if ids else None)
        else:
            return err("Unknown action")
        save_tokens()
    return jsonify({"ok": True, "count": count})


@api.post("/api/tokens/<t>/refresh")
def api_refresh(t):
    return jsonify(refresh_token(t))


@api.post("/api/tokens/<t>/check")
def api_check(t):
    with _lock:
        rec = tokens.get(t)
        if not rec:
            return err("Not found", 404)
        has_up = bool(src(rec)["upstream_url"])
    out = {"upstream": refresh_token(t) if has_up else {"ok": None, "error": "Manual token"}}
    with _lock:
        rec = tokens.get(t)
        n = len([i for i in src(rec)["items"] if not i["deleted"]]) if rec else 0
        en = bool(rec and rec["enabled"])
    out["served"] = {"ok": en and n > 0, "count": n,
                     "error": "" if en and n else ("Token is disabled" if not en else "No active configs")}
    out["server_running"] = public_ctl.running
    return jsonify(out)


def _find(rec, iid):
    for i in src(rec).get("items") or []:
        if i.get("id") == iid:
            return i
    owner = src(rec)
    if owner is not rec:
        for i in rec.get("items") or []:
            if i.get("id") == iid:
                return i
    return None


def _item_list_holding(rec, it):
    owner = src(rec)
    if it in (rec.get("items") or []):
        return rec["items"]
    if it in (owner.get("items") or []):
        return owner["items"]
    return owner["items"]


@api.post("/api/tokens/<t>/items")
def api_item_add(t):
    d = body()
    kind = d.get("kind", "config")
    name = str(d.get("name") or "").strip()
    with _lock:
        rec = tokens.get(t)
        if not rec:
            return err("Not found", 404)
        if kind == "info":
            if not name:
                return err("Enter the text for the info config")
            it = make_item(INFO_LINK, name=name, kind="info")
            it["source"] = "custom"
            place = "bottom" if str(d.get("position") or "top").lower() == "bottom" else "top"
            it["place"] = place
            target = rec["items"]
            if place == "top":
                target[0:0] = [it]
            else:
                target.append(it)
        else:
            c = sx.classify_input(str(d.get("link") or ""))
            if c["kind"] == "url":
                return err("That is a subscription URL. Create a token from it with 'New from URL'.")
            if c["kind"] == "crypt":
                return err(sx.CRYPT_MESSAGE)
            if c["kind"] != "links":
                return err("No valid config link found")
            single = len(c["links"]) == 1
            added = [make_item(l, name=name if (name and single) else None) for l in c["links"]]
            target = src(rec)["items"]
            if d.get("position", "bottom") == "top":
                target[0:0] = added
            else:
                target.extend(added)
        save_tokens()
    if kind != "info":
        kick_health(t)
    return jsonify({"ok": True, "added": 1 if kind == "info" else len(added)})


@api.patch("/api/tokens/<t>/items/<iid>")
def api_item_patch(t, iid):
    d = body()
    with _lock:
        rec = tokens.get(t)
        it = _find(rec, iid) if rec else None
        if not it:
            return err("Not found", 404)
        if "name" in d:
            nm = str(d["name"]).strip()
            if not nm:
                return err("Name cannot be empty")
            it["name"] = nm
        if d.get("reset"):
            it["name"] = it.get("orig_name", it["name"])
        if "deleted" in d:
            it["deleted"] = bool(d["deleted"])
            it["auto_removed"] = False
            if not it["deleted"]:
                it["fails"] = it["dead_since"] = 0
        save_tokens()
    return jsonify({"ok": True})


@api.delete("/api/tokens/<t>/items/<iid>")
def api_item_delete(t, iid):
    with _lock:
        rec = tokens.get(t)
        it = _find(rec, iid) if rec else None
        if not it:
            return err("Not found", 404)
        if it["source"] == "upstream":
            it["deleted"] = True
        else:
            lst = _item_list_holding(rec, it)
            if it in lst:
                lst.remove(it)
        save_tokens()
    return jsonify({"ok": True})


@api.post("/api/tokens/<t>/items/<iid>/move")
def api_item_move(t, iid):
    mv = body().get("to")
    with _lock:
        rec = tokens.get(t)
        it = _find(rec, iid) if rec else None
        if not it:
            return err("Not found", 404)
        if it.get("kind") == "info":
            if mv == "bottom" or mv == "down":
                it["place"] = "bottom"
            elif mv == "top" or mv == "up":
                it["place"] = "top"
            elif isinstance(mv, int) or (isinstance(mv, str) and str(mv).lstrip("-").isdigit()):
                it["place"] = "top" if int(mv) <= 0 else "bottom"
            lst = _item_list_holding(rec, it)
            if it in lst:
                lst.remove(it)
            if it.get("place") == "bottom":
                lst.append(it)
            else:
                lst.insert(0, it)
            save_tokens()
            return jsonify({"ok": True})
        lst = _item_list_holding(rec, it)
        i = lst.index(it)
        lst.pop(i)
        if isinstance(mv, int) or (isinstance(mv, str) and str(mv).lstrip("-").isdigit()):
            idx = int(mv)
            lst.insert(max(0, min(len(lst), idx)), it)
        elif mv == "top":
            lst.insert(0, it)
        elif mv == "bottom":
            lst.append(it)
        else:
            lst.insert(max(0, min(len(lst), i + (-1 if mv == "up" else 1))), it)
        save_tokens()
    return jsonify({"ok": True})


@api.post("/api/tokens/<t>/ping")
def api_ping(t):
    if t not in tokens:
        return err("Not found", 404)
    res = run_health(t, account=False, ids=set(body().get("ids") or []))
    if not res["ok"]:
        return err(res["error"], 409)
    return jsonify(res["results"])


@api.post("/api/tokens/<t>/health")
def api_health(t):
    if t not in tokens:
        return err("Not found", 404)
    d = body()
    res = run_health(t, account=True, remove=bool(d.get("remove", True)), ids=set(d.get("ids") or []), immediate=True)
    if not res["ok"]:
        return err(res["error"], 409)
    res.pop("results", None)
    return jsonify(res)


def clean_setting(key, default, v):
    if isinstance(default, bool):
        return v if isinstance(v, bool) else str(v).strip().lower() in ("1", "true", "yes", "on")
    if isinstance(default, int):
        n = int(v)
        lo, hi = LIMITS.get(key, (0, 10 ** 9))
        if not lo <= n <= hi:
            raise ValueError(f"{key} must be between {lo} and {hi}")
        return n
    return str(v if v is not None else "").strip()


def _fmt_speed(bps):
    bps = int(bps or 0)
    if bps <= 0:
        return "—"
    if bps >= 1024 * 1024:
        return f"{round(bps/1024/1024, 2)} MB/s"
    if bps >= 1024:
        return f"{round(bps/1024, 1)} KB/s"
    return f"{bps} B/s"


def _relay_view(r, pool_vol=None, pool_used=None, pool_speed=None):
    d = {k: v for k, v in r.items() if k not in ("users", "_speed_ts")}
    d["users_count"] = len(r.get("users") or [])
    d["client_link"] = _relay_client_link(r) if r.get("uuid") and r.get("port") else ""
    d["expired"] = bool(int(r.get("expire_at") or 0) and time.time() > int(r.get("expire_at") or 0))
    own_used = int(r.get("used_bytes") or 0)
    bps = int(r.get("speed_bps") or 0)
    vol_mb = int(pool_vol if pool_vol is not None else (r.get("volume_mb") or 0))
    used = int(pool_used if pool_used is not None else own_used)
    d["used_mb"] = round(used / (1024 * 1024), 2)
    d["own_used_mb"] = round(own_used / (1024 * 1024), 2)
    d["volume_mb"] = vol_mb
    d["volume_full"] = bool(vol_mb > 0 and used >= vol_mb * 1024 * 1024)
    d["speed_bps"] = bps
    d["speed_kbps"] = round(bps / 1024, 1)
    d["speed_text"] = _fmt_speed(bps)
    d["pool_speed_text"] = _fmt_speed(pool_speed if pool_speed is not None else bps)
    return d


@api.get("/api/relays")
def api_relays_list():
    tok = request.args.get("token", "").strip()
    with _lock:
        items = []
        pools = {}
        for r in relays.values():
            t = r.get("token") or ""
            if t not in pools:
                pools[t] = _relay_pool_for_token(t)
        for r in relays.values():
            if tok and r.get("token") != tok:
                continue
            pv, pu, ps = pools.get(r.get("token") or "", (0, 0, 0))
            items.append(_relay_view(r, pool_vol=pv, pool_used=pu, pool_speed=ps))
        items.sort(key=lambda x: (x.get("port") or 0, x.get("created") or 0))
        xray = _find_xray()
        running = _relay_proc is not None and _relay_proc.poll() is None
        base = (settings.get("public_url") or "").rstrip("/")
        temp_url = f"{base}/temp/{tok}" if tok and base else ""
        pool_vol, pool_used, pool_speed = _relay_pool_for_token(tok) if tok else (0, 0, 0)
        return jsonify({
            "relays": items,
            "xray_found": bool(xray),
            "xray_path": xray or "",
            "running": running,
            "public_ip": _relay_public_ip(),
            "port_start": int(settings.get("relay_port_start") or 20000),
            "pool_volume_mb": pool_vol,
            "pool_used_mb": round(pool_used / (1024 * 1024), 2),
            "pool_speed_text": _fmt_speed(pool_speed),
            "pool_full": bool(pool_vol > 0 and pool_used >= pool_vol * 1024 * 1024),
            "temp_url": temp_url,
        })


@api.post("/api/relays")
def api_relays_create():
    d = body()
    tok = str(d.get("token") or "").strip()
    item_ids = d.get("item_ids") or []
    if isinstance(item_ids, str):
        item_ids = [x.strip() for x in item_ids.split(",") if x.strip()]
    ports = d.get("ports") or []
    if isinstance(ports, str):
        ports = [int(x) for x in ports.replace(",", " ").split() if x.strip().isdigit()]
    auto_ports = bool(d.get("auto_ports", True))
    expire_days = max(0, int(d.get("expire_days") or 0))
    max_users = max(0, int(d.get("max_users") or 0))
    volume_mb = max(0, int(d.get("volume_mb") or 0))
    if not tok or tok not in tokens:
        return err("Token not found", 404)
    with _lock:
        owner = src(tokens[tok])
        items = {i["id"]: i for i in owner.get("items") or [] if i.get("kind") == "config" and not i.get("deleted")}
        if not item_ids:
            item_ids = list(items.keys())
        chosen = []
        for iid in item_ids:
            it = items.get(iid)
            if it:
                chosen.append(it)
        if not chosen:
            return err("No configs selected")
        used_ports = {int(r["port"]) for r in relays.values() if r.get("port")}
        start = int(settings.get("relay_port_start") or 20000)
        created = []
        for idx, it in enumerate(chosen):
            if auto_ports or idx >= len(ports):
                port = start
                while port in used_ports or port in (80, 443):
                    port += 1
                used_ports.add(port)
            else:
                port = int(ports[idx])
                if port in (80, 443):
                    return err("Ports 80 and 443 are not allowed")
                if port in used_ports:
                    return err(f"Port {port} already used by another relay")
                used_ports.add(port)
            exp_at = int(time.time()) + expire_days * 86400 if expire_days > 0 else 0
            rec = new_relay_record(
                token=tok,
                item_id=it["id"],
                name=it.get("name") or it.get("orig_name") or f"relay-{port}",
                port=port,
                expire_at=exp_at,
                max_users=max_users,
                volume_mb=volume_mb,
                base=it.get("base") or "",
                host=it.get("host") or "",
                proto=it.get("proto") or "",
                open=True,
                enabled=True,
            )
            relays[rec["id"]] = rec
            created.append(rec["id"])
        if volume_mb > 0:
            for x in relays.values():
                if x.get("token") == tok:
                    x["volume_mb"] = volume_mb
        pv, pu, ps = _relay_pool_for_token(tok)
        created = [_relay_view(relays[i], pool_vol=pv, pool_used=pu, pool_speed=ps) for i in created if i in relays]
        save_relays()
    try:
        relay_sync_xray()
    except Exception:
        pass
    return jsonify({"ok": True, "created": created})


@api.post("/api/relays/open")
def api_relays_open():
    d = body()
    ids = d.get("ids") or []
    tok = str(d.get("token") or "").strip()
    with _lock:
        targets = []
        for rid, r in relays.items():
            if ids and rid not in ids:
                continue
            if tok and r.get("token") != tok:
                continue
            if not ids and not tok:
                continue
            if int(r.get("expire_at") or 0) and time.time() > int(r.get("expire_at") or 0):
                continue
            pv, pu, _ = _relay_pool_for_token(r.get("token") or "")
            if pv > 0 and pu >= pv * 1024 * 1024:
                continue
            r["open"] = True
            targets.append(rid)
        if not targets and (ids or tok):
            return err("No matching relays to open (expired or volume full?)")
        save_relays()
    res = relay_sync_xray()
    if not res.get("ok"):
        with _lock:
            for rid in targets:
                if rid in relays:
                    relays[rid]["open"] = False
            save_relays()
        return err(res.get("error") or "Failed to start Xray", 500)
    return jsonify(res)


@api.post("/api/relays/close")
def api_relays_close():
    d = body()
    ids = d.get("ids") or []
    tok = str(d.get("token") or "").strip()
    close_all = bool(d.get("all"))
    with _lock:
        for rid, r in relays.items():
            if close_all or (ids and rid in ids) or (tok and r.get("token") == tok):
                r["open"] = False
        save_relays()
    res = relay_sync_xray()
    return jsonify(res if res.get("ok") else {"ok": True, "running": False, "note": res.get("error")})


@api.patch("/api/relays/<rid>")
def api_relays_patch(rid):
    d = body()
    with _lock:
        r = relays.get(rid)
        if not r:
            return err("Not found", 404)
        tok = r.get("token")
        if "volume_mb" in d:
            vol = max(0, int(d.get("volume_mb") or 0))
            for x in relays.values():
                if x.get("token") == tok:
                    x["volume_mb"] = vol
        if "expire_days" in d:
            days = max(0, int(d.get("expire_days") or 0))
            r["expire_days"] = days
            r["expire_at"] = int(time.time()) + days * 86400 if days > 0 else 0
        if d.get("reset_used"):
            for x in relays.values():
                if x.get("token") == tok:
                    x["used_bytes"] = 0
                    x["speed_bps"] = 0
        save_relays()
        pv, pu, ps = _relay_pool_for_token(tok)
        view = _relay_view(r, pool_vol=pv, pool_used=pu, pool_speed=ps)
    return jsonify({"ok": True, "relay": view, "pool_volume_mb": pv, "pool_used_mb": round(pu/(1024*1024), 2)})


@api.delete("/api/relays/<rid>")
def api_relays_delete(rid):
    with _lock:
        if rid not in relays:
            return err("Not found", 404)
        was_open = relays[rid].get("open")
        del relays[rid]
        save_relays()
    if was_open:
        relay_sync_xray()
    return jsonify({"ok": True})


@api.post("/api/relays/sync")
def api_relays_sync():
    res = relay_sync_xray()
    return jsonify(res)


@api.put("/api/settings")
def api_settings():
    d = body()
    with _lock:
        new = dict(settings)
        for k, default in DEFAULT_SETTINGS.items():
            if k in d and k not in LOCKED_KEYS:
                try:
                    new[k] = clean_setting(k, default, d[k])
                except (TypeError, ValueError) as e:
                    return err(str(e) if "between" in str(e) else f"Invalid value for {k}")
        new["public_url"] = new["public_url"].rstrip("/")
        if new["public_port"] == new["panel_port"]:
            return err("Public port and panel port must be different")
        rules = [x for x in re.split(r"[,\s;]+", new["admin_allow_ips"]) if x]
        for r in rules:
            try:
                ipaddress.ip_network(r, strict=False)
            except ValueError:
                return err(f"Invalid IP / CIDR in the allow list: {r}")
        new["admin_allow_ips"] = ", ".join(rules)
        if is_remote():
            for k in ("public_port", "panel_port", "admin_on_public"):
                if new[k] != settings[k]:
                    return err("Ports and 'admin on public port' can only be changed from the local panel (127.0.0.1)", 403)
            if rules and not ip_allowed_in(rules, request.remote_addr or ""):
                return err("Your own IP is not in the allow list - you would lock yourself out", 400)
        settings.update(new)
        save_settings()
    return jsonify({"ok": True, "settings": visible_settings()})


@api.get("/api/sessions")
def api_sessions_list():
    now = time.time()
    cur = session.get("sid")
    out = []
    with _lock:
        dead = []
        for sid, rec in list(active_sessions.items()):
            if _session_expired(rec, now) or rec.get("auth_version") != int(settings.get("auth_version") or 1):
                dead.append(sid)
                continue
            expires = rec.get("expires")
            if rec.get("remember") and expires:
                remaining = max(0, float(expires) - now)
            elif not rec.get("remember"):
                last = float(rec.get("last_seen") or rec.get("created") or now)
                remaining = max(0, SESSION_IDLE_HOURS * 3600 - (now - last))
            else:
                remaining = None
            out.append({
                "id": sid,
                "current": sid == cur,
                "user": rec.get("user") or settings.get("admin_user"),
                "device": rec.get("device") or _parse_ua(rec.get("ua")),
                "ip": rec.get("ip") or "",
                "remember": bool(rec.get("remember")),
                "created": int(rec.get("created") or 0),
                "last_seen": int(rec.get("last_seen") or 0),
                "expires": int(expires) if expires else None,
                "remaining_sec": int(remaining) if remaining is not None else None,
            })
        if dead:
            for sid in dead:
                active_sessions.pop(sid, None)
            save_sessions()
    out.sort(key=lambda x: (not x["current"], -x["last_seen"]))
    return jsonify({"sessions": out})


@api.delete("/api/sessions/<sid>")
def api_sessions_delete(sid):
    cur = session.get("sid")
    if not revoke_session(sid):
        return err("Session not found", 404)
    if sid == cur:
        session.clear()
        return jsonify({"ok": True, "self": True})
    return jsonify({"ok": True, "self": False})


@api.post("/api/sessions/revoke-others")
def api_sessions_revoke_others():
    keep = session.get("sid")
    n = revoke_other_sessions(keep)
    return jsonify({"ok": True, "count": n})


@api.post("/api/password")
def api_password():
    d = body()
    user = str(d.get("user") or "").strip()
    new = str(d.get("new") or "")
    if not check_password_hash(settings["admin_password_hash"], str(d.get("current") or "")):
        return err("Current password is wrong", 403)
    if not user or len(user) > 64:
        return err("Invalid username")
    if new and len(new) < MIN_PASSWORD:
        return err(f"Password must be at least {MIN_PASSWORD} characters")
    with _lock:
        changed = False
        if user != settings["admin_user"]:
            settings["admin_user"] = user
            changed = True
        if new:
            settings["admin_password_hash"] = generate_password_hash(new)
            changed = True
        if changed:
            settings["auth_version"] = int(settings.get("auth_version") or 1) + 1
            session["auth_version"] = settings["auth_version"]
            keep = session.get("sid")
            if keep and keep in active_sessions:
                active_sessions[keep]["auth_version"] = settings["auth_version"]
                active_sessions[keep]["user"] = settings["admin_user"]
            revoke_other_sessions(keep)
        save_settings()
    return jsonify({"ok": True})


@api.post("/api/server/<action>")
def api_server(action):
    if is_remote() and action == "stop":
        return err("The server cannot be stopped from a remote session", 403)
    try:
        if action == "start":
            public_ctl.start()
        elif action == "stop":
            public_ctl.stop()
        elif action == "restart":
            public_ctl.stop()
            public_ctl.start()
        else:
            return err("Unknown action")
    except (OSError, OverflowError) as e:
        return err(f"Server failed to start: {e}")
    return jsonify(server_state())


@api.post("/api/firewall/<action>")
def api_firewall(action):
    if is_remote():
        return err("Only available from the local panel", 403)
    if platform.system() != "Windows":
        return err("Windows only")
    rule = f"ConfigHub_{settings['public_port']}"
    subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule}"],
                   capture_output=True, creationflags=0x08000000)
    if action == "open":
        r = subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule}", "dir=in",
                            "action=allow", "protocol=TCP", f"localport={settings['public_port']}"],
                           capture_output=True, creationflags=0x08000000)
        if r.returncode != 0:
            return err("Could not change the firewall rule. Run as administrator.")
    return jsonify({"ok": True})


public_app.register_blueprint(api)
panel.register_blueprint(api)


def _relay_shutdown():
    global _relay_proc, _relay_open_ports
    try:
        if _relay_proc is not None:
            try:
                _relay_proc.terminate()
                _relay_proc.wait(timeout=3)
            except Exception:
                try:
                    _relay_proc.kill()
                except Exception:
                    pass
            _relay_proc = None
        if _relay_open_ports:
            _windows_close_ports(_relay_open_ports)
            _relay_open_ports = set()
        else:
            _windows_close_all_relay_rules()
    except Exception:
        pass


def main():
    load_all()
    atexit.register(_relay_shutdown)
    threading.Thread(target=refresher, daemon=True).start()
    threading.Thread(target=health_loop, daemon=True).start()
    threading.Thread(target=relay_loop, daemon=True).start()
    if settings["auto_start_public"]:
        try:
            public_ctl.start()
        except (OSError, OverflowError) as e:
            print(f"public server failed on port {settings['public_port']}: {e}", flush=True)
    port = int(settings["panel_port"])
    url = f"http://127.0.0.1:{port}"
    print(f"\n  ConfigHub panel: {url}\n", flush=True)
    make_server("127.0.0.1", port, panel, threaded=True).serve_forever()


if __name__ == "__main__":
    main()
