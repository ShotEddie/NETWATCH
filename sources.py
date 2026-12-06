import base64
import binascii
import json
import re
from urllib.parse import parse_qs, quote, unquote, urlsplit

PROXY_SCHEMES = ("vless", "vmess", "trojan", "ss", "ssr", "hysteria", "hysteria2", "hy2", "tuic",
                 "wireguard", "wg", "socks", "socks4", "socks5", "anytls")
UDP_SCHEMES = {"hysteria", "hysteria2", "hy2", "tuic", "wireguard", "wg"}
UDP_TRANSPORTS = {"kcp", "mkcp", "quic"}
LINK_RE = re.compile(r"^(?:" + "|".join(PROXY_SCHEMES) + r")://", re.I)
CRYPT_RE = re.compile(r"^happ://crypt", re.I)
XRAY_PROTOS = ("vless", "vmess", "trojan", "shadowsocks")

CRYPT_MESSAGE = ("Encrypted Happ links (happ://crypt...) are deliberately unreadable and cannot be used here. "
                 "Use the plain subscription URL (http/https) from your provider, or paste the config links directly.")


class SourceError(ValueError):
    pass


_B64_RE = re.compile(r"^[A-Za-z0-9+/_=-]+$")


def b64decode_loose(s):
    s = "".join((s or "").split())
    if not s or not _B64_RE.match(s):
        return None
    s = s.replace("-", "+").replace("_", "/").rstrip("=")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s)
    except (binascii.Error, ValueError):
        return None


def is_link(s):
    return bool(LINK_RE.match((s or "").strip()))


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _q(q):
    return "&".join(f"{k}={quote(str(v), safe='')}" for k, v in q.items() if v not in ("", None))


def _h(addr):
    addr = str(addr)
    return f"[{addr}]" if ":" in addr and not addr.startswith("[") else addr


_HP_RE = re.compile(r"^(\[[^\]]+\]|[^:/?#]+)(?::(\d+))?")


def _hostport(text):
    m = _HP_RE.match(text.rsplit("@", 1)[-1])
    if not m:
        return "", None
    return m.group(1).strip("[]"), (int(m.group(2)) if m.group(2) else None)


def _vmess_json(link):
    data = b64decode_loose(link[8:].split("#", 1)[0])
    if data is None:
        raise ValueError("bad vmess")
    return json.loads(data.decode("utf-8"))


def _ss_legacy(base):
    body = base[5:].split("?", 1)[0]
    if "@" in body:
        return None
    data = b64decode_loose(unquote(body))
    return data.decode("utf-8", "replace") if data else None


def _ssr_parse(link):
    data = b64decode_loose(link[6:].split("#", 1)[0])
    if not data:
        raise ValueError("bad ssr")
    main, _, qs = data.decode("utf-8", "replace").partition("/?")
    parts = main.rsplit(":", 5)
    host, port = parts[0].strip("[]"), _int(parts[1])
    rem = b64decode_loose((parse_qs(qs).get("remarks") or [""])[0])
    return host, port, (rem.decode("utf-8", "replace") if rem else "")


def parse_link(link):
    link = link.strip()
    low = link.lower()
    if low.startswith("vmess://"):
        try:
            d = _vmess_json(link)
            core = {k: v for k, v in d.items() if k != "ps"}
            return (link.split("#", 1)[0], str(d.get("ps", "")), "vmess://" + json.dumps(core, sort_keys=True),
                    str(d.get("add", "")), _int(d.get("port")))
        except Exception:
            pass
    if low.startswith("ssr://"):
        try:
            host, port, name = _ssr_parse(link)
            base = link.split("#", 1)[0]
            return base, name, base, host, port
        except Exception:
            pass
    base, _, frag = link.partition("#")
    host, port = "", None
    if low.startswith("ss://") and "@" not in base.split("?", 1)[0][5:]:
        legacy = _ss_legacy(base)
        if legacy:
            host, port = _hostport(legacy)
    else:
        try:
            host, port = _hostport(urlsplit(base).netloc)
        except ValueError:
            pass
    return base, unquote(frag), base, host, port


def join_link(base, name):
    low = base.lower()
    if low.startswith("vmess://"):
        try:
            d = _vmess_json(base)
            d["ps"] = name
            return "vmess://" + base64.b64encode(json.dumps(d, ensure_ascii=False).encode()).decode()
        except Exception:
            return base
    if low.startswith("ssr://"):
        return base
    return f"{base}#{quote(name)}"


def link_info(base):
    proto = base.split("://", 1)[0].lower()
    udp = proto in UDP_SCHEMES
    if not udp:
        try:
            if proto == "vmess":
                udp = str(_vmess_json(base).get("net", "")).lower() in UDP_TRANSPORTS
            elif proto in ("vless", "trojan"):
                udp = (parse_qs(urlsplit(base).query).get("type") or [""])[0].lower() in UDP_TRANSPORTS
        except Exception:
            pass
    return proto, udp


def _xray_stream_q(ss, default_sec="none"):
    ss = ss or {}
    net = ss.get("network") or "tcp"
    sec = ss.get("security") or default_sec
    q = {"security": sec}
    if sec == "reality":
        rs = ss.get("realitySettings") or {}
        q.update(sni=rs.get("serverName", ""), fp=rs.get("fingerprint", "chrome"),
                 pbk=rs.get("publicKey", ""), sid=rs.get("shortId", ""))
        if rs.get("spiderX"):
            q["spx"] = rs["spiderX"]
    elif sec == "tls":
        ts = ss.get("tlsSettings") or {}
        q.update(sni=ts.get("serverName", ""), fp=ts.get("fingerprint", "chrome"))
        if ts.get("alpn"):
            q["alpn"] = ",".join(ts["alpn"])
        if ts.get("allowInsecure"):
            q["allowInsecure"] = "1"
    q["type"] = net
    if net == "tcp":
        q["headerType"] = "none"
    elif net in ("xhttp", "splithttp"):
        xs = ss.get("xhttpSettings") or ss.get("splithttpSettings") or {}
        q["type"] = "xhttp"
        q.update(host=xs.get("host", ""), path=xs.get("path", "/"), mode=xs.get("mode", "auto"))
        if xs.get("extra"):
            q["extra"] = json.dumps(xs["extra"], separators=(",", ":"))
    elif net == "httpupgrade":
        hs = ss.get("httpupgradeSettings") or {}
        q.update(host=hs.get("host", ""), path=hs.get("path", "/"))
    elif net == "ws":
        ws = ss.get("wsSettings") or {}
        q.update(path=ws.get("path", "/"), host=(ws.get("headers") or {}).get("Host", "") or ws.get("host", ""))
    elif net == "grpc":
        gs = ss.get("grpcSettings") or {}
        q["serviceName"] = gs.get("serviceName", "")
        if gs.get("multiMode"):
            q["mode"] = "multi"
    elif net in ("kcp", "mkcp"):
        ks = ss.get("kcpSettings") or {}
        q["type"] = "kcp"
        q.update(headerType=(ks.get("header") or {}).get("type", "none"), seed=ks.get("seed", ""))
    elif net in ("h2", "http"):
        hs = ss.get("httpSettings") or {}
        h = hs.get("host") or []
        q.update(host=",".join(h) if isinstance(h, list) else h, path=hs.get("path", "/"))
    return q


def _vmess_link(name, add, port, uid, aid, scy, net, tls, sni, alpn, fp, host, path, htype="none"):
    d = {"v": "2", "ps": name, "add": str(add), "port": str(port), "id": uid, "aid": str(aid or 0),
         "scy": scy or "auto", "net": net, "type": htype, "host": host, "path": path,
         "tls": "tls" if tls else "", "sni": sni, "alpn": alpn, "fp": fp}
    return "vmess://" + base64.b64encode(json.dumps(d, ensure_ascii=False).encode()).decode()


def _ss_link(method, password, host, port, name):
    cred = base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
    return f"ss://{cred}@{_h(host)}:{port}#{quote(name)}"


def outbound_to_link(ob, name):
    try:
        proto = ob.get("protocol")
        ss = ob.get("streamSettings") or {}
        st = ob.get("settings") or {}
        if proto == "vless":
            v = st["vnext"][0]
            u = v["users"][0]
            q = {"encryption": u.get("encryption") or "none"}
            if u.get("flow"):
                q["flow"] = u["flow"]
            q.update(_xray_stream_q(ss))
            return f"vless://{u['id']}@{_h(v['address'])}:{v['port']}?{_q(q)}#{quote(name)}"
        if proto == "vmess":
            v = st["vnext"][0]
            u = v["users"][0]
            q = _xray_stream_q(ss)
            return _vmess_link(name, v["address"], v["port"], u["id"], u.get("alterId", 0), u.get("security", "auto"),
                               q.get("type", "tcp"), q["security"] == "tls", q.get("sni", ""), q.get("alpn", ""),
                               q.get("fp", ""), q.get("host", ""), q.get("path") or q.get("serviceName", ""),
                               q.get("headerType", "none"))
        if proto == "trojan":
            sv = st["servers"][0]
            q = _xray_stream_q(ss, default_sec="tls")
            return f"trojan://{quote(str(sv['password']), safe='')}@{_h(sv['address'])}:{sv['port']}?{_q(q)}#{quote(name)}"
        if proto == "shadowsocks":
            sv = st["servers"][0]
            return _ss_link(sv["method"], sv["password"], sv["address"], sv["port"], name)
    except (KeyError, IndexError, TypeError, AttributeError):
        return None
    return None


def xray_configs_to_links(configs):
    entries = []
    for i, cfg in enumerate(configs):
        if not isinstance(cfg, dict):
            continue
        allobs = [ob for ob in cfg.get("outbounds", []) if isinstance(ob, dict) and ob.get("protocol") in XRAY_PROTOS]
        obs = [ob for ob in allobs if str(ob.get("tag", "")).startswith("proxy")] or allobs[:1]
        if not obs:
            continue
        name = unquote(str(cfg.get("remarks") or obs[0].get("tag") or ""))
        if '"' in name:
            name = name.split('"', 1)[0]
        entries.append((i, len(obs), name, obs))
    seen, claimed = set(), {}
    for i, _n, name, obs in sorted(entries, key=lambda e: (e[1], e[0])):
        mine = []
        for ob in obs:
            link = outbound_to_link(ob, "x")
            if not link:
                continue
            key = parse_link(link)[2]
            if key in seen:
                continue
            seen.add(key)
            mine.append(ob)
        if mine:
            claimed[i] = (name, mine)
    out = []
    for i in sorted(claimed):
        name, mine = claimed[i]
        for j, ob in enumerate(mine, 1):
            link = outbound_to_link(ob, name if len(mine) == 1 else f"{name} {j}")
            if link:
                out.append(link)
    return out


SB_TYPES = ("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic")


def _sb_stream_q(ob):
    tls = ob.get("tls") or {}
    q = {}
    utls = (tls.get("utls") or {}).get("fingerprint", "")
    if tls.get("enabled"):
        rl = tls.get("reality") or {}
        if rl.get("enabled"):
            q.update(security="reality", sni=tls.get("server_name", ""), fp=utls or "chrome",
                     pbk=rl.get("public_key", ""), sid=rl.get("short_id", ""))
        else:
            q.update(security="tls", sni=tls.get("server_name", ""), fp=utls)
            if tls.get("alpn"):
                q["alpn"] = ",".join(tls["alpn"])
            if tls.get("insecure"):
                q["allowInsecure"] = "1"
    else:
        q["security"] = "none"
    tr = ob.get("transport") or {}
    t = tr.get("type") or "tcp"
    q["type"] = t
    host = (tr.get("headers") or {}).get("Host", "") or tr.get("host", "")
    if isinstance(host, list):
        host = ",".join(host)
    if t in ("ws", "httpupgrade", "http"):
        q.update(path=tr.get("path", "/"), host=host)
    elif t == "grpc":
        q["serviceName"] = tr.get("service_name", "")
    elif t == "tcp":
        q["headerType"] = "none"
    return q


def singbox_to_link(ob):
    t = ob.get("type")
    if t not in SB_TYPES:
        return None
    host, port, name = ob.get("server"), ob.get("server_port"), str(ob.get("tag", ""))
    if not host or not port:
        return None
    if t == "vless":
        q = {"encryption": "none", "flow": ob.get("flow", "")}
        q.update(_sb_stream_q(ob))
        return f"vless://{ob.get('uuid', '')}@{_h(host)}:{port}?{_q(q)}#{quote(name)}"
    if t == "vmess":
        q = _sb_stream_q(ob)
        return _vmess_link(name, host, port, ob.get("uuid", ""), ob.get("alter_id", 0), ob.get("security", "auto"),
                           q.get("type", "tcp"), q.get("security") == "tls", q.get("sni", ""), q.get("alpn", ""),
                           q.get("fp", ""), q.get("host", ""), q.get("path") or q.get("serviceName", ""))
    if t == "trojan":
        q = _sb_stream_q(ob)
        return f"trojan://{quote(str(ob.get('password', '')), safe='')}@{_h(host)}:{port}?{_q(q)}#{quote(name)}"
    if t == "shadowsocks":
        return _ss_link(ob.get("method", ""), ob.get("password", ""), host, port, name)
    tls = ob.get("tls") or {}
    if t == "hysteria2":
        q = {"sni": tls.get("server_name", ""), "insecure": "1" if tls.get("insecure") else "",
             "alpn": ",".join(tls.get("alpn") or [])}
        ob_ = ob.get("obfs") or {}
        if ob_.get("type"):
            q.update(obfs=ob_["type"], **{"obfs-password": ob_.get("password", "")})
        return f"hysteria2://{quote(str(ob.get('password', '')), safe='')}@{_h(host)}:{port}?{_q(q)}#{quote(name)}"
    if t == "tuic":
        q = {"congestion_control": ob.get("congestion_control", ""), "udp_relay_mode": ob.get("udp_relay_mode", ""),
             "sni": tls.get("server_name", ""), "alpn": ",".join(tls.get("alpn") or []),
             "allow_insecure": "1" if tls.get("insecure") else ""}
        return (f"tuic://{ob.get('uuid', '')}:{quote(str(ob.get('password', '')), safe='')}"
                f"@{_h(host)}:{port}?{_q(q)}#{quote(name)}")
    return None


def _clash_stream_q(p, force_tls=None):
    q = {}
    tls = p.get("tls") if force_tls is None else force_tls
    ro = p.get("reality-opts") or {}
    sni = p.get("servername") or p.get("sni") or ""
    fp = p.get("client-fingerprint", "")
    if ro:
        q.update(security="reality", sni=sni, fp=fp or "chrome", pbk=ro.get("public-key", ""), sid=ro.get("short-id", ""))
    elif tls:
        q.update(security="tls", sni=sni, fp=fp)
        if p.get("alpn"):
            q["alpn"] = ",".join(p["alpn"]) if isinstance(p["alpn"], list) else str(p["alpn"])
        if p.get("skip-cert-verify"):
            q["allowInsecure"] = "1"
    else:
        q["security"] = "none"
    net = p.get("network") or "tcp"
    q["type"] = net
    if net == "ws":
        wo = p.get("ws-opts") or {}
        q.update(path=wo.get("path", "/"), host=(wo.get("headers") or {}).get("Host", ""))
    elif net == "grpc":
        q["serviceName"] = (p.get("grpc-opts") or {}).get("grpc-service-name", "")
    elif net in ("h2", "http"):
        ho = p.get("h2-opts") or p.get("http-opts") or {}
        h = ho.get("host") or []
        pth = ho.get("path", "/")
        q.update(host=",".join(h) if isinstance(h, list) else h, path=pth[0] if isinstance(pth, list) else pth)
    elif net == "tcp":
        q["headerType"] = "none"
    return q


def clash_to_link(p):
    if not isinstance(p, dict):
        return None
    t, name = str(p.get("type", "")).lower(), str(p.get("name", ""))
    host, port = p.get("server"), p.get("port")
    if not host or not port:
        return None
    if t == "vless":
        q = {"encryption": p.get("encryption") or "none", "flow": p.get("flow", "")}
        q.update(_clash_stream_q(p))
        return f"vless://{p.get('uuid', '')}@{_h(host)}:{port}?{_q(q)}#{quote(name)}"
    if t == "vmess":
        q = _clash_stream_q(p)
        return _vmess_link(name, host, port, p.get("uuid", ""), p.get("alterId", 0), p.get("cipher", "auto"),
                           q.get("type", "tcp"), q.get("security") == "tls", q.get("sni", ""), q.get("alpn", ""),
                           q.get("fp", ""), q.get("host", ""), q.get("path") or q.get("serviceName", ""))
    if t == "trojan":
        q = _clash_stream_q(p, force_tls=True)
        return f"trojan://{quote(str(p.get('password', '')), safe='')}@{_h(host)}:{port}?{_q(q)}#{quote(name)}"
    if t in ("ss", "shadowsocks"):
        if p.get("plugin"):
            return None
        return _ss_link(p.get("cipher", ""), p.get("password", ""), host, port, name)
    if t in ("hysteria2", "hy2"):
        q = {"sni": p.get("sni", ""), "insecure": "1" if p.get("skip-cert-verify") else "",
             "obfs": p.get("obfs", ""), "obfs-password": p.get("obfs-password", "")}
        return f"hysteria2://{quote(str(p.get('password', '')), safe='')}@{_h(host)}:{port}?{_q(q)}#{quote(name)}"
    if t == "tuic":
        q = {"congestion_control": p.get("congestion-controller", ""), "udp_relay_mode": p.get("udp-relay-mode", ""),
             "sni": p.get("sni", ""), "allow_insecure": "1" if p.get("skip-cert-verify") else "",
             "alpn": ",".join(p.get("alpn") or []) if isinstance(p.get("alpn"), list) else ""}
        return f"tuic://{p.get('uuid', '')}:{quote(str(p.get('password', '')), safe='')}@{_h(host)}:{port}?{_q(q)}#{quote(name)}"
    if t in ("socks5", "socks"):
        cred = ""
        if p.get("username"):
            cred = f"{quote(str(p['username']), safe='')}:{quote(str(p.get('password', '')), safe='')}@"
        return f"socks5://{cred}{_h(host)}:{port}#{quote(name)}"
    return None


def clash_text_to_links(text):
    try:
        import yaml
    except ImportError:
        raise SourceError("Clash/YAML subscriptions need PyYAML. Run: python -m pip install pyyaml")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise SourceError(f"Invalid YAML: {str(e)[:120]}")
    proxies = (data or {}).get("proxies") if isinstance(data, dict) else None
    links = [l for l in (clash_to_link(p) for p in (proxies or [])) if l]
    if not links:
        raise SourceError("No supported servers found in the Clash config")
    return links


def json_data_to_links(data):
    if isinstance(data, dict):
        if isinstance(data.get("proxies"), list):
            return [l for l in (clash_to_link(p) for p in data["proxies"]) if l]
        obs = data.get("outbounds")
        if isinstance(obs, list) and any(isinstance(o, dict) and "protocol" in o for o in obs):
            return xray_configs_to_links([data])
        if isinstance(obs, list):
            return [l for l in (singbox_to_link(o) for o in obs if isinstance(o, dict)) if l]
        return []
    if isinstance(data, list):
        if data and all(isinstance(x, str) for x in data):
            return [x.strip() for x in data if is_link(x)]
        dicts = [x for x in data if isinstance(x, dict)]
        if any("outbounds" in x for x in dicts):
            return xray_configs_to_links(dicts)
        if any("server_port" in x for x in dicts):
            return [l for l in (singbox_to_link(x) for x in dicts) if l]
        if any("server" in x for x in dicts):
            return [l for l in (clash_to_link(x) for x in dicts) if l]
    return []


def _lines_to_links(text):
    out = []
    for line in text.splitlines():
        line = line.strip().strip("\"',")
        if is_link(line):
            out.append(line)
    return out


def content_to_links(raw):
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    text = text.lstrip("﻿").strip()
    if not text:
        raise SourceError("Upstream returned an empty response")
    if text[:200].lower().startswith(("<!doctype", "<html")):
        raise SourceError("Upstream returned a web page, not a subscription "
                          "(wrong URL, blocked, or it needs an HWID / User-Agent)")
    if text[0] in "[{":
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if data is not None:
            links = json_data_to_links(data)
            if links:
                return links
            raise SourceError("No supported servers found in the JSON response")
    if re.search(r"(?m)^proxies\s*:", text):
        return clash_text_to_links(text)
    links = _lines_to_links(text)
    if links:
        return links
    data = b64decode_loose(text)
    if data:
        inner = data.decode("utf-8", "replace").strip()
        links = _lines_to_links(inner)
        if links:
            return links
        if inner[:1] in "[{" or re.search(r"(?m)^proxies\s*:", inner):
            return content_to_links(inner)
    raise SourceError("Upstream returned no supported configs")


_META_KEYS = ("profile-title", "subscription-userinfo", "profile-update-interval", "support-url",
              "profile-web-page-url", "announce")
_META_RE = re.compile(r"(?im)^\s*#\s*(" + "|".join(_META_KEYS) + r")\s*:\s*(.+?)\s*$")


def inline_meta(raw):
    text = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    found = dict((k.lower(), v) for k, v in _META_RE.findall(text))
    if not found:
        data = b64decode_loose(text)
        if data:
            found = dict((k.lower(), v) for k, v in _META_RE.findall(data.decode("utf-8", "replace")))
    return found


def extract_sub_url(s):
    s = (s or "").strip().strip("\"'")
    if re.match(r"(?i)^https?://", s):
        return s
    m = re.match(r"(?i)^([a-z][a-z0-9+.-]*)://(.*)$", s, re.S)
    if not m:
        return None
    scheme, rest = m.group(1).lower(), m.group(2)
    if scheme in PROXY_SCHEMES:
        return None
    if scheme == "sub":
        data = b64decode_loose(unquote(rest.split("#", 1)[0]))
        inner = data.decode("utf-8", "replace").strip() if data else ""
        return inner if re.match(r"(?i)^https?://", inner) else None
    q = parse_qs(urlsplit(s).query)
    for key in ("url", "sub", "link", "config"):
        for v in q.get(key, []):
            if re.match(r"(?i)^https?://", v):
                return v
    m2 = re.search(r"(?i)(?:^|/)(https?(?::|%3A)(?://|%2F%2F).+)$", rest)
    if m2:
        u = m2.group(1)
        if re.match(r"(?i)^https?%3A", u):
            u = unquote(u)
        return u.split("#", 1)[0] if re.match(r"(?i)^https?://[^#]*#", u) else u
    return None


def classify_input(text):
    t = (text or "").strip()
    if not t:
        return {"kind": "empty"}
    lines = [l.strip() for l in t.splitlines() if l.strip()]
    links = [l.strip("\"',") for l in lines if is_link(l.strip("\"',"))]
    if links:
        return {"kind": "links", "links": links}
    if len(lines) == 1:
        one = lines[0].strip("\"'")
        if CRYPT_RE.match(one):
            return {"kind": "crypt"}
        url = extract_sub_url(one)
        if url:
            return {"kind": "url", "url": url}
        data = b64decode_loose(one)
        if data:
            inner = data.decode("utf-8", "replace").strip()
            if re.match(r"(?i)^https?://\S+$", inner):
                return {"kind": "url", "url": inner}
            ls = _lines_to_links(inner)
            if ls:
                return {"kind": "links", "links": ls}
    if t[0] in "[{" or re.search(r"(?m)^proxies\s*:", t):
        try:
            return {"kind": "links", "links": content_to_links(t)}
        except SourceError:
            pass
    return {"kind": "unknown"}
