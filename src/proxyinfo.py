# -*- coding: utf-8 -*-
"""系统代理检测与控制：注册表 / WinHTTP / 环境变量 + 连通性探测。

检测逻辑只读；开启/关闭系统代理仅在用户点击开关时通过 set_enabled() 写入，
并仅修改当前用户的 WinINET 代理开关（ProxyEnable），不改动代理地址。
"""
import json
import os
import re
import socket
import subprocess
import time
import urllib.error
import urllib.request

try:
    import winreg
except ImportError:                       # 非 Windows 平台
    winreg = None

IE_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
ENV_NAMES = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
             "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy")
IP_APIS = ("https://myip.ipip.net/json", "https://ipinfo.io/json",
           "https://api.ipify.org?format=json")
WEB_PROBE = "https://www.baidu.com"
NO_WINDOW = 0x08000000 if os.name == "nt" else 0


def _read_registry():
    out = {}
    if winreg is None:
        return out
    key = None
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, IE_KEY)
        for name in ("ProxyEnable", "ProxyServer", "ProxyOverride",
                     "AutoConfigURL", "AutoDetect"):
            try:
                out[name] = winreg.QueryValueEx(key, name)[0]
            except OSError:
                pass
    except OSError:
        pass
    finally:
        if key is not None:
            try:
                winreg.CloseKey(key)
            except Exception:
                pass
    return out


def _decode(raw):
    for enc in ("gbk", "utf-8", "mbcs", "latin-1"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", "replace")


def _read_winhttp():
    """netsh winhttp show proxy：返回「直接访问」或代理服务器串。"""
    try:
        r = subprocess.run(["netsh", "winhttp", "show", "proxy"],
                           capture_output=True, creationflags=NO_WINDOW, timeout=8)
        text = _decode(r.stdout or b"")
    except Exception as e:
        return "读取失败：" + _brief(e)
    low = text.lower()
    if "direct access" in low or "直接访问" in text or "没有代理服务器" in text:
        return "直接访问"
    m = re.search(r"(?:Proxy Server\(s\)|代理服务器)\s*[:：]\s*(.+)", text)
    if m:
        return m.group(1).strip()
    return "未识别"


def parse_server(raw):
    """把 ProxyServer 拆成协议 -> 地址；单值形式记为 all。"""
    if not raw:
        return {}
    raw = str(raw).strip()
    if "=" in raw:
        parts = {}
        for seg in raw.split(";"):
            if "=" in seg:
                k, v = seg.split("=", 1)
                if v.strip():
                    parts[k.strip().lower()] = v.strip()
        return parts
    return {"all": raw}


def _host_port(addr):
    """从 host:port / scheme://[user@]host:port 中取出 (host, port)。"""
    a = str(addr or "").strip()
    if "=" in a:                       # http=1.2.3.4:80;https=... 形式
        parts = parse_server(a)
        a = parts.get("https") or parts.get("http") or parts.get("all") or ""
    a = re.sub(r"^[a-z0-9+.-]+://", "", a, flags=re.I)
    a = a.split("/")[0]
    if "@" in a:
        a = a.rsplit("@", 1)[1]
    if a.startswith("["):                 # IPv6 字面量
        m = re.match(r"\[(.+)\](?::(\d+))?", a)
        if m:
            return m.group(1), int(m.group(2) or 80)
    if ":" in a:
        h, p = a.rsplit(":", 1)
        return h, (int(p) if p.isdigit() else 80)
    return a, 80


def _proxy_url(addr):
    a = str(addr or "").strip()
    if "://" in a:
        return a
    return "http://" + a


def _brief(exc):
    s = str(exc or "").strip().replace("\n", " ")
    return s[:90] if s else exc.__class__.__name__


def _probe(url, proxy, timeout):
    """返回 (status, body, error)。proxy=None 表示强制直连。"""
    handlers = [urllib.request.ProxyHandler(
        {} if proxy is None else {"http": proxy, "https": proxy})]
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": "NetMonitor/1.5"})
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, r.read(4096).decode("utf-8", "replace"), ""
    except urllib.error.HTTPError as e:
        return e.code, "", "HTTP %s" % e.code
    except Exception as e:
        return 0, "", _brief(e)


def _extract_ip(body):
    try:
        d = json.loads(body)
        for k in ("ip", "query", "origin"):
            if d.get(k):
                return str(d[k]).split(",")[0].strip()
    except Exception:
        pass
    m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", body or "")
    return m.group(0) if m else ""


def _get_ip(proxy, timeout, budget=None):
    """依次尝试多个出口 IP 服务，返回 (ip, error)。budget 限制总耗时（秒）。"""
    deadline = time.time() + (budget if budget else timeout * len(IP_APIS))
    err = ""
    for url in IP_APIS:
        remain = deadline - time.time()
        if remain <= 0.3:
            break
        status, body, e = _probe(url, proxy, min(remain, timeout))
        ip = _extract_ip(body)
        if ip:
            return ip, ""
        err = e or err
    return "", err


def candidates(settings):
    """列出所有配置来源里的代理地址（去重），供端口可达性检查。"""
    out = []
    parts = settings.get("parts") or {}
    addr = parts.get("https") or parts.get("http") or parts.get("all") or ""
    if addr:
        label = "系统代理" if settings.get("enabled") else "系统代理（未启用·保留）"
        out.append({"label": label, "addr": addr})
    if settings.get("env_proxy"):
        out.append({"label": "环境变量", "addr": settings["env_proxy"]})
    wh = str(settings.get("winhttp") or "")
    if wh and "直接访问" not in wh and not wh.startswith(("读取失败", "未识别")):
        first = wh.split(";")[0]
        if "=" in first:
            first = first.split("=", 1)[1]
        if first.strip():
            out.append({"label": "WinHTTP", "addr": first.strip()})

    seen, res = set(), []
    for c in out:
        h, p = _host_port(c["addr"])
        key = (h.lower(), p)
        if h and key not in seen:
            seen.add(key)
            res.append(c)
    return res


def read_settings(with_winhttp=True):
    """汇总当前代理配置。字段见下方 settings 字典。"""
    reg = _read_registry()
    env = {n: os.environ[n] for n in ENV_NAMES if os.environ.get(n)}
    server = str(reg.get("ProxyServer") or "").strip()
    pac = str(reg.get("AutoConfigURL") or "").strip()
    override = str(reg.get("ProxyOverride") or "").strip()
    enabled = bool(reg.get("ProxyEnable"))
    auto_detect = bool(reg.get("AutoDetect"))
    parts = parse_server(server)

    env_proxy = ""
    for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
                 "ALL_PROXY", "all_proxy"):
        if env.get(name):
            env_proxy = env[name]
            env["_source"] = name
            break

    # 生效代理：系统手动代理优先，其次环境变量（仅对读取环境变量的程序生效）
    effective, source = "", "无"
    if enabled and parts:
        effective = (parts.get("https") or parts.get("http") or
                     parts.get("all") or "")
        source = "系统代理"
    elif env_proxy:
        effective, source = env_proxy, "环境变量"
    elif pac or auto_detect:
        source = "自动配置（无法直连探测）"

    if enabled and parts:
        mode, kind = "手动代理 · 已启用", "manual"
    elif pac:
        mode, kind = "自动配置脚本 (PAC)", "pac"
    elif auto_detect:
        mode, kind = "自动检测设置 (WPAD)", "auto"
    elif env_proxy:
        mode, kind = "仅环境变量代理", "env"
    else:
        mode, kind = "未启用系统代理", "off"

    winhttp = _read_winhttp() if with_winhttp else ""
    return {"enabled": enabled, "server": server, "parts": parts,
            "override": override, "pac": pac, "auto_detect": auto_detect,
            "winhttp": winhttp, "env": env, "env_proxy": env_proxy,
            "effective": effective, "effective_source": source,
            "mode": mode, "kind": kind}


def signature(s):
    """轻量定时刷新用的变化指纹。"""
    return "|".join(str(s.get(k, "")) for k in
                    ("enabled", "server", "override", "pac", "auto_detect",
                     "winhttp", "env_proxy", "effective", "effective_source"))


def _tcp(addr, timeout):
    host, port = _host_port(addr)
    if not host:
        return False, 0.0, "地址为空"
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, (time.perf_counter() - t0) * 1000, ""
    except Exception as e:
        return False, 0.0, _brief(e)


def check(settings, timeout=2.0):
    """探测代理端口、代理出网与出口 IP，并对比直连。耗时最长约 10 秒。"""
    addr = settings.get("effective") or ""
    res = {"target": addr, "source": settings.get("effective_source") or "无",
           "tcp_ok": False, "tcp_ms": 0.0, "tcp_err": "",
           "web_ok": False, "web_err": "",
           "proxy_ip": "", "proxy_ip_err": "",
           "direct_ip": "", "direct_err": "",
           "others": [],
           "checked_at": time.strftime("%H:%M:%S"),
           "level": "err", "note": ""}

    # 其他来源里配过但未生效的代理：只测端口是否还活着（快）
    main_key = _host_port(addr) if addr else None
    for c in candidates(settings):
        h, p = _host_port(c["addr"])
        if main_key and (h.lower(), p) == (main_key[0].lower(), main_key[1]):
            continue
        ok, ms, err = _tcp(c["addr"], min(timeout, 1.2))
        res["others"].append({"label": c["label"], "addr": c["addr"],
                              "ok": ok, "ms": ms, "err": err})

    if not addr:
        res["direct_ip"], res["direct_err"] = _get_ip(None, min(timeout, 2.0))
        ok = bool(res["direct_ip"])
        res["level"] = "ok" if ok else "warn"
        res["note"] = ("当前未检测到生效代理；直连出网正常" if ok else
                       "当前未检测到生效代理；直连也无法访问检测服务")
        return res

    res["tcp_ok"], res["tcp_ms"], res["tcp_err"] = _tcp(addr, timeout)

    url = _proxy_url(addr)
    status, body, err = _probe(WEB_PROBE, url, timeout)
    res["web_ok"] = 200 <= status < 400
    res["web_err"] = err

    res["proxy_ip"], res["proxy_ip_err"] = _get_ip(url, min(timeout, 1.8), budget=3.0)
    res["direct_ip"], res["direct_err"] = _get_ip(None, min(timeout, 1.8), budget=2.5)

    if res["tcp_ok"] and res["web_ok"]:
        res["level"] = "ok"
        res["note"] = "代理可用 · 端口 %d ms · 出网正常" % round(res["tcp_ms"])
    elif res["tcp_ok"]:
        res["level"] = "warn"
        res["note"] = "代理端口可达，但出网探测失败（%s）" % (res["web_err"] or "未知原因")
    else:
        res["level"] = "err"
        res["note"] = "代理地址不可达（服务未启动或端口错误）"
    return res


# ---------- 系统代理开关（用户点击开关时才写） ----------
INTERNET_OPTION_SETTINGS_CHANGED = 39
INTERNET_OPTION_REFRESH = 37


def _notify_proxy_change():
    """通知 WinINET / IE 代理设置已变更，让开关立即生效（无需重开程序）。"""
    if os.name != "nt":
        return
    try:
        import ctypes
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
        wininet.InternetSetOptionW(0, INTERNET_OPTION_REFRESH, 0, 0)
    except Exception:
        pass


def set_enabled(enabled):
    """开启/关闭当前用户的 WinINET 系统代理（HKCU ProxyEnable）并通知系统刷新。

    只改代理开关，不改代理地址 / 绕过列表 / PAC。返回 (ok, message)。
    """
    if winreg is None:
        return False, "非 Windows 平台不支持修改系统代理"
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, IE_KEY, 0, winreg.KEY_SET_VALUE)
        try:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1 if enabled else 0)
        finally:
            winreg.CloseKey(key)
    except OSError as e:
        return False, "写入代理开关失败：" + _brief(e)
    _notify_proxy_change()
    return True, ("系统代理已开启" if enabled else "系统代理已关闭")
