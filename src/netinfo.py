"""核心网络信息采集：通过 IP Helper API + psutil 获取适配器/IP/端口信息。"""
import ctypes
import ctypes.wintypes as wt
import ipaddress
import os
import re
import socket
import struct
import subprocess
import threading
import time

# ---------------- Win32 结构定义 ----------------

AF_UNSPEC = 0
AF_INET = 2
AF_INET6 = 23
GAA_FLAG_SKIP_ANYCAST = 0x0002
GAA_FLAG_SKIP_MULTICAST = 0x0004
GAA_FLAG_INCLUDE_GATEWAYS = 0x0080
GAA_FLAG_INCLUDE_PREFIX = 0x0010
ERROR_BUFFER_OVERFLOW = 111

IF_OPER_STATUS_UP = 1


class SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [("lpSockaddr", ctypes.c_void_p), ("iSockaddrLength", ctypes.c_int)]


class IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
    pass


IP_ADAPTER_UNICAST_ADDRESS._fields_ = [
    ("Alignment", ctypes.c_ulonglong),
    ("Next", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
    ("Address", SOCKET_ADDRESS),
    ("PrefixOrigin", ctypes.c_int),
    ("SuffixOrigin", ctypes.c_int),
    ("DadState", ctypes.c_int),
    ("ValidLifetime", ctypes.c_ulong),
    ("PreferredLifetime", ctypes.c_ulong),
    ("LeaseLifetime", ctypes.c_ulong),
    ("OnLinkPrefixLength", ctypes.c_ubyte),
]


class IP_ADAPTER_GATEWAY_ADDRESS(ctypes.Structure):
    pass


IP_ADAPTER_GATEWAY_ADDRESS._fields_ = [
    ("Alignment", ctypes.c_ulonglong),
    ("Next", ctypes.POINTER(IP_ADAPTER_GATEWAY_ADDRESS)),
    ("Address", SOCKET_ADDRESS),
]


class IP_ADAPTER_ADDRESSES(ctypes.Structure):
    pass


IP_ADAPTER_ADDRESSES._fields_ = [
    ("Length", ctypes.c_ulong),
    ("IfIndex", ctypes.c_ulong),          # 与 Length 合起来占 8 字节（原 Alignment）
    ("Next", ctypes.POINTER(IP_ADAPTER_ADDRESSES)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
    ("FirstAnycastAddress", ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.c_void_p),
    ("DnsSuffix", ctypes.c_wchar_p),
    ("Description", ctypes.c_wchar_p),
    ("FriendlyName", ctypes.c_wchar_p),
    ("PhysicalAddress", ctypes.c_ubyte * 8),
    ("PhysicalAddressLength", ctypes.c_ulong),
    ("Flags", ctypes.c_ulong),
    ("Mtu", ctypes.c_ulong),
    ("IfType", ctypes.c_ulong),
    ("OperStatus", ctypes.c_int),
    ("Ipv6IfIndex", ctypes.c_ulong),
    ("ZoneIndices", ctypes.c_ulong * 16),
    ("FirstPrefix", ctypes.c_void_p),
    ("TransmitLinkSpeed", ctypes.c_ulonglong),
    ("ReceiveLinkSpeed", ctypes.c_ulonglong),
    ("FirstWinsServerAddress", ctypes.c_void_p),
    ("FirstGatewayAddress", ctypes.POINTER(IP_ADAPTER_GATEWAY_ADDRESS)),
    ("Ipv4Metric", ctypes.c_ulong),
    ("Ipv6Metric", ctypes.c_ulong),
    ("Luid", ctypes.c_ulonglong),
]


def _sockaddr_to_ip(ptr, length):
    if not ptr or not length:
        return None
    raw = ctypes.string_at(ptr, length)
    family = struct.unpack_from("<H", raw, 0)[0]
    if family == AF_INET:
        return socket.inet_ntop(socket.AF_INET, raw[4:8])
    if family == AF_INET6:
        addr = raw[8:24]
        try:
            ip = socket.inet_ntop(socket.AF_INET6, addr)
        except OSError:
            return None
        scope = struct.unpack_from("<I", raw, 24)[0] if length >= 28 else 0
        if scope and (ip.startswith("fe80") or ip == "::"):
            ip = f"{ip}%{scope}"
        return ip
    return None


def _prefix_to_mask(prefix_len, v6=False):
    try:
        bits = 128 if v6 else 32
        net = ipaddress.ip_network(f"{'::' if v6 else '0.0.0.0'}/{prefix_len}", strict=False)
        return str(net.netmask)
    except Exception:
        return ""


def get_adapters():
    """返回适配器列表（含 IP、掩码、网关、跃点数）。"""
    size = wt.ULONG(15000)
    flags = (GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST
             | GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX)
    buf = None
    for _ in range(4):
        buf = ctypes.create_string_buffer(size.value)
        ret = ctypes.windll.iphlpapi.GetAdaptersAddresses(
            wt.ULONG(AF_UNSPEC), wt.ULONG(flags), None, buf, ctypes.byref(size))
        if ret == 0:
            break
        if ret != ERROR_BUFFER_OVERFLOW:
            raise OSError(f"GetAdaptersAddresses failed: {ret}")
    else:
        raise OSError("GetAdaptersAddresses buffer retry failed")

    adapters = []
    p = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
    while p:
        a = p.contents
        name = a.FriendlyName or ""
        desc = a.Description or ""
        ips = []
        u = a.FirstUnicastAddress
        while u:
            ua = u.contents
            ip = _sockaddr_to_ip(ua.Address.lpSockaddr, ua.Address.iSockaddrLength)
            if ip:
                v6 = ":" in ip
                ips.append({
                    "ip": ip,
                    "family": "IPv6" if v6 else "IPv4",
                    "prefix": ua.OnLinkPrefixLength,
                    "mask": _prefix_to_mask(ua.OnLinkPrefixLength, v6),
                })
            u = ua.Next
        gws = []
        g = a.FirstGatewayAddress
        while g:
            ga = g.contents
            ip = _sockaddr_to_ip(ga.Address.lpSockaddr, ga.Address.iSockaddrLength)
            if ip:
                gws.append(ip)
            g = ga.Next
        mac = "-".join(f"{b:02X}" for b in a.PhysicalAddress[:a.PhysicalAddressLength]) \
            if a.PhysicalAddressLength else ""
        adapters.append({
            "name": name,
            "desc": desc,
            "guid": (a.AdapterName or b"").decode("ascii", "ignore"),
            "mac": mac,
            "up": a.OperStatus == IF_OPER_STATUS_UP,
            "if_type": a.IfType,
            "if_index": a.IfIndex,
            "mtu": a.Mtu,
            "rx_speed": a.ReceiveLinkSpeed,
            "tx_speed": a.TransmitLinkSpeed,
            "metric_v4": a.Ipv4Metric,
            "metric_v6": a.Ipv6Metric,
            "ips": ips,
            "gateways": gws,
        })
        p = a.Next
    return adapters


def _decode(raw):
    for enc in ("utf-8", "gbk"):
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return raw.decode("mbcs", "ignore")


# ---------------- 接口跃点：IP Helper 直调（无子进程，毫秒级） ----------------
#
# 原实现每次改跃点都要起一个 netsh 进程（~80ms/个），切换时逐张网卡串行执行。
# 这里直接调 GetIpInterfaceEntry / SetIpInterfaceEntry，单次 < 2ms 且不触发进程创建。
# 结构体大小必须精确等于 168 字节，否则说明布局与系统头文件不符，直接禁用快速路径。

class MIB_IPINTERFACE_ROW(ctypes.Structure):
    _fields_ = [
        ("Family", ctypes.c_ushort),
        ("InterfaceLuid", ctypes.c_ulonglong),
        ("InterfaceIndex", ctypes.c_ulong),
        ("MaxReassemblySize", ctypes.c_ulong),
        ("InterfaceIdentifier", ctypes.c_ulonglong),
        ("MinRouterAdvertisementInterval", ctypes.c_ulong),
        ("MaxRouterAdvertisementInterval", ctypes.c_ulong),
        ("AdvertisingEnabled", ctypes.c_ubyte),
        ("ForwardingEnabled", ctypes.c_ubyte),
        ("WeakHostSend", ctypes.c_ubyte),
        ("WeakHostReceive", ctypes.c_ubyte),
        ("UseAutomaticMetric", ctypes.c_ubyte),
        ("UseNeighborUnreachabilityDetection", ctypes.c_ubyte),
        ("ManagedAddressConfigurationSupported", ctypes.c_ubyte),
        ("OtherStatefulConfigurationSupported", ctypes.c_ubyte),
        ("AdvertiseDefaultRoute", ctypes.c_ubyte),
        ("RouterDiscoveryBehavior", ctypes.c_int),
        ("DadTransmits", ctypes.c_ulong),
        ("BaseReachableTime", ctypes.c_ulong),
        ("RetransmitTime", ctypes.c_ulong),
        ("PathMtuDiscoveryTimeout", ctypes.c_ulong),
        ("LinkLocalAddressBehavior", ctypes.c_int),
        ("LinkLocalAddressTimeout", ctypes.c_ulong),
        ("ZoneIndices", ctypes.c_ulong * 16),
        ("SitePrefixLength", ctypes.c_ulong),
        ("Metric", ctypes.c_ulong),
        ("NlMtu", ctypes.c_ulong),
        ("Connected", ctypes.c_ubyte),
        ("SupportsWakeUpPatterns", ctypes.c_ubyte),
        ("SupportsNeighborDiscovery", ctypes.c_ubyte),
        ("SupportsRouterDiscovery", ctypes.c_ubyte),
        ("ReachableTime", ctypes.c_ulong),
        ("TransmitOffload", ctypes.c_ubyte * 1),
        ("ReceiveOffload", ctypes.c_ubyte * 1),
        ("DisableDefaultRoutes", ctypes.c_ubyte),
    ]


_ROW_OK = ctypes.sizeof(MIB_IPINTERFACE_ROW) == 168
_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

_ERROR_TEXT = {
    5: "需要管理员权限",
    87: "参数无效",
    1168: "未找到该接口",
}


def _if_index(name):
    for ad in get_adapters():
        if ad["name"] == name:
            return ad.get("if_index") or 0
    return 0


def _set_metric_api(name, family, metric):
    """直调 IP Helper 设置跃点。成功返回 (True, 耗时说明)，失败返回 (False, 原因)。"""
    if not _ROW_OK:
        return False, "结构体布局不匹配"
    idx = _if_index(name)
    if not idx:
        return False, f"未找到网卡 {name}"
    fam = AF_INET if family == 4 else AF_INET6
    row = MIB_IPINTERFACE_ROW()
    row.Family = fam
    row.InterfaceIndex = idx
    api = ctypes.windll.iphlpapi
    ret = api.GetIpInterfaceEntry(ctypes.byref(row))
    if ret:
        return False, _ERROR_TEXT.get(ret, f"读取失败 {ret}")
    if metric is None:
        row.UseAutomaticMetric = 1
    else:
        row.UseAutomaticMetric = 0
        row.Metric = int(metric)
    row.Family = fam
    row.InterfaceIndex = idx
    ret = api.SetIpInterfaceEntry(ctypes.byref(row))
    if ret:
        return False, _ERROR_TEXT.get(ret, f"写入失败 {ret}")
    return True, "成功"


def _set_metric_netsh(name, family, metric):
    fam = "ipv4" if family == 4 else "ipv6"
    val = "automatic" if metric is None else str(int(metric))
    args = ["netsh", "interface", fam, "set", "interface", name, f"metric={val}"]
    try:
        r = subprocess.run(args, capture_output=True, creationflags=_CREATE_NO_WINDOW, timeout=15)
    except Exception as e:
        return False, str(e)
    msg = _decode((r.stdout or b"") + (r.stderr or b"")).strip()
    return r.returncode == 0, msg or ("成功" if r.returncode == 0 else f"错误码 {r.returncode}")


def set_metric(name, family, metric):
    """设置接口跃点数。metric 为 int，None 表示恢复自动跃点。

    优先走 IP Helper API（<2ms），失败时回退 netsh（~80ms，兼容老系统）。
    """
    ok, msg = _set_metric_api(name, family, metric)
    if ok:
        return True, msg
    ok2, msg2 = _set_metric_netsh(name, family, metric)
    if ok2:
        return True, msg2
    return False, msg2 or msg


def flush_route_cache():
    """清空目的缓存（下一跳缓存）与邻居缓存，让新跃点立刻作用于已在用的目标。

    只改接口跃点，Windows 不会丢弃已有的目的缓存条目：同一个目标会同时挂着
    「旧网关」和「新网关」两条记录，未绑定源地址的连接仍可能走旧网关，表现为
    「跃点已经改了，但内网还是连不上」。必须显式清缓存。
    """
    ok = False
    for fam in ("ipv4", "ipv6"):
        try:
            r = subprocess.run(["netsh", "interface", fam, "delete", "destinationcache"],
                               capture_output=True, creationflags=_CREATE_NO_WINDOW, timeout=10)
            ok = ok or r.returncode == 0
        except Exception:
            continue
    try:
        api = ctypes.windll.iphlpapi
        for ad in get_adapters():
            idx = ad.get("if_index")
            if idx:
                api.FlushIpNetTable2(AF_INET, idx)      # 邻居（ARP）缓存一并清，避免网关 MAC 串台
    except Exception:
        pass
    return ok


def egress_ip(ip):
    """返回发往该目标时实际使用的本地源地址（UDP connect 只做选路，不发包）。

    比 GetBestInterface 可靠：后者只反映路由表，而真实发包走的是目的缓存，
    两者在刚改完跃点时经常不一致。
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((str(ip), 9))
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        return ""


def best_if_index(ip):
    """返回到目标 IP 实际会使用的接口索引，用于确认切换后的出口网卡。"""
    try:
        ws2 = ctypes.windll.ws2_32
        ws2.inet_addr.restype = ctypes.c_ulong
        ws2.inet_addr.argtypes = [ctypes.c_char_p]
        addr = ws2.inet_addr(str(ip).encode("ascii", "ignore"))
        if addr == 0xFFFFFFFF:
            return 0
        idx = ctypes.c_ulong(0)
        ret = ctypes.windll.iphlpapi.GetBestInterface(ctypes.c_ulong(addr), ctypes.byref(idx))
        return idx.value if ret == 0 else 0
    except Exception:
        return 0


# ---------------- 僵死连接清理 ----------------
#
# 切换网卡后部分应用（微信、钉钉等）的会话被中断却没重建，会留下 CLOSE_WAIT 僵连接，
# 表现为「网络是通的，但就是发不出文件」。这里按状态把它们从 TCP 表里摘掉，
# 应用下一轮请求会重新建连。

MIB_TCP_STATE_CLOSE_WAIT = 8
MIB_TCP_STATE_DELETE_TCB = 12
TCP_TABLE_OWNER_PID_ALL = 5


class MIB_TCPROW(ctypes.Structure):
    _fields_ = [("dwState", ctypes.c_ulong), ("dwLocalAddr", ctypes.c_ulong),
                ("dwLocalPort", ctypes.c_ulong), ("dwRemoteAddr", ctypes.c_ulong),
                ("dwRemotePort", ctypes.c_ulong)]


class MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [("dwState", ctypes.c_ulong), ("dwLocalAddr", ctypes.c_ulong),
                ("dwLocalPort", ctypes.c_ulong), ("dwRemoteAddr", ctypes.c_ulong),
                ("dwRemotePort", ctypes.c_ulong), ("dwOwningPid", ctypes.c_ulong)]


class MIB_TCPTABLE_OWNER_PID(ctypes.Structure):
    _fields_ = [("dwNumEntries", ctypes.c_ulong),
                ("table", MIB_TCPROW_OWNER_PID * 1)]


def _fmt_port(raw):
    return socket.ntohs(raw & 0xFFFF)


def tcp_rows(state=None):
    """列出 TCP 连接（带 PID）。state 为 MIB_TCP_STATE_* 时只返回该状态。"""
    api = ctypes.windll.iphlpapi
    size = ctypes.c_ulong(0)
    ret = api.GetExtendedTcpTable(None, ctypes.byref(size), False, AF_INET,
                                  TCP_TABLE_OWNER_PID_ALL, 0)
    if ret not in (0, 122):
        return []
    buf = ctypes.create_string_buffer(size.value)
    ret = api.GetExtendedTcpTable(buf, ctypes.byref(size), False, AF_INET,
                                  TCP_TABLE_OWNER_PID_ALL, 0)
    if ret != 0:
        return []
    table = ctypes.cast(buf, ctypes.POINTER(MIB_TCPTABLE_OWNER_PID)).contents
    n = int(table.dwNumEntries)
    if n <= 0:
        return []
    offset = MIB_TCPTABLE_OWNER_PID.table.offset
    arr = (MIB_TCPROW_OWNER_PID * n).from_address(ctypes.addressof(table) + offset)
    rows = []
    for i in range(n):
        r = arr[i]
        if state is not None and r.dwState != state:
            continue
        rows.append({
            "state": r.dwState,
            "local_ip": socket.inet_ntoa(struct.pack("<L", r.dwLocalAddr)),
            "local_port": _fmt_port(r.dwLocalPort),
            "remote_ip": socket.inet_ntoa(struct.pack("<L", r.dwRemoteAddr)),
            "remote_port": _fmt_port(r.dwRemotePort),
            "pid": r.dwOwningPid,
            "row": r,
        })
    return rows


def close_stale_tcp(states=(MIB_TCP_STATE_CLOSE_WAIT,), pids=None):
    """强制关闭处于指定状态的 TCP 连接，返回 (关闭数量, 失败原因)。"""
    closed = 0
    err = ""
    for row in tcp_rows():
        if row["state"] not in states:
            continue
        if pids is not None and row["pid"] not in pids:
            continue
        entry = MIB_TCPROW()
        entry.dwState = MIB_TCP_STATE_DELETE_TCB
        entry.dwLocalAddr = row["row"].dwLocalAddr
        entry.dwLocalPort = row["row"].dwLocalPort
        entry.dwRemoteAddr = row["row"].dwRemoteAddr
        entry.dwRemotePort = row["row"].dwRemotePort
        ret = ctypes.windll.iphlpapi.SetTcpEntry(ctypes.byref(entry))
        if ret == 0:
            closed += 1
        else:
            err = _ERROR_TEXT.get(ret, f"错误码 {ret}")
    return closed, err


def dns_servers(name):
    """读取接口的 IPv4 DNS 服务器列表（静态 + DHCP）。"""
    try:
        r = subprocess.run(["netsh", "interface", "ipv4", "show", "dnsservers", name],
                           capture_output=True, creationflags=_CREATE_NO_WINDOW, timeout=10)
        text = _decode(r.stdout or b"")
    except Exception:
        return []
    out, seen = [], set()
    for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def _run_ps_raw(script, timeout=30):
    """执行 PowerShell 片段（一次性进程），返回 (ok, 输出文本)。"""
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                           capture_output=True, creationflags=_CREATE_NO_WINDOW, timeout=timeout)
    except Exception as e:
        return False, str(e)
    out = _decode(r.stdout or b"").strip()
    err = _decode(r.stderr or b"").strip()
    if r.returncode != 0:
        return False, (err or out or f"错误码 {r.returncode}").replace("\n", " ")[:160]
    return True, out


# ---------------- 常驻 PowerShell 会话 ----------------
#
# 一次性 powershell 进程光启动就要 ~1.1s，而 NRPT 增删/查询都很短。
# 这里保持一个会话（stdin 喂命令、stdout 读到标记），单条命令降到几十毫秒。
# 会话异常时返回 None，调用方自动退回一次性进程，不影响功能。

_PS_LOCK = threading.Lock()
_PS_PROC = None
_PS_SEQ = 0


def _ps_start():
    global _PS_PROC
    if _PS_PROC is not None and _PS_PROC.poll() is None:
        return _PS_PROC
    _PS_PROC = subprocess.Popen(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", "-"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, encoding="utf-8", errors="replace", bufsize=1,
        creationflags=_CREATE_NO_WINDOW)
    _PS_PROC.stdin.write("[Console]::OutputEncoding=[Text.Encoding]::UTF8\n")
    _PS_PROC.stdin.flush()
    return _PS_PROC


def _ps_exec(script, timeout=25):
    """在常驻会话执行一段脚本。返回 (ok, 输出)；会话不可用时返回 None。"""
    global _PS_SEQ
    with _PS_LOCK:
        try:
            proc = _ps_start()
        except Exception:
            return None
        _PS_SEQ += 1
        done = f"__NM_DONE_{_PS_SEQ}__"
        try:
            proc.stdin.write("$ok=$true; $msg=''\n")
            proc.stdin.write(f"try {{ {script} }} catch {{ $ok=$false; $msg=$_.Exception.Message }}\n")
            proc.stdin.write(f"Write-Output ('{done}' + $ok + '|' + $msg)\n")
            proc.stdin.flush()
        except Exception:
            _ps_kill()
            return None

        timed_out = []

        def _killer():
            timed_out.append(True)
            _ps_kill()

        timer = threading.Timer(timeout, _killer)
        timer.start()
        lines = []
        status = None
        try:
            while True:
                line = proc.stdout.readline()
                if not line:
                    break
                text = line.rstrip("\r\n")
                if text.startswith(done):
                    status = text[len(done):]          # 形如 True|错误信息
                    break
                lines.append(text)
        finally:
            timer.cancel()
        if timed_out or status is None:
            return None                                 # 会话状态不可信，让调用方走一次性进程
        ok_s, _, msg = status.partition("|")
        return ok_s.strip() == "True", (msg.strip() or "\n".join(lines).strip())


def _ps_kill():
    global _PS_PROC
    proc, _PS_PROC = _PS_PROC, None
    if proc is not None:
        try:
            proc.kill()
        except Exception:
            pass


def shutdown_ps():
    """退出程序时清掉常驻会话。"""
    _ps_kill()


def warm_ps():
    """预热常驻会话（程序启动时后台调用，把首次 1~3 秒的启动开销藏起来）。"""
    try:
        _ps_exec("$null = Get-DnsClientNrptRule -ErrorAction SilentlyContinue")
    except Exception:
        pass


def _run_ps(script):
    """执行 PowerShell 片段，返回 (ok, message)。"""
    res = _ps_exec(script)
    if res is None:
        res = _run_ps_raw(script)
    ok, text = res
    return ok, (text or "").replace("\n", " ")[:120]


def nrpt_apply(add_pairs=(), remove_names=()):
    """一次 PowerShell 调用完成全部 NRPT 增删（原来是每条规则起一个进程）。

    add_pairs: [(namespace, server)]，同名规则先删后加（幂等）
    remove_names: [namespace]，直接删除
    返回 (ok, message)
    """
    add_pairs = [(ns, srv) for ns, srv in add_pairs if ns and srv]
    remove_names = [ns for ns in remove_names if ns]
    if not add_pairs and not remove_names:
        return True, "无需变更"
    targets = sorted({ns for ns, _ in add_pairs} | set(remove_names))
    quoted = ",".join("'" + ns.replace("'", "''") + "'" for ns in targets)
    parts = [
        "$ErrorActionPreference='Stop'",
        f"$names=@({quoted})",
        "Get-DnsClientNrptRule | Where-Object { $names -contains $_.Namespace } | "
        "Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue",
    ]
    for ns, srv in add_pairs:
        parts.append(f"Add-DnsClientNrptRule -Namespace '{ns}' -NameServers '{srv}' "
                     f"-Comment 'NetMonitor' -ErrorAction Stop | Out-Null")
    ok, msg = _run_ps("; ".join(parts))
    return ok, msg or "成功"


def nrpt_list():
    """一次查出全部 NRPT 规则的后缀（原来是每条规则查一次）。"""
    res = _ps_exec("Get-DnsClientNrptRule | Select-Object -ExpandProperty Namespace")
    if res is None:
        ok, text = _run_ps_raw("Get-DnsClientNrptRule | Select-Object -ExpandProperty Namespace")
        if not ok:
            return set()
    else:
        _ok, text = res
    return {ln.strip() for ln in text.splitlines() if ln.strip()}


def nrpt_set(namespace, server):
    """设置 NRPT 规则：指定后缀的域名强制用 server 解析（先删后加，幂等）。"""
    if not server:
        return False, "DNS 服务器为空"
    return nrpt_apply([(namespace, server)])


def nrpt_del(namespace):
    """删除 NRPT 规则（不存在时视为成功）。"""
    ok, msg = nrpt_apply(remove_names=[namespace])
    return ok, msg or "已移除"


def nrpt_exists(namespace):
    """查询指定域名后缀是否已有 NRPT 规则。"""
    return namespace in nrpt_list()


def flush_dns():
    """清空 DNS 解析器缓存，使解析策略变更立即生效。

    直调 dnsapi.DnsFlushResolverCache（<1ms），避免起 ipconfig 进程。
    """
    try:
        if ctypes.windll.dnsapi.DnsFlushResolverCache():
            return True
    except Exception:
        pass
    try:
        r = subprocess.run(["ipconfig", "/flushdns"], capture_output=True,
                           creationflags=_CREATE_NO_WINDOW, timeout=10)
        return r.returncode == 0
    except Exception:
        return False


def get_ports(kind="inet"):
    """返回监听/连接端口列表。"""
    import psutil
    name_cache = {}
    rows = []
    try:
        conns = psutil.net_connections(kind=kind)
    except Exception:
        return rows
    for c in conns:
        if not c.laddr:
            continue
        pid = c.pid or 0
        if pid and pid not in name_cache:
            try:
                name_cache[pid] = psutil.Process(pid).name()
            except Exception:
                name_cache[pid] = "—"
        fam = "IPv6" if (c.laddr.ip and ":" in c.laddr.ip) else "IPv4"
        status = c.status or ""
        if status in ("NONE", "none"):
            status = "—"
        rows.append({
            "proto": ("TCP6" if fam == "IPv6" else "TCP") if c.type == socket.SOCK_STREAM else
                     ("UDP6" if fam == "IPv6" else "UDP"),
            "local": f"{c.laddr.ip}:{c.laddr.port}",
            "port": c.laddr.port,
            "remote": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "—",
            "status": status,
            "pid": pid,
            "proc": name_cache.get(pid, "—") if pid else "—",
        })
    return rows


# ---------------- ICMP 连通检测 ----------------

class IP_OPTION_INFORMATION(ctypes.Structure):
    _fields_ = [("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte), ("Flags", ctypes.c_ubyte),
                ("OptionsSize", ctypes.c_ubyte), ("OptionsData", ctypes.c_void_p)]


class ICMP_ECHO_REPLY(ctypes.Structure):
    _fields_ = [("Address", ctypes.c_ulong), ("Status", ctypes.c_ulong),
                ("RoundTripTime", ctypes.c_ulong), ("DataSize", ctypes.c_ushort),
                ("Reserved", ctypes.c_ushort), ("Data", ctypes.c_void_p),
                ("Options", IP_OPTION_INFORMATION)]


def _icmp_ping_v4(ip, timeout_ms=1200, payload_size=32):
    """调用 IcmpSendEcho 探测 IPv4 主机，返回 (通, 延迟ms, 说明)。"""
    iphlpapi = ctypes.windll.iphlpapi
    ws2 = ctypes.windll.ws2_32
    iphlpapi.IcmpCreateFile.restype = ctypes.c_void_p
    iphlpapi.IcmpSendEcho.restype = ctypes.c_ulong
    iphlpapi.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
    ws2.inet_addr.restype = ctypes.c_ulong
    ws2.inet_addr.argtypes = [ctypes.c_char_p]

    handle = iphlpapi.IcmpCreateFile()
    if not handle or handle == ctypes.c_void_p(-1).value:
        return False, 0.0, "ICMP 句柄创建失败"
    try:
        addr = ws2.inet_addr(ip.encode("ascii", "ignore"))
        if addr == 0xFFFFFFFF:
            return False, 0.0, "IP 地址无效"
        payload = b"NetMonitorProbe-0123456789abcdef"[:payload_size]
        reply_size = ctypes.sizeof(ICMP_ECHO_REPLY) + len(payload) + 8
        reply = ctypes.create_string_buffer(reply_size)
        ret = iphlpapi.IcmpSendEcho(ctypes.c_void_p(handle), ctypes.c_ulong(addr),
                                    payload, len(payload), None, reply, reply_size, timeout_ms)
        if ret == 0:
            return False, 0.0, "无响应（超时或目标不可达）"
        r = ctypes.cast(reply, ctypes.POINTER(ICMP_ECHO_REPLY)).contents
        if r.Status == 0:
            return True, float(r.RoundTripTime), ""
        return False, 0.0, f"ICMP 状态码 {r.Status}"
    finally:
        iphlpapi.IcmpCloseHandle(ctypes.c_void_p(handle))


def _ping_cmd(ip, timeout_ms=1200):
    """IPv6 或无 ICMP API 时的回退：调用系统 ping。"""
    args = ["ping", "-n", "1", "-w", str(int(timeout_ms))]
    if ":" in ip:
        args.insert(1, "-6")
    args.append(ip)
    try:
        r = subprocess.run(args, capture_output=True, creationflags=0x08000000,
                           timeout=timeout_ms / 1000.0 + 3)
    except Exception as e:
        return False, 0.0, str(e)
    out = _decode((r.stdout or b"") + (r.stderr or b"")).lower()
    if r.returncode == 0 and "ttl=" in out:
        m = re.search(r"(?:时间|time)[=<]\s*(\d+)\s*ms", out)
        return True, float(m.group(1)) if m else 0.0, ""
    return False, 0.0, "无响应"


def ping_host(host, timeout_ms=1200):
    """统一探活入口，支持 IP 与主机名。返回 (是否通, 延迟ms, 说明)。"""
    host = (host or "").strip()
    if not host:
        return False, 0.0, "地址为空"
    ip = host
    try:
        ipaddress.ip_address(host.split("%")[0])
    except ValueError:
        try:
            ip = socket.gethostbyname(host)
        except Exception:
            return False, 0.0, "无法解析主机名"
    if ":" not in ip:
        return _icmp_ping_v4(ip, timeout_ms)
    return _ping_cmd(ip, timeout_ms)


def http_ok(url, timeout=5.0):
    """访问 URL 判断是否真的通，返回 (是否通, 说明)。

    必须绕过系统代理与环境变量代理：本机可能挂着 http_proxy，走代理会把
    「网络不通」探成「通」，状态判定就失效了。
    """
    url = (url or "").strip()
    if not url:
        return False, "未配置"
    import urllib.error
    import urllib.request
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers={"User-Agent": "NetMonitor-HealthCheck"})
    t0 = time.perf_counter()
    try:
        resp = opener.open(req, timeout=timeout)
        code = getattr(resp, "status", 200)
        ms = int((time.perf_counter() - t0) * 1000)
        try:
            resp.close()
        except Exception:
            pass
        return 200 <= code < 400, f"HTTP {code} {ms}ms"
    except urllib.error.HTTPError as e:
        return 200 <= e.code < 400, f"HTTP {e.code}"
    except Exception as e:
        text = str(e)
        why = "超时" if "timed out" in text.lower() else type(e).__name__
        return False, why


def probe_many(targets, timeout_ms=1000):
    """并发 ICMP 探测多个目标。targets 为 [(label, host)]，返回 [(label, ok, ms)]。"""
    import threading
    results = [None] * len(targets)

    def one(i, host):
        try:
            ok, ms, _err = ping_host(host, timeout_ms)
        except Exception:
            ok, ms = False, 0.0
        results[i] = (ok, ms)

    threads = []
    for i, (_label, host) in enumerate(targets):
        t = threading.Thread(target=one, args=(i, host), daemon=True)
        t.start()
        threads.append(t)
    deadline = timeout_ms / 1000.0 + 1.5
    for t in threads:
        t.join(deadline)
    return [(label, *(results[i] or (False, 0.0))) for i, (label, _h) in enumerate(targets)]


def is_ip(text):
    try:
        ipaddress.ip_address((text or "").strip())
        return True
    except ValueError:
        return False


# ---------------- Web 可达性（DNS -> TCP -> HTTPS） ----------------

def web_check(host, port=443, timeout=2.5):
    """检测目标是否有网页服务。返回 (level, label, detail)。

    level: ok   拿到 HTTP 状态码（可真打开网页）
           tcp  443 端口可连但没有 HTTP 响应（DNS 服务器、数据库等非 Web 服务）
           none 端口不可达（无网页服务 / 被阻断）
           dns  域名无法解析
    """
    host = (host or "").strip()
    if not host:
        return "none", "—", "地址为空"

    target = host
    if not is_ip(host):
        try:
            target = socket.gethostbyname(host)
        except Exception:
            return "dns", "解析失败", "域名无法解析为 IP"

    sock = None
    try:
        sock = socket.create_connection((target, port), timeout=timeout)
    except Exception as e:
        return "none", "不可达", f"TCP {port} 连接失败：{type(e).__name__}"
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

    import http.client
    import ssl
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        conn = http.client.HTTPSConnection(host, port, timeout=max(timeout, 3.0), context=ctx)
        conn.request("HEAD", "/", headers={"User-Agent": "Mozilla/5.0 NetMonitor"})
        resp = conn.getresponse()
        code = resp.status
        conn.close()
        return "ok", str(code), f"HTTPS {code}"
    except Exception:
        return "tcp", "仅端口通", f"TCP {port} 可连，但未返回 HTTP 响应"
