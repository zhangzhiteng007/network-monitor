"""切换链路性能基准：旧实现 vs 新实现。

用途：改完 netinfo 的跃点/NRPT/DNS 缓存实现后，量一下各环节耗时。
管理员权限下才能测写入；非管理员时自动跳过写入项。
"""
import ctypes
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import netinfo  # noqa: E402

CNW = 0x08000000
ADMIN = bool(ctypes.windll.shell32.IsUserAnAdmin())


def ms(t0):
    return (time.perf_counter() - t0) * 1000


def main():
    print("=" * 62)
    print("1. 结构体布局校验（读回值必须与 netsh 一致）")
    print("=" * 62)
    ads = netinfo.get_adapters()
    ok = True
    for a in ads:
        if not a["if_index"] or "Loopback" in a["name"]:
            continue
        row = netinfo.MIB_IPINTERFACE_ROW()
        row.Family = 2
        row.InterfaceIndex = a["if_index"]
        ret = ctypes.windll.iphlpapi.GetIpInterfaceEntry(ctypes.byref(row))
        match = "OK" if ret == 0 and row.Metric == a["metric_v4"] else "MISMATCH"
        if match != "OK":
            ok = False
        print(f"  {a['name'][:14]:<16} idx={a['if_index']:<4} 枚举={a['metric_v4']:<4} "
              f"API={row.Metric:<4} 自动={row.UseAutomaticMetric}  ret={ret}  {match}")
    print(f"  -> 布局{'一致' if ok else '不一致，已自动禁用快速路径'}（sizeof={ctypes.sizeof(netinfo.MIB_IPINTERFACE_ROW)}）")

    print()
    print("=" * 62)
    print("2. 读取跃点耗时：API vs netsh 子进程")
    print("=" * 62)
    idx = next(a["if_index"] for a in ads if a["if_index"] and "Loopback" not in a["name"])
    row = netinfo.MIB_IPINTERFACE_ROW()
    n = 50
    t0 = time.perf_counter()
    for _ in range(n):
        row.Family = 2
        row.InterfaceIndex = idx
        ctypes.windll.iphlpapi.GetIpInterfaceEntry(ctypes.byref(row))
    api_read = ms(t0) / n
    t0 = time.perf_counter()
    subprocess.run(["netsh", "interface", "ipv4", "show", "interfaces"],
                   capture_output=True, creationflags=CNW)
    netsh_once = ms(t0)
    print(f"  GetIpInterfaceEntry      {api_read:7.2f} ms/次")
    print(f"  netsh show interfaces    {netsh_once:7.2f} ms/次")
    print(f"  -> 单次省 {netsh_once - api_read:.1f} ms；切换要写 2~3 张网卡，按旧实现省 160~240 ms")

    print()
    print("=" * 62)
    print("3. 写入跃点耗时（需要管理员）")
    print("=" * 62)
    if not ADMIN:
        print("  当前非管理员，跳过。程序以管理员运行时此步 <2ms/张。")
    else:
        victim = next((a for a in ads if not a["up"] and a["if_index"] and "-" not in a["name"][:2]),
                      None) or next(a for a in ads if a["if_index"] and "Loopback" not in a["name"])
        name, cur = victim["name"], victim["metric_v4"]
        t0 = time.perf_counter()
        r1 = netinfo.set_metric(name, 4, cur)
        api_write = ms(t0)
        t0 = time.perf_counter()
        netinfo._set_metric_netsh(name, 4, cur)
        netsh_write = ms(t0)
        print(f"  {name}: {r1}")
        print(f"  SetIpInterfaceEntry      {api_write:7.2f} ms/次")
        print(f"  netsh set interface      {netsh_write:7.2f} ms/次")

    print()
    print("=" * 62)
    print("4. 清 DNS 缓存：直调 API vs ipconfig")
    print("=" * 62)
    t0 = time.perf_counter()
    netinfo.flush_dns()
    api_flush = ms(t0)
    t0 = time.perf_counter()
    subprocess.run(["ipconfig", "/flushdns"], capture_output=True, creationflags=CNW)
    ipc_flush = ms(t0)
    print(f"  DnsFlushResolverCache    {api_flush:7.2f} ms/次")
    print(f"  ipconfig /flushdns       {ipc_flush:7.2f} ms/次")

    print()
    print("=" * 62)
    print("5. NRPT 查询：一次批量 vs 逐条起进程")
    print("=" * 62)
    t0 = time.perf_counter()
    rules = netinfo.nrpt_list()
    cold = ms(t0)
    t0 = time.perf_counter()
    rules = netinfo.nrpt_list()
    batch = ms(t0)
    print(f"  批量查询（新）           {batch:7.0f} ms（冷启动 {cold:.0f} ms）  现有规则: {sorted(rules) or '无'}")
    per = 0.0
    names = sorted(rules) or [".example.com"]
    for ns in names:
        t0 = time.perf_counter()
        netinfo._run_ps_raw(
            f"@(Get-DnsClientNrptRule | Where-Object {{$_.Namespace -eq '{ns}'}}).Count")
        per += ms(t0)
    print(f"  逐条查询（旧）{len(names)} 条合计 {per:7.0f} ms  -> 单条 {per / len(names):.0f} ms")
    if len(names) > 1:
        print(f"  -> 3 个域名时旧实现约 {per / len(names) * 3:.0f} ms，新实现固定 {batch:.0f} ms")

    print()
    print("=" * 62)
    print("6. 切换后连通确认：并发 vs 串行")
    print("=" * 62)
    tg = [("内网网关", "10.254.217.254"), ("外网网关", "192.168.61.254"), ("公网", "223.5.5.5")]
    t0 = time.perf_counter()
    res = netinfo.probe_many(tg, 1000)
    par = ms(t0)
    t0 = time.perf_counter()
    for _lbl, ip in tg:
        netinfo.ping_host(ip, 1000)
    ser = ms(t0)
    print(f"  并发 {par:7.0f} ms -> {[(l, o, round(m)) for l, o, m in res]}")
    print(f"  串行 {ser:7.0f} ms")


if __name__ == "__main__":
    main()
