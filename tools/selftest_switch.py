"""功能自测：不需要管理员，只验证错误路径不会卡死、返回值可读。"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import netinfo  # noqa: E402

print("1) set_metric 写入（当前非管理员，应快速失败并给出原因）")
t0 = time.perf_counter()
ok, msg = netinfo.set_metric("WLAN", 4, 10)
print(f"   ok={ok} msg={msg!r}  {(time.perf_counter()-t0)*1000:.0f} ms")

print("\n2) flush_dns")
t0 = time.perf_counter()
print(f"   ok={netinfo.flush_dns()}  {(time.perf_counter()-t0)*1000:.2f} ms")

print("\n3) nrpt_list（常驻会话）")
for i in range(3):
    t0 = time.perf_counter()
    rules = netinfo.nrpt_list()
    print(f"   第{i+1}次 {(time.perf_counter()-t0)*1000:.0f} ms -> {sorted(rules)}")

print("\n4) nrpt_apply 无权限时的错误路径")
t0 = time.perf_counter()
ok, msg = netinfo.nrpt_apply([(".netmon-selftest.invalid", "1.1.1.1")])
print(f"   ok={ok} msg={msg[:90]!r}  {(time.perf_counter()-t0)*1000:.0f} ms")
print(f"   规则是否残留: {'.netmon-selftest.invalid' in netinfo.nrpt_list()}")

print("\n5) probe_many")
print("  ", netinfo.probe_many([("内网网关", "10.254.217.254"), ("公网", "223.5.5.5")], 800))

netinfo.shutdown_ps()
print("\n会话已关闭，退出正常")
