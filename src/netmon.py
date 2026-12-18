# -*- coding: utf-8 -*-
"""
网络监控中心 (NetMonitor) — Windows 11 绿色便携版
功能：实时监控本机网卡 / IP / 端口状态，查看并修改网卡跃点数（Metric）。
"""
import ctypes
import json
import os
import queue
import re
import socket
import sys
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
from tkinter import ttk, messagebox, filedialog

import netinfo
import proxyinfo
from traffic import TrafficStore, ALL_NIC

APP_NAME = "网络监控中心"
APP_VER = "1.8.0"
FONT = "Microsoft YaHei UI"

# ---------- 配色（浅色简洁风） ----------
BG = "#EEF2F7"
CARD = "#FFFFFF"
LINE = "#E2E8F0"
TEXT = "#1B2733"
MUTED = "#77869B"
PRIMARY = "#0F766E"
PRIMARY_DK = "#0B5B55"
PRIMARY_BG = "#E6F4F1"
OK = "#0F7B4F"
WARN = "#B45309"
ERR = "#C23B32"
ROW_ALT = "#F8FAFC"


def resource_path(name):
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, name)


def app_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def config_path():
    d = app_dir()
    probe = os.path.join(d, ".wtest")
    try:
        with open(probe, "w", encoding="utf-8") as f:
            f.write("1")
        os.remove(probe)
        return os.path.join(d, "config.json")
    except Exception:
        fallback = os.path.join(os.environ.get("LOCALAPPDATA", d), "NetMonitor")
        os.makedirs(fallback, exist_ok=True)
        return os.path.join(fallback, "config.json")


def traffic_path():
    """流量历史与 config.json 放在同一可写目录。"""
    return os.path.join(os.path.dirname(config_path()), "traffic_history.json")


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def fmt_rate(v):
    if v >= 1048576:
        return f"{v / 1048576:.1f} MB/s"
    if v >= 1024:
        return f"{v / 1024:.0f} KB/s"
    return f"{v:.0f} B/s"


def fmt_link(bps):
    if not bps or bps > 1e11:
        return "—"
    if bps >= 1e9:
        return f"{bps / 1e9:.1f} Gbps"
    if bps >= 1e6:
        return f"{bps / 1e6:.0f} Mbps"
    return f"{bps / 1e3:.0f} Kbps"


def fmt_bytes(v):
    if v >= 1073741824:
        return f"{v / 1073741824:.2f} GB"
    if v >= 1048576:
        return f"{v / 1048576:.1f} MB"
    if v >= 1024:
        return f"{v / 1024:.0f} KB"
    return f"{v:.0f} B"


def parse_bulk_text(text):
    """解析批量导入文本，返回 [(设备名, IP, 备注), ...]。

    支持「设备名,IP」「设备名 IP」「IP」三种写法；逗号/分号/Tab/空格分隔。
    """
    items = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if re.search(r"[,;\t]", line):
            parts = [p.strip() for p in re.split(r"[,;\t]+", line) if p.strip()]
            ip = next((p for p in parts if netinfo.is_ip(p)), "")
            others = [p for p in parts if p != ip]
            name = others[0] if others else ""
            note = " ".join(others[1:]) if len(others) > 1 else ""
        else:
            toks = line.split()
            ip = next((t for t in toks if netinfo.is_ip(t)), "")
            if not ip:
                continue
            idx = toks.index(ip)
            name = " ".join(toks[:idx])
            note = " ".join(toks[idx + 1:])
        if ip:
            items.append((name, ip, note))
    return items


# ---------- 流量统计面板 ----------
RANGE_LABELS = ["最近 5 分钟", "最近 15 分钟", "最近 1 小时", "最近 6 小时",
                "最近 24 小时", "今日", "自定义时段"]
RANGE_SEC = {"最近 5 分钟": 300, "最近 15 分钟": 900, "最近 1 小时": 3600,
             "最近 6 小时": 21600, "最近 24 小时": 86400}
DOWN_COLOR = "#0F766E"
UP_COLOR = "#D97706"
DOWN_FILL = "#DCF1ED"
UP_FILL = "#FCEFD9"


def _nice_rate(v):
    """取略大于峰值的整齐刻度（1024 进制）。"""
    import math
    if v <= 0:
        return 1024.0
    p = 1024 ** max(0, int(math.floor(math.log(v, 1024))))
    for m in (1, 1.5, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96):
        if v <= m * p:
            return float(m * p)
    return float(128 * p)


def _parse_dt(text):
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%m-%d %H:%M"):
        try:
            tm = time.strptime(text.strip(), fmt)
            if fmt == "%m-%d %H:%M":
                now = time.localtime()
                tm = tm.__class__((now.tm_year,) + tuple(tm)[1:])
            return time.mktime(tm)
        except Exception:
            continue
    return None


class TrafficPanel:
    """可嵌入页签或独立窗口的流量统计面板：网卡 + 时段 + 汇总 + 双线面积图。"""

    def __init__(self, parent, app, height=168, zoom=False, initial_nic=None,
                 initial_range=None, follow=None):
        self.app = app
        self.store = app.traffic
        self.height = height
        self.zoom = zoom
        self.fp, self.px = app.fp, app.px
        self.nic_var = tk.StringVar(value="全部网卡（合计）")
        self.range_var = tk.StringVar(value=initial_range or "最近 1 小时")
        self.var_start = tk.StringVar()
        self.var_end = tk.StringVar()
        if follow is None:
            follow = not zoom
        self.follow_var = tk.BooleanVar(value=follow)
        self.expanded = True
        self._last = None
        self._plot = None
        self._nic_sig = None
        self._last_refresh = 0.0
        self._init_custom()

        outer = tk.Frame(parent, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        outer.pack(fill="both" if zoom else "x", expand=zoom,
                   pady=(0 if zoom else self.px(10), 0))
        self.outer = outer

        head = tk.Frame(outer, bg=CARD)
        head.pack(fill="x", padx=self.px(16), pady=(self.px(10), 0))
        tk.Label(head, text="网卡流量统计", bg=CARD, fg=TEXT,
                 font=self.fp(12, True)).pack(side="left")

        ttk.Button(head, text="放大", width=6, command=self._open_zoom).pack(side="right")
        self.btn_fold = ttk.Button(head, text="收起", width=6, command=self._toggle_fold)
        self.btn_fold.pack(side="right", padx=(0, self.px(8)))
        ttk.Button(head, text="导出 CSV", command=self._export).pack(side="right", padx=(0, self.px(8)))
        ttk.Button(head, text="清空历史", command=self._clear).pack(side="right", padx=(0, self.px(8)))
        ttk.Button(head, text="刷新", width=6, command=lambda: self.refresh(True)).pack(
            side="right", padx=(0, self.px(8)))

        # 第二行：网卡、时段、自定义输入
        ctl = tk.Frame(outer, bg=CARD)
        ctl.pack(fill="x", padx=self.px(16), pady=(self.px(8), 0))
        tk.Label(ctl, text="网卡", bg=CARD, fg=MUTED, font=self.fp(11)).pack(side="left")
        self.cb_nic = ttk.Combobox(ctl, textvariable=self.nic_var, width=19, state="readonly")
        self.cb_nic.pack(side="left", padx=(self.px(6), self.px(16)))
        self.cb_nic.bind("<<ComboboxSelected>>", self._on_nic_pick)

        tk.Label(ctl, text="时段", bg=CARD, fg=MUTED, font=self.fp(11)).pack(side="left")
        cb_range = ttk.Combobox(ctl, textvariable=self.range_var, values=RANGE_LABELS,
                                width=12, state="readonly")
        cb_range.pack(side="left", padx=(self.px(6), 0))
        cb_range.bind("<<ComboboxSelected>>", self._on_range_pick)

        self.custom_box = tk.Frame(ctl, bg=CARD)
        tk.Label(self.custom_box, text="从", bg=CARD, fg=MUTED, font=self.fp(11)).pack(side="left", padx=(self.px(10), 0))
        ttk.Entry(self.custom_box, textvariable=self.var_start, width=17).pack(side="left", padx=(self.px(5), 0))
        tk.Label(self.custom_box, text="到", bg=CARD, fg=MUTED, font=self.fp(11)).pack(side="left", padx=(self.px(8), 0))
        ttk.Entry(self.custom_box, textvariable=self.var_end, width=17).pack(side="left", padx=(self.px(5), 0))
        ttk.Button(self.custom_box, text="应用", width=5,
                   command=lambda: self.refresh(True)).pack(side="left", padx=(self.px(6), 0))
        tk.Checkbutton(ctl, text="跟随列表选中网卡", variable=self.follow_var, bg=CARD, fg=MUTED,
                       font=self.fp(11), activebackground=CARD, selectcolor=CARD,
                       highlightthickness=0, bd=0).pack(side="right")
        if self.range_var.get() == "自定义时段":
            self.custom_box.pack(side="left")

        self.body = tk.Frame(outer, bg=CARD)
        self.body.pack(fill="both", expand=zoom)

        stat = tk.Frame(self.body, bg=CARD)
        stat.pack(fill="x", padx=self.px(16), pady=(self.px(10), 0))
        self.stats = {}
        for key, title in (("dl", "总下载"), ("ul", "总上传"),
                           ("pd", "峰值下行"), ("pu", "峰值上行"),
                           ("ad", "平均下行"), ("au", "平均上行")):
            cell = tk.Frame(stat, bg=ROW_ALT, highlightthickness=1, highlightbackground=LINE)
            cell.pack(side="left", padx=(0, self.px(8)))
            tk.Label(cell, text=title, bg=ROW_ALT, fg=MUTED, font=self.fp(10)).pack(
                anchor="w", padx=self.px(9), pady=(self.px(5), 0))
            lab = tk.Label(cell, text="—", bg=ROW_ALT, fg=TEXT, font=self.fp(12, True))
            lab.pack(anchor="w", padx=self.px(9), pady=(0, self.px(5)))
            self.stats[key] = lab

        chart_wrap = tk.Frame(self.body, bg=CARD)
        chart_wrap.pack(fill="both", expand=zoom, padx=self.px(16), pady=(self.px(8), 0))
        self.cv = tk.Canvas(chart_wrap, bg="#FBFCFE", height=self.height,
                            highlightthickness=1, highlightbackground=LINE, cursor="crosshair")
        self.cv.pack(fill="both", expand=True)
        self.cv.bind("<Configure>", lambda e: self._draw())
        self.cv.bind("<Motion>", self._on_motion)
        self.cv.bind("<Leave>", lambda e: self.cv.delete("hover"))

        tk.Label(self.body, text="↓ 下行（接收）    ↑ 上行（发送）    ·    数据来自网卡累计字节计数器，"
                                 "保存在程序同目录 traffic_history.json，最长保留 24 小时",
                 bg=CARD, fg=MUTED, font=self.fp(10), anchor="w").pack(
                     fill="x", padx=self.px(16), pady=(self.px(5), self.px(10)))

        self._refresh_nics()
        if initial_nic and initial_nic in list(self.cb_nic["values"]):
            self.nic_var.set(initial_nic)
        self.refresh(True)

    def select_nic(self, name):
        vals = list(self.cb_nic["values"])
        if name and name in vals:
            self.follow_var.set(False)
            self.nic_var.set(name)
            self.refresh(True)

    def _init_custom(self):
        now = time.time()
        self.var_start.set(time.strftime("%Y-%m-%d %H:%M", time.localtime(now - 3600)))
        self.var_end.set(time.strftime("%Y-%m-%d %H:%M", time.localtime(now)))

    # ---------- 交互 ----------
    def _on_nic_pick(self, _ev=None):
        self.follow_var.set(False)
        self.refresh(True)

    def _on_range_pick(self, _ev=None):
        if self.range_var.get() == "自定义时段":
            self._init_custom()
            self.custom_box.pack(side="left")
        else:
            self.custom_box.pack_forget()
        self.refresh(True)

    def _toggle_fold(self):
        self.expanded = not self.expanded
        if self.expanded:
            self.body.pack(fill="both", expand=self.zoom)
            self.btn_fold.configure(text="收起")
        else:
            self.body.pack_forget()
            self.btn_fold.configure(text="展开")
        if self.expanded:
            self.refresh(True)

    def _open_zoom(self):
        self.app.open_traffic_zoom()

    def follow_adapter(self, name):
        if not self.follow_var.get() or not name or not self.cb_nic.winfo_exists():
            return
        vals = list(self.cb_nic["values"])
        if name in vals:
            self.nic_var.set(name)
            self.refresh(True)

    def _refresh_nics(self):
        names = self.store.nic_names()
        sig = tuple(names)
        if sig == self._nic_sig:
            return
        self._nic_sig = sig
        vals = ["全部网卡（合计）"] + names
        cur = self.nic_var.get()
        self.cb_nic["values"] = vals
        if cur not in vals:
            self.nic_var.set(vals[0])

    def _bounds(self):
        now = time.time()
        label = self.range_var.get()
        if label == "自定义时段":
            a, b = _parse_dt(self.var_start.get()), _parse_dt(self.var_end.get())
            # 结束时间只写到分钟时，视为该分钟末尾（含 59 秒），避免漏掉当前分钟的点
            if b is not None and ":" in self.var_end.get() and \
                    len(self.var_end.get().strip().split(":")) == 2:
                b += 59
            if a is None or b is None or b <= a:
                self.app._toast("自定义时段格式应为 YYYY-MM-DD HH:MM，且结束晚于开始", "err")
                return now - 3600, now
            return a, b
        if label == "今日":
            lt = time.localtime(now)
            start = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
            return start, now
        return now - RANGE_SEC.get(label, 3600), now

    def visible(self):
        try:
            return bool(self.outer.winfo_ismapped())
        except Exception:
            return False

    def refresh_throttled(self, min_gap=1.5):
        if not self.visible() or not self.expanded:
            return
        now = time.time()
        if now - self._last_refresh >= min_gap:
            self.refresh()

    def refresh(self, force=False):
        if not force and (not self.visible() or not self.expanded):
            return
        self._last_refresh = time.time()
        self._refresh_nics()
        start, end = self._bounds()
        label = self.nic_var.get()
        nic = ALL_NIC if label == "全部网卡（合计）" or not label else label
        res = self.store.query(nic, start, end)
        self._last = res
        self.stats["dl"].configure(text=fmt_bytes(res["total_rx"]))
        self.stats["ul"].configure(text=fmt_bytes(res["total_tx"]))
        self.stats["pd"].configure(text=fmt_rate(res["peak_rx"]))
        self.stats["pu"].configure(text=fmt_rate(res["peak_tx"]))
        self.stats["ad"].configure(text=fmt_rate(res["avg_rx"]))
        self.stats["au"].configure(text=fmt_rate(res["avg_tx"]))
        self._draw()

    # ---------- 绘图 ----------
    def _draw(self):
        cv = self.cv
        w, h = cv.winfo_width(), cv.winfo_height()
        if w < 60 or h < 40:
            return
        cv.delete("all")
        res = self._last or {}
        pts = res.get("points") or []
        pad_l, pad_r, pad_t, pad_b = self.px(58), self.px(12), self.px(14), self.px(24)
        x0, y0 = pad_l, pad_t
        x1, y1 = w - pad_r, h - pad_b
        pw, ph = x1 - x0, y1 - y0
        if not pts:
            cv.create_text(w / 2, h / 2, text="该时段暂无数据 · 保持程序运行一段时间后自动采集",
                           fill=MUTED, font=self.fp(11))
            self._plot = None
            return

        t0 = min(p[0] for p in pts)
        t1 = max(p[0] for p in pts)
        if t1 <= t0:
            t1 = t0 + 1
        scale = _nice_rate(max(max(p[1], p[2]) for p in pts))

        # 图区太矮时减少网格线数量，避免刻度文字互相重叠
        n_div = 4 if ph >= self.px(84) else 2
        for i in range(n_div + 1):
            y = y0 + ph * i / n_div
            cv.create_line(x0, y, x1, y, fill=LINE)
            cv.create_text(x0 - self.px(6), y, anchor="e",
                           text=fmt_rate(scale * (1 - i / n_div)), fill=MUTED, font=self.fp(9))

        long_span = (t1 - t0) > 6 * 3600
        tf = "%m-%d %H:%M" if long_span else "%H:%M"
        for i in range(5):
            x = x0 + pw * i / 4
            cv.create_line(x, y1, x, y1 + self.px(3), fill=LINE)
            cv.create_text(x, y1 + self.px(6), anchor="n",
                           text=time.strftime(tf, time.localtime(t0 + (t1 - t0) * i / 4)),
                           fill=MUTED, font=self.fp(9))

        for idx, color, fill in ((1, DOWN_COLOR, DOWN_FILL), (2, UP_COLOR, UP_FILL)):
            coords = [x0, y1]
            for p in pts:
                xx = x0 + (p[0] - t0) / (t1 - t0) * pw
                yy = y1 - min(p[idx] / scale, 1.0) * ph
                coords.extend([xx, yy])
            coords.extend([x1, y1])
            cv.create_polygon(coords, fill=fill, outline="")
            if len(coords) >= 8:
                cv.create_line(*coords[2:-2], fill=color, width=self.px(2))

        lx, ly = x1 - self.px(6), y0 + self.px(6)
        for text, color in (("↑ 上行", UP_COLOR), ("↓ 下行", DOWN_COLOR)):
            cv.create_text(lx, ly, anchor="e", text=text, fill=color, font=self.fp(9, True))
            ly += self.px(15)

        self._plot = (x0, y0, x1, y1, t0, t1, scale)

    def _on_motion(self, ev):
        cv = self.cv
        cv.delete("hover")
        if not self._plot or not self._last:
            return
        x0, y0, x1, y1, t0, t1, _scale = self._plot
        if not (x0 <= ev.x <= x1 and y0 <= ev.y <= y1):
            return
        pts = self._last.get("points") or []
        if not pts:
            return
        target = t0 + (ev.x - x0) / max(x1 - x0, 1) * (t1 - t0)
        p = min(pts, key=lambda q: abs(q[0] - target))
        px = x0 + (p[0] - t0) / (t1 - t0) * (x1 - x0)
        cv.create_line(px, y0, px, y1, fill="#A8B6C6", dash=(3, 3), tags="hover")
        text = (f"{time.strftime('%H:%M:%S', time.localtime(p[0]))}   "
                f"↓ {fmt_rate(p[1])}   ↑ {fmt_rate(p[2])}")
        tw = self.px(8) * len(text) + self.px(12)
        tx = min(max(px + self.px(8), x0 + self.px(4)), x1 - tw)
        cv.create_rectangle(tx, y0 + self.px(4), tx + tw, y0 + self.px(24),
                            fill=CARD, outline=LINE, tags="hover")
        cv.create_text(tx + tw / 2, y0 + self.px(14), text=text,
                       fill=TEXT, font=self.fp(10), tags="hover")

    # ---------- 导出 / 清空 ----------
    def _export(self):
        start, end = self._bounds()
        label = self.nic_var.get()
        nic = ALL_NIC if label == "全部网卡（合计）" or not label else label
        res = self.store.query(nic, start, end, max_points=1000000)
        if not res["points"]:
            self.app._toast("该时段没有可导出的数据", "err")
            return
        path = filedialog.asksaveasfilename(
            title="导出流量统计", defaultextension=".csv",
            initialfile=f"流量统计_{time.strftime('%Y%m%d_%H%M%S')}.csv",
            filetypes=[("CSV 文件", "*.csv")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8-sig", newline="") as f:
                f.write("时间,下行速率(B/s),上行速率(B/s)\n")
                for p in res["points"]:
                    f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(p[0]))},"
                            f"{p[1]:.2f},{p[2]:.2f}\n")
            self.app._toast(f"已导出 {len(res['points'])} 条记录 → {os.path.basename(path)}", "ok")
        except Exception as e:
            self.app._toast(f"导出失败：{e}", "err")

    def _clear(self):
        if not messagebox.askyesno("清空流量历史", "确定清空全部网卡的流量历史吗？此操作不可撤销。"):
            return
        self.store.clear()
        self.store.save(traffic_path(), force=True)
        self.refresh(True)
        self.app._toast("流量历史已清空", "ok")


class ToggleSwitch(tk.Canvas):
    """轻量开关控件：开启为主色、关闭为灰色，点击切换。"""

    def __init__(self, master, px, value=False, command=None, width=40, height=22):
        w, h = px(width), px(height)
        super().__init__(master, width=w, height=h, bg=CARD,
                         highlightthickness=0, bd=0, cursor="hand2")
        self._px = px
        self._sw_w, self._sw_h = w, h
        self.value = bool(value)
        self._command = command
        self._enabled = True
        self.bind("<Button-1>", self._on_click)
        self.draw()

    def draw(self):
        self.delete("all")
        w, h, r = self._sw_w, self._sw_h, self._sw_h / 2
        color = PRIMARY if self.value else "#CBD5E1"
        self.create_oval(0, 0, h, h, fill=color, outline="")
        self.create_oval(w - h, 0, w, h, fill=color, outline="")
        self.create_rectangle(r, 0, w - r, h, fill=color, outline="")
        pad = max(2, self._px(2))
        x1, x2 = (w - h + pad, w - pad) if self.value else (pad, h - pad)
        self.create_oval(x1, pad, x2, h - pad, fill="white", outline="")

    def set(self, value):
        self.value = bool(value)
        self.draw()

    def enable(self, on=True):
        self._enabled = on
        self.configure(cursor="hand2" if on else "arrow")

    def _on_click(self, event):
        if self._enabled and self._command:
            self._command(not self.value)


class ProxyPanel:
    """当前代理检查：主界面一行常显状态；详细字段与检测明细在独立弹窗中展示。"""

    FIELDS = (("inet", "系统代理"), ("override", "绕过列表"), ("pac", "PAC / 自动检测"),
              ("winhttp", "WinHTTP"), ("env", "环境变量"), ("effective", "生效代理"))

    def __init__(self, parent, app):
        self.app = app
        self.fp, self.px = app.fp, app.px
        self.settings = None
        self._sig = None
        self._checking = False
        self._poll_ms = 20000
        self._detail = None
        self._res = None
        self._full = {}
        self._switching = False

        outer = tk.Frame(parent, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        outer.pack(fill="x", pady=(self.px(8), 0))
        self.outer = outer

        head = tk.Frame(outer, bg=CARD)
        head.pack(fill="x", padx=self.px(16), pady=(self.px(8), 0))
        self.head = head
        tk.Label(head, text="当前代理", bg=CARD, fg=TEXT,
                 font=self.fp(12, True)).pack(side="left")
        self.lbl_mode = tk.Label(head, text="—", bg=ROW_ALT, fg=MUTED,
                                 font=self.fp(10, True), padx=self.px(8), pady=self.px(2))
        self.lbl_mode.pack(side="left", padx=(self.px(10), 0))
        self.lbl_sum = tk.Label(head, text="", bg=CARD, fg=TEXT, font=self.fp(10))
        self.lbl_sum.pack(side="left", padx=(self.px(10), 0))
        self.lbl_brief = tk.Label(head, text="", bg=CARD, fg=MUTED, font=self.fp(10, True))
        self.lbl_brief.pack(side="left", padx=(self.px(10), 0))

        # 右侧：系统代理开关 + 原有按钮
        sw_box = tk.Frame(head, bg=CARD)
        sw_box.pack(side="right")
        self.lbl_sw = tk.Label(sw_box, text="代理开关", bg=CARD, fg=TEXT, font=self.fp(10))
        self.lbl_sw.pack(side="left", padx=(0, self.px(6)))
        self.sw = ToggleSwitch(sw_box, self.px, value=False, command=self._toggle_switch)
        self.sw.pack(side="left")
        self.btn_check = ttk.Button(head, text="检查代理", style="Primary.TButton",
                                    command=self.check)
        self.btn_check.pack(side="right", padx=(0, self.px(12)))
        self.btn_detail = ttk.Button(head, text="详情", width=6, command=self._open_detail)
        self.btn_detail.pack(side="right", padx=(0, self.px(8)))
        ttk.Button(head, text="刷新", width=6,
                   command=lambda: self.refresh_config(True)).pack(
                       side="right", padx=(0, self.px(8)))

        # 先用不调用 netsh 的快速读取解析状态徽章，避免「检测中」迟迟不消失
        self.app.root.after(150, lambda: self.refresh_config(False))
        self.app.root.after(1500, lambda: self.refresh_config(True))
        self.app.root.after(self._poll_ms, self._poll)

    # ---------- 工具 ----------
    @staticmethod
    def _short(v, n=30):
        v = str(v or "—").replace("\n", " ")
        return v if len(v) <= n else v[:n - 1] + "…"

    def _set(self, key, value):
        self._full[key] = str(value or "—")
        if self._detail is not None and self._detail.winfo_exists():
            self.d_vars[key].set(self._full[key])

    def _async(self, fn, done):
        def worker():
            try:
                payload = fn()
            except Exception as e:
                payload = {"error": str(e)}
            try:
                self.app.root.after(0, lambda: done(payload))
            except Exception:
                pass
        threading.Thread(target=worker, daemon=True).start()

    # ---------- 配置显示 ----------
    def refresh_config(self, with_winhttp=True):
        self._async(lambda: proxyinfo.read_settings(with_winhttp), self._apply_settings)

    def _apply_settings(self, st):
        try:
            if not self.outer.winfo_exists():
                return          # 窗口已重建（如最大化缩放），旧面板的异步结果直接丢弃
        except Exception:
            return
        if not isinstance(st, dict) or "error" in st:
            self.lbl_mode.configure(text="读取失败", bg=ROW_ALT, fg=ERR)
            return
        if self.settings and not st.get("winhttp"):
            st["winhttp"] = self.settings.get("winhttp", "—")
        self.settings = st
        self._sig = proxyinfo.signature(st)

        kind = st["kind"]
        if kind in ("manual", "pac", "auto"):
            bg, fg = PRIMARY_BG, PRIMARY
        elif kind == "env":
            bg, fg = "#FFF4E5", WARN
        else:
            bg, fg = ROW_ALT, MUTED
        self.lbl_mode.configure(text=st["mode"], bg=bg, fg=fg)

        # 开关与系统代理真实状态保持同步（切换进行中时不回写，避免抖动）
        if not self._switching:
            self.sw.set(st["enabled"])

        if st["enabled"]:
            inet = st["server"] or "已启用（未设置地址）"
        elif st["server"]:
            inet = "未启用 · 保留 " + st["server"]
        else:
            inet = "未启用"
        pac = st["pac"] or ("自动检测 (WPAD)" if st["auto_detect"] else "—")
        env = (f"{st['env'].get('_source', 'HTTP_PROXY')}={st['env_proxy']}"
               if st["env_proxy"] else "未设置")
        eff = (f"{st['effective_source']} · {st['effective']}"
               if st["effective"] else "无")
        for key, value in (("inet", inet), ("override", st["override"]),
                           ("pac", pac), ("winhttp", st["winhttp"]),
                           ("env", env), ("effective", eff)):
            self._set(key, value)
        self.lbl_sum.configure(text=self._short(
            "生效 " + eff if st["effective"] else "无生效代理（未配代理的程序将直连）", 44))
        self._sync_detail_header()

    # ---------- 系统代理开关 ----------
    def _toggle_switch(self, want_on):
        if self._switching:
            return
        self._switching = True
        self.sw.enable(False)
        self.sw.set(want_on)  # 先给出即时反馈

        def work():
            return proxyinfo.set_enabled(want_on)

        def done(res):
            self._switching = False
            try:
                self.sw.enable(True)
            except Exception:
                pass
            ok = isinstance(res, tuple) and res[0]
            msg = res[1] if isinstance(res, tuple) else "操作失败"
            if not ok:
                self.app._toast(msg, "err")
            else:
                self.app._toast(msg, "ok")
            # 以系统真实状态为准回读，避免开关显示与实际不一致
            self.refresh_config(True)

        self._async(work, done)

    def _poll(self):
        try:
            if not self.outer.winfo_exists():
                return
        except Exception:
            return

        def done(st):
            try:
                if isinstance(st, dict) and "error" not in st:
                    if self.settings and not st.get("winhttp"):
                        st["winhttp"] = self.settings.get("winhttp", "—")
                    if proxyinfo.signature(st) != self._sig:
                        self._apply_settings(st)
                if self.outer.winfo_exists():
                    self.app.root.after(self._poll_ms, self._poll)
            except Exception:
                pass
        self._async(lambda: proxyinfo.read_settings(False), done)

    # ---------- 连通性检查 ----------
    def check(self):
        if self._checking:
            return
        self._checking = True
        self._check_seq = getattr(self, "_check_seq", 0) + 1
        seq = self._check_seq
        self.btn_check.configure(state="disabled", text="检查中…")
        self.lbl_brief.configure(text="检查中…", fg=MUTED)
        self._res = None
        if self._detail is not None and self._detail.winfo_exists():
            self.d_result.configure(text="正在检测代理端口、出网连通性与出口 IP…", fg=MUTED)
            self.d_detail.configure(text="")
            self.d_others.configure(text="")
        # 兜底：万一后台线程异常终止未回调，25 秒后强制恢复，避免一直停在「检查中」
        self.app.root.after(25000, lambda: self._check_watchdog(seq))

        def work():
            st = proxyinfo.read_settings(True)
            return {"settings": st, "result": proxyinfo.check(st)}

        def done(payload):
            if seq != self._check_seq:
                return
            self._checking = False
            try:
                self.btn_check.configure(state="normal", text="检查代理")
            except Exception:
                pass
            if "error" in payload:
                self.lbl_brief.configure(text="检查失败", fg=ERR)
                self._res = {"level": "err", "note": "检查失败：" + payload["error"],
                             "error": payload["error"]}
                self._sync_detail_result()
                return
            self._apply_settings(payload["settings"])
            self._res = payload["result"]
            self._sync_detail_result()

        self._async(work, done)

    def _check_watchdog(self, seq):
        """检查超时兜底：恢复按钮与状态，提示用户重试。"""
        if not self._checking or seq != getattr(self, "_check_seq", 0):
            return
        self._checking = False
        self._check_seq += 1
        try:
            self.btn_check.configure(state="normal", text="检查代理")
            self.lbl_brief.configure(text="检查超时，请重试", fg=WARN)
        except Exception:
            pass
        self._res = {"level": "err", "note": "检查超时，请重试", "error": "timeout"}
        self._sync_detail_result()

    def _apply_check_result_labels(self, res):
        colors = {"ok": OK, "warn": WARN, "err": ERR}
        self.lbl_brief.configure(text=self._short(res["note"], 36),
                                 fg=colors.get(res["level"], MUTED))

    # ---------- 详情弹窗 ----------
    def _open_detail(self):
        if self._detail is not None and self._detail.winfo_exists():
            self._detail.deiconify()
            self._detail.lift()
            return
        win = tk.Toplevel(self.app.root)
        win.title("当前代理 — 详细信息")
        win.configure(bg=CARD)
        win.transient(self.app.root)
        w, h = self.px(680), self.px(470)
        win.geometry(f"{w}x{h}")
        win.resizable(False, False)
        try:
            ico = resource_path("icon.ico")
            if os.path.exists(ico):
                win.iconbitmap(ico)
        except Exception:
            pass
        self._detail = win
        self.d_vars = {k: tk.StringVar(value="—") for k, _ in self.FIELDS}

        top = tk.Frame(win, bg=CARD)
        top.pack(fill="x", padx=self.px(18), pady=(self.px(14), 0))
        tk.Label(top, text="代理配置", bg=CARD, fg=TEXT,
                 font=self.fp(13, True)).pack(side="left")
        self.d_mode = tk.Label(top, text="—", bg=PRIMARY_BG, fg=PRIMARY,
                               font=self.fp(10, True), padx=self.px(8), pady=self.px(2))
        self.d_mode.pack(side="left", padx=(self.px(12), 0))
        self.d_eff = tk.Label(top, text="", bg=CARD, fg=TEXT, font=self.fp(11), anchor="w")
        self.d_eff.pack(side="left", padx=(self.px(12), 0))

        grid = tk.Frame(win, bg=CARD)
        grid.pack(fill="both", expand=True, padx=self.px(18), pady=(self.px(10), 0))
        for i, (key, title) in enumerate(self.FIELDS):
            cell = tk.Frame(grid, bg=ROW_ALT, highlightthickness=1, highlightbackground=LINE)
            cell.grid(row=i // 2, column=i % 2, sticky="nsew",
                      padx=(0 if i % 2 == 0 else self.px(8), 0), pady=(0, self.px(8)))
            tk.Label(cell, text=title, bg=ROW_ALT, fg=MUTED,
                     font=self.fp(10), anchor="w").pack(
                         fill="x", padx=self.px(9), pady=(self.px(5), 0))
            tk.Label(cell, textvariable=self.d_vars[key], bg=ROW_ALT, fg=TEXT,
                     font=self.fp(10), wraplength=self.px(280), justify="left",
                     anchor="w").pack(fill="x", padx=self.px(9), pady=(0, self.px(6)))
        grid.columnconfigure(0, weight=1)
        grid.columnconfigure(1, weight=1)

        resbox = tk.Frame(win, bg=CARD)
        resbox.pack(fill="x", padx=self.px(18))
        self.d_result = tk.Label(resbox, text="尚未检查 — 点击主面板「检查代理」",
                                 bg=CARD, fg=MUTED, font=self.fp(11, True), anchor="w")
        self.d_result.pack(fill="x")
        self.d_detail = tk.Label(resbox, text="", bg=CARD, fg=MUTED,
                                 font=self.fp(10), anchor="w", wraplength=self.px(620),
                                 justify="left")
        self.d_detail.pack(fill="x")
        self.d_others = tk.Label(resbox, text="", bg=CARD, fg=MUTED,
                                 font=self.fp(10), anchor="w", wraplength=self.px(620),
                                 justify="left")
        self.d_others.pack(fill="x")

        tk.Label(win, text="只读检测，不修改系统代理；出口 IP 仅在本机显示，不写入配置文件。",
                 bg=CARD, fg=MUTED, font=self.fp(10), anchor="w").pack(
                     fill="x", padx=self.px(18), pady=(self.px(6), self.px(12)))

        win.bind("<Destroy>", self._on_detail_destroy)
        self._sync_detail_header()
        self._sync_detail_result()

    def _on_detail_destroy(self, event):
        if event.widget is self._detail:
            self._detail = None

    def _sync_detail_header(self):
        if self._detail is None or not self._detail.winfo_exists():
            return
        st = self.settings
        if not st:
            return
        kind = st["kind"]
        if kind in ("manual", "pac", "auto"):
            bg, fg = PRIMARY_BG, PRIMARY
        elif kind == "env":
            bg, fg = "#FFF4E5", WARN
        else:
            bg, fg = ROW_ALT, MUTED
        self.d_mode.configure(text=st["mode"], bg=bg, fg=fg)
        self.d_eff.configure(text=self._full.get("effective", "—"))
        for key in self.d_vars:
            self.d_vars[key].set(self._full.get(key, "—"))

    def _sync_detail_result(self):
        try:
            if not self.outer.winfo_exists():
                return
        except Exception:
            return
        res = self._res
        if not res:
            return
        self._apply_check_result_labels(res)
        if self._detail is None or not self._detail.winfo_exists():
            return
        if res.get("error"):
            self.d_result.configure(text=res["error"], fg=ERR)
            return
        self._apply_check_result_labels(res)
        colors = {"ok": OK, "warn": WARN, "err": ERR}
        self.d_result.configure(text=res["note"], fg=colors.get(res["level"], MUTED))
        bits = []
        if res.get("target"):
            bits.append(f"{res['source']} {res['target']}")
            bits.append("端口可达 %d ms" % round(res["tcp_ms"]) if res["tcp_ok"] else "端口不可达")
            bits.append("代理出口 " + (res["proxy_ip"] or "获取失败"))
        bits.append("直连出口 " + (res["direct_ip"] or "不可用"))
        bits.append("检测于 " + res["checked_at"])
        self.d_detail.configure(text=" · ".join(bits))
        others = res.get("others") or []
        if others:
            parts = []
            for c in others:
                state = "可达 %d ms" % round(c["ms"]) if c["ok"] else "不可达"
                parts.append("%s %s %s" % (c["label"], c["addr"], state))
            self.d_others.configure(text="其他候选：" + " · ".join(parts))
        else:
            self.d_others.configure(text="")


class Collector(threading.Thread):
    """后台采集线程，避免阻塞界面。"""

    def __init__(self, app):
        super().__init__(daemon=True)
        self.app = app
        self.stop_evt = threading.Event()
        self._prev_io = {}
        self._prev_t = None

    def run(self):
        while not self.stop_evt.is_set():
            started = time.time()
            if not self.app.paused:
                try:
                    self.app.push_snapshot(self._collect())
                except Exception as exc:  # 采集失败不应终止线程
                    self.app.push_error(str(exc))
            self.stop_evt.wait(max(0.3, self.app.interval - (time.time() - started)))

    def _collect(self):
        import psutil

        adapters = netinfo.get_adapters()
        ports = netinfo.get_ports()
        try:
            io = psutil.net_io_counters(pernic=True)
        except Exception:
            io = {}
        now = time.time()
        dt = (now - self._prev_t) if self._prev_t else 0
        rates = {}
        for name, c in io.items():
            prev = self._prev_io.get(name)
            if prev and dt > 0:
                rates[name] = (max(0.0, (c.bytes_recv - prev.bytes_recv) / dt),
                               max(0.0, (c.bytes_sent - prev.bytes_sent) / dt))
            else:
                rates[name] = (0.0, 0.0)
        self._prev_io = io
        self._prev_t = now
        io_totals = {name: (c.bytes_recv, c.bytes_sent) for name, c in io.items()}
        return {"adapters": adapters, "ports": ports, "rates": rates,
                "io_totals": io_totals, "ts": now}


class App:
    # 小窗设计尺寸（未乘 DPI）；窗口最大化/全屏时按可用空间等比放大整个界面
    BASE_W, BASE_H = 1240, 880

    def __init__(self, root):
        self.root = root
        self._dpi_scale = max(1.0, root.winfo_fpixels("1i") / 96.0)
        self.scale = self._dpi_scale
        self._ui_factor = 1.0       # 相对小窗设计的界面缩放倍数（最大化时 >1）
        self._resize_job = None
        self._rebuilding = False
        self._ui_ready = False
        self.snap = None
        self.adapters = []
        self.ports = []
        self.rates = {}
        self.last_ts = None
        self.paused = False
        self.interval = 2.0
        self.select_guid = None
        self._metric_dirty = False
        self.switch_cfg = {}
        self.switch_mode = "unknown"
        self._switching = False
        self._last_switch_ms = 0.0
        self.health = {}           # {"wan": (是否通, 说明), "lan": (...)}
        self._health_miss = {}     # 连续失败计数，用于抗抖动
        self._health_busy = False
        self.display_state = "switching"
        self._busy = False
        self._port_sig = None
        self._ad_sig = None
        self._error_shown = False

        self.q = queue.Queue()
        self.probe_q = queue.Queue()
        self.probes = []
        self._probe_seq = 0
        self._probing = set()

        self.ip_items = []
        self._ip_seq = 0
        self.ip_q = queue.Queue()
        self.auto_check = True

        # 流量历史（跨启动持久化）
        self.traffic = TrafficStore()
        self.traffic.load(traffic_path())
        self._traffic_panels = []
        self._traffic_zoom = None

        # USB 网卡流量监控与报警
        self.usb_cfg = {"enabled": True, "nic": "", "period": "month",
                        "value": 10.0, "unit": "GB"}
        self._usb_alarm_key = None
        self._usb_panel_linked = False
        self._usb_nic_sig = None
        self._usb_bar_state = (0.0, PRIMARY)

        self.admin = is_admin()

        self.root.title(f"{APP_NAME} v{APP_VER}")
        self.root.configure(bg=BG)
        self._set_icon()
        w, h = self.px(1240), self.px(880)
        sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
        self.root.geometry(f"{min(w, sw - 60)}x{min(h, sh - 90)}+{(sw - min(w, sw - 60)) // 2}+{max(20, (sh - min(h, sh - 90)) // 2 - 30)}")
        self.root.minsize(self.px(1000), self.px(640))

        self._build_style()
        self._load_config()
        self.var_interval = tk.StringVar(
            value=f"{int(self.interval)} 秒" if int(self.interval) in (1, 2, 3, 5) else "2 秒")
        self._build_ui()
        self._refresh_probe_table()
        self._ui_ready = True
        self.root.bind("<Configure>", self._on_root_configure, add="+")

        self.collector = Collector(self)
        self.collector.start()
        self._tick()
        self._auto_probe()
        self._auto_check_loop()
        self.root.after(5000, self._sync_nrpt_loop)
        self.root.after(1200, self._probe_health_loop)
        self.root.after(20000, self._health_loop)
        threading.Thread(target=netinfo.warm_ps, daemon=True).start()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ---------- 尺寸/字体辅助 ----------
    def px(self, v):
        return int(round(v * self.scale))

    def fp(self, size, bold=False):
        return (FONT, -self.px(size), "bold" if bold else "normal")

    # ---------- 最大化/全屏时整体等比缩放 ----------
    def _on_root_configure(self, ev):
        """窗口尺寸变化（含点最大化/缩放按钮）后延迟判定是否需要等比缩放。"""
        if ev.widget is not self.root:
            return
        if self._rebuilding or not self._ui_ready:
            return
        if self._resize_job is not None:
            try:
                self.root.after_cancel(self._resize_job)
            except Exception:
                pass
        self._resize_job = self.root.after(220, self._apply_window_scale)

    def _target_ui_factor(self):
        """按窗口当前尺寸计算整体缩放倍数；小窗/空间不足时保持 1.0。"""
        try:
            w, h = self.root.winfo_width(), self.root.winfo_height()
        except Exception:
            return 1.0
        if w <= 1 or h <= 1:
            return 1.0
        fw = w / (self.BASE_W * self._dpi_scale)
        fh = h / (self.BASE_H * self._dpi_scale)
        f = min(fw, fh)
        if f < 1.06:            # 死区：略大于设计尺寸不重建，避免边界抖动
            return 1.0
        return f

    def _apply_window_scale(self):
        self._resize_job = None
        if self._rebuilding or not self._ui_ready:
            return
        factor = self._target_ui_factor()
        if abs(factor - self._ui_factor) < 0.02:
            return
        self._rebuild_for_scale(factor)

    def _rebuild_for_scale(self, factor):
        """按新倍数重建主界面：字体、控件、间距、表格行高全部等比缩放。"""
        self._rebuilding = True
        try:
            prev_tab = max(0, getattr(self, "_tab_idx", 0))
            try:
                zoom_was_open = bool(self._traffic_zoom is not None
                                     and self._traffic_zoom.winfo_exists())
            except Exception:
                zoom_was_open = False
            self._ui_factor = factor
            self.scale = self._dpi_scale * factor
            # 关闭并销毁旧界面（旧 ProxyPanel 的异步回调会检测控件已销毁而安全退出）
            self.proxy_panel = None
            for child in list(self.root.winfo_children()):
                try:
                    child.destroy()
                except Exception:
                    pass
            self._traffic_panels = []
            self._traffic_zoom = None
            self._tab_idx = -1
            self._tab_hover = -1
            self._ad_sig = None
            self._port_sig = None
            self._usb_nic_sig = None
            self.root.minsize(self.px(1000), self.px(640))
            self._build_style()
            self._build_ui()
            # 用已有数据刷新各页签，避免重建后短暂空白
            self._render_adapters()
            self._render_ports(force=True)
            self._render_ip_table()
            self._refresh_probe_table()
            self._update_status()
            self._update_switch_ui()
            if prev_tab != 0:
                self._select_tab(prev_tab)
            if zoom_was_open:
                self.open_traffic_zoom()
        finally:
            self._rebuilding = False

    def _set_icon(self):
        try:
            ico = resource_path("icon.ico")
            if os.path.exists(ico):
                self.root.iconbitmap(ico)
        except Exception:
            pass

    # ---------- 样式 ----------
    def _build_style(self):
        st = ttk.Style(self.root)
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        st.configure(".", font=self.fp(12), background=BG, foreground=TEXT)
        st.configure("TFrame", background=BG)
        st.configure("Card.TFrame", background=CARD)
        st.configure("TLabel", background=BG, foreground=TEXT, font=self.fp(12))
        st.configure("Card.TLabel", background=CARD, foreground=TEXT)
        st.configure("Muted.TLabel", background=BG, foreground=MUTED, font=self.fp(11))
        st.configure("CardMuted.TLabel", background=CARD, foreground=MUTED, font=self.fp(11))
        st.configure("Title.TLabel", background=CARD, foreground=TEXT, font=self.fp(17, True))
        st.configure("H2.TLabel", background=CARD, foreground=TEXT, font=self.fp(12, True))

        st.configure("TButton", font=self.fp(12), padding=(self.px(12), self.px(6)),
                     background="#F4F6F9", foreground=TEXT, borderwidth=1,
                     bordercolor=LINE, focusthickness=0, relief="flat")
        st.map("TButton",
               background=[("active", "#E9EEF5"), ("disabled", "#F4F6F9")],
               foreground=[("disabled", "#A9B4C2")],
               bordercolor=[("active", "#CBD5E1")])

        st.configure("Primary.TButton", background=PRIMARY, foreground="white",
                     bordercolor=PRIMARY, font=self.fp(12, True))
        st.map("Primary.TButton",
               background=[("active", PRIMARY_DK), ("disabled", "#A9C6C1")],
               bordercolor=[("active", PRIMARY_DK), ("disabled", "#A9C6C1")])

        st.configure("Ghost.TButton", background=CARD, foreground=PRIMARY,
                     bordercolor="#CFE3DF", font=self.fp(12))
        st.map("Ghost.TButton", background=[("active", PRIMARY_BG)])

        st.configure("TEntry", fieldbackground=CARD, bordercolor="#CBD5E1",
                     lightcolor="#CBD5E1", darkcolor="#CBD5E1",
                     insertcolor=TEXT, padding=(self.px(7), self.px(5)), font=self.fp(12))
        st.map("TEntry", bordercolor=[("focus", PRIMARY)], lightcolor=[("focus", PRIMARY)])

        st.configure("TCombobox", fieldbackground=CARD, background=CARD, bordercolor="#CBD5E1",
                     arrowcolor=MUTED, padding=(self.px(6), self.px(4)), font=self.fp(12))
        st.map("TCombobox", fieldbackground=[("readonly", CARD)], bordercolor=[("focus", PRIMARY)])
        self.root.option_add("*TCombobox*Listbox.font", self.fp(12))
        self.root.option_add("*TCombobox*Listbox.background", CARD)
        self.root.option_add("*TCombobox*Listbox.selectBackground", PRIMARY_BG)
        self.root.option_add("*TCombobox*Listbox.selectForeground", PRIMARY_DK)

        st.configure("TCheckbutton", background=CARD, foreground=TEXT, font=self.fp(12),
                     indicatorcolor=CARD, focuscolor=BG)
        st.map("TCheckbutton", indicatorcolor=[("selected", PRIMARY)],
               background=[("active", CARD)])

        st.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(0, 0, 0, 0))
        st.configure("TNotebook.Tab", background=BG, foreground=MUTED, borderwidth=0,
                     padding=(self.px(18), self.px(9)), font=self.fp(12))
        st.map("TNotebook.Tab",
               background=[("selected", CARD)],
               foreground=[("selected", PRIMARY)],
               font=[("selected", self.fp(12, True))],
               expand=[("selected", (0, 0, 0, 0))])

        st.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=TEXT,
                     borderwidth=0, rowheight=self.px(29), font=self.fp(12))
        st.configure("Treeview.Heading", background="#F5F8FB", foreground="#5C6B7E",
                     relief="flat", borderwidth=0, font=self.fp(11, True),
                     padding=(self.px(8), self.px(7)))
        st.map("Treeview.Heading", background=[("active", "#EBF1F7")])
        st.map("Treeview", background=[("selected", PRIMARY_BG)],
               foreground=[("selected", PRIMARY_DK)])

        st.configure("Slim.Vertical.TScrollbar", background="#D8E0E9", troughcolor=CARD,
                     borderwidth=0, arrowsize=self.px(11), width=self.px(9),
                     relief="flat", arrowcolor=MUTED)
        st.map("Slim.Vertical.TScrollbar", background=[("active", "#C3CEDB")])

    # ---------- 界面 ----------
    def _build_ui(self):
        self._build_header()
        self.statusbar = tk.Frame(self.root, bg=CARD, height=self.px(32))
        self.statusbar.pack(side="bottom", fill="x")
        self.statusbar.pack_propagate(False)
        tk.Frame(self.statusbar, bg=LINE, height=1).place(x=0, y=0, relwidth=1)

        self.lbl_stat_left = tk.Label(self.statusbar, bg=CARD, fg=MUTED, font=self.fp(11), anchor="w")
        self.lbl_stat_left.pack(side="left", padx=self.px(22))
        self.lbl_stat_right = tk.Label(self.statusbar, bg=CARD, fg=MUTED, font=self.fp(11), anchor="e")
        self.lbl_stat_right.pack(side="right", padx=self.px(22))

        body = tk.Frame(self.root, bg=BG)
        body.pack(fill="both", expand=True)
        self._build_tabbar(body)

        self.tab_ad = tk.Frame(self._page_holder, bg=BG)
        self.tab_ip = tk.Frame(self._page_holder, bg=BG)
        self.tab_port = tk.Frame(self._page_holder, bg=BG)
        self.tab_probe = tk.Frame(self._page_holder, bg=BG)
        self.tab_usb = tk.Frame(self._page_holder, bg=BG)
        self._tab_pages = [self.tab_ad, self.tab_ip, self.tab_port,
                           self.tab_probe, self.tab_usb]

        self._build_tab_adapters()
        self._build_tab_ip()
        self._build_tab_ports()
        self._build_tab_probe()
        self._build_tab_usb()
        self._select_tab(0)

    def _build_tabbar(self, parent):
        self._tab_idx = -1
        self._tab_hover = -1
        titles = ["网卡与 IP", "IP 连通检测", "端口状态", "端口探活", "流量监控"]

        self._tabbar_h = self.px(68)
        cv = tk.Canvas(parent, bg=BG, height=self._tabbar_h, highlightthickness=0,
                       bd=0, cursor="hand2")
        cv.pack(fill="x", padx=self.px(18))
        self._tabbar = cv

        f_big = tkfont.Font(font=self.fp(15, True))
        gap = self.px(3)
        self._tab_cards = []
        x = 0
        for i, title in enumerate(titles):
            w = f_big.measure(title) + self.px(46)
            self._tab_cards.append({"idx": i, "x": x, "w": w, "title": title})
            x += w + gap
        self._tabbar_end = x

        cv.bind("<Button-1>", self._on_tab_click)
        cv.bind("<Motion>", self._on_tab_motion)
        cv.bind("<Leave>", lambda e: self._set_tab_hover(-1))
        cv.bind("<Configure>", lambda e: self._redraw_tabs())

        self._page_holder = tk.Frame(parent, bg=BG)
        self._page_holder.pack(fill="both", expand=True,
                               padx=self.px(18), pady=(self.px(2), self.px(12)))
        self._redraw_tabs()

    # ---------- 页签：抽牌效果（尖角，与整体扁平风格一致） ----------
    def _draw_card(self, cv, card, selected):
        x, w = card["x"], card["w"]
        h = self._tabbar_h
        hover = self._tab_hover == card["idx"]
        band = self.px(4)
        if selected:
            # 抽出的牌：更高、正立、白底，底部压住基线，与内容区衔接
            y1 = h - self.px(60)
            cv.create_rectangle(x + 1, y1, x + w - 1, h, fill=CARD, outline="#C3D1E1")
            # 顶部主色条（整张牌宽） + 左右 1px 竖边
            cv.create_rectangle(x + 1, y1, x + w - 1, y1 + band,
                                fill=PRIMARY, outline=PRIMARY)
            cv.create_line(x + 1, y1, x + 1, h, fill="#C3D1E1")
            cv.create_line(x + w - 1, y1, x + w - 1, h, fill="#C3D1E1")
            # 底边不封口，让抽出的牌与下方内容区连成一体
            cv.create_rectangle(x + 2, h - 1, x + w - 2, h, fill=CARD, outline=CARD)
            cv.create_text(x + w / 2, (y1 + band + h) / 2, text=card["title"],
                           fill=PRIMARY, font=self.fp(15, True))
        else:
            # 未抽出的牌：矮一截沉在下面，悬停时向上抽起一点
            lift = self.px(5) if hover else 0
            y1 = h - self.px(28) - lift
            fill = "#DEE7F2" if hover else "#D3DDEA"
            cv.create_rectangle(x + 2, y1, x + w - 2, h - 1, fill=fill, outline="#B7C7DA")
            cv.create_text(x + w / 2, (y1 + h - 1) / 2, text=card["title"],
                           fill="#44566D" if hover else "#6B7B91",
                           font=self.fp(12, hover))

    def _redraw_tabs(self):
        cv = self._tabbar
        if not cv.winfo_exists():
            return
        cv.delete("all")
        w = cv.winfo_width()
        h = self._tabbar_h
        if w <= 1:
            return
        cv.create_line(0, h - 1, w, h - 1, fill=LINE)
        for card in self._tab_cards:
            if card["idx"] != self._tab_idx:
                self._draw_card(cv, card, False)
        if 0 <= self._tab_idx < len(self._tab_cards):
            self._draw_card(cv, self._tab_cards[self._tab_idx], True)

    def _tab_hit(self, x):
        for card in self._tab_cards:
            if card["x"] <= x < card["x"] + card["w"]:
                return card["idx"]
        return -1

    def _on_tab_click(self, ev):
        idx = self._tab_hit(ev.x)
        if idx >= 0:
            self._select_tab(idx)

    def _on_tab_motion(self, ev):
        self._set_tab_hover(self._tab_hit(ev.x))

    def _set_tab_hover(self, idx):
        if idx != self._tab_hover:
            self._tab_hover = idx
            self._redraw_tabs()

    def _select_tab(self, idx):
        if idx == self._tab_idx:
            return
        self._tab_idx = idx
        for i, page in enumerate(self._tab_pages):
            if i == idx:
                page.pack(fill="both", expand=True)
            else:
                page.pack_forget()
        self._redraw_tabs()
        if idx == 4 and hasattr(self, "usb_stats"):
            self._update_usb_monitor()

    def _build_header(self):
        head = tk.Frame(self.root, bg=CARD, height=self.px(70))
        head.pack(fill="x")
        head.pack_propagate(False)

        left = tk.Frame(head, bg=CARD)
        left.pack(side="left", fill="y", padx=self.px(22))
        tk.Label(left, text=APP_NAME, bg=CARD, fg=TEXT, font=self.fp(17, True)).pack(anchor="w", pady=(self.px(12), 0))
        tk.Label(left, text=f"适配器 · IP 连通 · 端口 · 跃点数 · 流量监控    实时监控   ·   v{APP_VER}",
                 bg=CARD, fg=MUTED, font=self.fp(11)).pack(anchor="w")

        right = tk.Frame(head, bg=CARD)
        right.pack(side="right", fill="y", padx=self.px(22))

        badge_bg = PRIMARY_BG if self.admin else "#FDF1E3"
        badge_fg = PRIMARY_DK if self.admin else WARN
        badge_txt = "管理员模式" if self.admin else "受限模式 · 点击提权"
        self.badge = tk.Label(right, text=badge_txt, bg=badge_bg, fg=badge_fg,
                              font=self.fp(11, True), padx=self.px(10), pady=self.px(4), cursor="hand2")
        self.badge.pack(side="right", pady=(self.px(19), 0))
        if not self.admin:
            self.badge.bind("<Button-1>", lambda e: self._elevate())

        self.btn_pause = ttk.Button(right, text="暂停", width=6, command=self._toggle_pause)
        self.btn_pause.pack(side="right", padx=(self.px(8), self.px(10)), pady=(self.px(18), 0))

        cb = ttk.Combobox(right, textvariable=self.var_interval, values=["1 秒", "2 秒", "3 秒", "5 秒"],
                          width=6, state="readonly")
        cb.pack(side="right", pady=(self.px(18), 0))
        cb.bind("<<ComboboxSelected>>", self._on_interval)

        ttk.Label(right, text="刷新间隔", style="CardMuted.TLabel").pack(side="right", padx=(self.px(10), self.px(6)), pady=(self.px(19), 0))

        ttk.Button(right, text="立即刷新", command=self._force_refresh).pack(
            side="right", padx=(0, self.px(8)), pady=(self.px(18), 0))

        tk.Frame(self.root, bg=LINE, height=1).pack(fill="x")

    # --- Tab1 顶部：内外网一键切换 ---
    def _build_switch_bar(self, tab):
        bar = tk.Frame(tab, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        bar.pack(fill="x", pady=(0, self.px(10)))

        row = tk.Frame(bar, bg=CARD)
        row.pack(fill="x", padx=self.px(16), pady=(self.px(11), 0))
        tk.Label(row, text="内外网优先", bg=CARD, fg=TEXT, font=self.fp(12, True)).pack(side="left")
        self.btn_switch = ttk.Button(row, text="检测中…", style="Primary.TButton", width=16,
                                     command=self._toggle_mode)
        self.btn_switch.pack(side="left", padx=(self.px(14), self.px(8)))
        self.btn_repair = ttk.Button(row, text="修复网络", width=9, command=self._repair_network)
        self.btn_repair.pack(side="left", padx=(0, self.px(12)))
        self.lbl_mode = tk.Label(row, text="", bg=CARD, fg=MUTED, font=self.fp(12, True))
        self.lbl_mode.pack(side="left")
        self.lbl_switch_info = tk.Label(row, text="", bg=CARD, fg=MUTED, font=self.fp(11))
        self.lbl_switch_info.pack(side="right")

        # 说明区：默认展开，可收起（状态记在 config.json 的 hint_open）
        self.lbl_hint_toggle = tk.Label(bar, text="", bg=CARD, fg=MUTED, font=self.fp(11),
                                        cursor="hand2")
        self.lbl_hint_toggle.pack(side="top", anchor="w", padx=self.px(16),
                                  pady=(self.px(6), 0))
        self.lbl_hint_toggle.bind("<Button-1>", lambda _e: self._toggle_hint())

        self.lbl_hint = tk.Label(
            bar, text="状态判定：外网检测（默认 baidu.com）通过才显示「外网优先」，内网检测（默认 coa.crrcgc.cc）通过才显示「内网优先」，"
                      "都不满足（含刚切换未出结果）显示「切换中」；地址见 config.json 的 switch.wan_check / switch.lan_check，每 8 秒探测一次。"
                      "切换原理：优先网卡跃点 10、另一张 100（只改 IPv4 默认路由，直连网段与静态路由不受影响），其他网卡跃点若挤进前二会抬到 101；"
                      "跃点由 IP Helper 直写，切换后清空目的缓存与 DNS 缓存（只改跃点会留着旧网关的下一跳缓存，表现为「显示已切换、实际还走老网卡」）；"
                      "switch.lan_domains 配置的后缀在内网优先时经内网 DNS 解析（NRPT），切回外网优先自动恢复。",
            bg=CARD, fg=MUTED, font=self.fp(11), anchor="w",
            wraplength=self.px(1180), justify="left")
        self._render_hint()

    def _render_hint(self):
        """展开/收起状态判定说明。"""
        open_ = getattr(self, "_hint_open", True)
        if open_:
            self.lbl_hint_toggle.configure(text="▲ 收起状态判定说明")
            if not self.lbl_hint.winfo_ismapped():
                self.lbl_hint.pack(fill="x", padx=self.px(16), pady=(self.px(2), self.px(10)))
        else:
            self.lbl_hint_toggle.configure(text="▼ 展开状态判定说明")
            self.lbl_hint.pack_forget()
            self.lbl_hint_toggle.pack_configure(pady=(self.px(6), self.px(8)))

    def _toggle_hint(self):
        self._hint_open = not getattr(self, "_hint_open", True)
        self._render_hint()
        self._save_config()

    # --- Tab1 网卡 ---
    def _build_tab_adapters(self):
        tab = self.tab_ad
        self._build_switch_bar(tab)
        # 当前代理检查（一行常显，详情可展开；放在表格前保证小窗口也可见）
        self.proxy_panel = ProxyPanel(tab, self)
        card = tk.Frame(tab, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        card.pack(fill="both", expand=True)

        cols = [("name", "适配器", 200, "w"), ("state", "状态", 86, "w"), ("fam", "类型", 62, "w"),
                ("ip", "IP 地址", 230, "w"), ("prefix", "前缀", 62, "w"),
                ("gw", "默认网关", 150, "w"), ("metric", "跃点", 64, "center"),
                ("down", "下行", 100, "e"), ("up", "上行", 100, "e")]
        self.tv_ad = ttk.Treeview(card, columns=[c[0] for c in cols], show="headings",
                                  selectmode="browse", height=3)
        for key, title, width, anchor in cols:
            self.tv_ad.heading(key, text=title, anchor=anchor)
            self.tv_ad.column(key, width=self.px(width), anchor=anchor,
                              stretch=(key in ("ip", "gw")))
        self.tv_ad.grid(row=0, column=0, sticky="nsew", padx=(1, 0), pady=1)
        sb = ttk.Scrollbar(card, orient="vertical", command=self.tv_ad.yview,
                           style="Slim.Vertical.TScrollbar")
        sb.grid(row=0, column=1, sticky="ns", pady=1, padx=(0, 1))
        self.tv_ad.configure(yscrollcommand=sb.set)
        card.rowconfigure(0, weight=1)
        card.columnconfigure(0, weight=1)

        for i, bg in ((0, CARD), (1, ROW_ALT)):
            self.tv_ad.tag_configure(f"on{i}", background=bg, foreground=TEXT)
            self.tv_ad.tag_configure(f"off{i}", background=bg, foreground="#9AA6B5")
            self.tv_ad.tag_configure(f"loop{i}", background=bg, foreground="#9AA6B5")
        self.tv_ad.tag_configure("sep", background="#F1F5F9")

        self.tv_ad.bind("<<TreeviewSelect>>", self._on_ad_select)
        self.tv_ad.bind("<Button-3>", self._ad_menu)
        self.tv_ad.bind("<Double-1>", lambda e: self.ent_m4.focus_set())

        # 跃点数配置卡片（单行紧凑布局）
        conf = tk.Frame(tab, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        conf.pack(fill="x", pady=(self.px(10), 0))

        row1 = tk.Frame(conf, bg=CARD)
        row1.pack(fill="x", padx=self.px(16), pady=(self.px(9), 0))
        tk.Label(row1, text="跃点数配置", bg=CARD, fg=TEXT, font=self.fp(12, True)).pack(side="left")
        self.lbl_sel = tk.Label(row1, text="未选择适配器",
                                bg=CARD, fg=MUTED, font=self.fp(11))
        self.lbl_sel.pack(side="left", padx=self.px(10))

        tk.Label(row1, text="IPv4 跃点", bg=CARD, fg=TEXT, font=self.fp(12)).pack(
            side="left", padx=(self.px(12), 0))
        self.var_m4 = tk.StringVar()
        self.ent_m4 = ttk.Entry(row1, textvariable=self.var_m4, width=8)
        self.ent_m4.pack(side="left", padx=(self.px(6), self.px(12)))
        tk.Label(row1, text="IPv6 跃点", bg=CARD, fg=TEXT, font=self.fp(12)).pack(side="left")
        self.var_m6 = tk.StringVar()
        self.ent_m6 = ttk.Entry(row1, textvariable=self.var_m6, width=8)
        self.ent_m6.pack(side="left", padx=(self.px(6), self.px(12)))
        for ent in (self.ent_m4, self.ent_m6):
            ent.bind("<Key>", self._mark_metric_dirty)

        self.btn_apply = ttk.Button(row1, text="应用", style="Primary.TButton", command=self._apply_metric)
        self.btn_apply.pack(side="left")
        self.btn_auto = ttk.Button(row1, text="恢复自动", command=lambda: self._apply_metric(auto=True))
        self.btn_auto.pack(side="left", padx=(self.px(6), 0))
        self.btn_reset = ttk.Button(row1, text="撤销输入", command=self._reset_metric_input)
        self.btn_reset.pack(side="left", padx=(self.px(6), 0))

        hint = ("跃点数越大优先级越低；取值 1–9999，修改立即生效。")
        tk.Label(conf, text=hint, bg=CARD, fg=MUTED, font=self.fp(11),
                 anchor="w").pack(fill="x", padx=self.px(16), pady=(self.px(4), self.px(8)))

        self._set_metric_enabled(False)

    # --- Tab: IP 连通检测 ---
    def _build_tab_ip(self):
        tab = self.tab_ip
        self.var_auto_check = tk.BooleanVar(value=self.auto_check)

        bar = tk.Frame(tab, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        bar.pack(fill="x", pady=(0, self.px(10)))

        r1 = tk.Frame(bar, bg=CARD)
        r1.pack(fill="x", padx=self.px(16), pady=(self.px(11), 0))
        tk.Label(r1, text="设备名", bg=CARD, fg=MUTED, font=self.fp(11)).pack(side="left")
        self.var_ip_name = tk.StringVar()
        ttk.Entry(r1, textvariable=self.var_ip_name, width=15).pack(
            side="left", padx=(self.px(5), self.px(14)))
        tk.Label(r1, text="IP 地址", bg=CARD, fg=MUTED, font=self.fp(11)).pack(side="left")
        self.var_ip_addr = tk.StringVar()
        e_ip = ttk.Entry(r1, textvariable=self.var_ip_addr, width=17)
        e_ip.pack(side="left", padx=(self.px(5), self.px(12)))
        e_ip.bind("<Return>", lambda ev: self._add_ip_item())
        ttk.Button(r1, text="添加", style="Primary.TButton",
                   command=self._add_ip_item).pack(side="left")
        ttk.Button(r1, text="批量导入…", command=self._bulk_dialog).pack(
            side="left", padx=(self.px(8), 0))
        ttk.Button(r1, text="全部检测",
                   command=lambda: self._check_ips(self.ip_items, force_web=True)).pack(
            side="left", padx=(self.px(8), 0))
        ttk.Button(r1, text="删除选中", command=self._del_ip_items).pack(
            side="left", padx=(self.px(8), 0))
        ttk.Button(r1, text="清空", command=self._clear_ip_items).pack(
            side="left", padx=(self.px(8), 0))

        r2 = tk.Frame(bar, bg=CARD)
        r2.pack(fill="x", padx=self.px(16), pady=(self.px(8), self.px(10)))
        tk.Checkbutton(r2, text="每 10 秒自动检测", variable=self.var_auto_check, bg=CARD, fg=TEXT,
                       font=self.fp(12), activebackground=CARD, selectcolor=CARD,
                       highlightthickness=0, bd=0,
                       command=self._on_auto_check).pack(side="left")
        tk.Label(r2, text="双击行可修改设备名/备注，右键更多操作", bg=CARD, fg=MUTED,
                 font=self.fp(11)).pack(side="left", padx=(self.px(16), 0))
        self.lbl_ip_stat = tk.Label(r2, text="", bg=CARD, fg=MUTED, font=self.fp(11))
        self.lbl_ip_stat.pack(side="right")

        card = tk.Frame(tab, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        card.pack(fill="both", expand=True)
        cols = [("name", "设备名", 168, "w"), ("ip", "IP 地址", 142, "w"),
                ("state", "状态", 100, "w"), ("ms", "延迟", 82, "e"),
                ("gap1", "", 28, "center"),
                ("web", "Web 可达", 128, "w"),
                ("gap2", "", 22, "center"),
                ("ts", "最近检测", 96, "w"), ("note", "备注", 160, "w")]
        self.tv_ip = ttk.Treeview(card, columns=[c[0] for c in cols], show="headings",
                                  selectmode="extended")
        for key, title, width, anchor in cols:
            self.tv_ip.heading(key, text=title, anchor=anchor)
            self.tv_ip.column(key, width=self.px(width), anchor=anchor,
                              stretch=(key in ("name", "note")))
        self.tv_ip.grid(row=0, column=0, sticky="nsew", padx=(1, 0), pady=1)
        sb = ttk.Scrollbar(card, orient="vertical", command=self.tv_ip.yview,
                           style="Slim.Vertical.TScrollbar")
        sb.grid(row=0, column=1, sticky="ns", pady=1, padx=(0, 1))
        self.tv_ip.configure(yscrollcommand=sb.set)
        card.rowconfigure(0, weight=1)
        card.columnconfigure(0, weight=1)
        for i, bg in ((0, CARD), (1, ROW_ALT)):
            self.tv_ip.tag_configure(f"ok{i}", background=bg, foreground=OK)
            self.tv_ip.tag_configure(f"warn{i}", background=bg, foreground=WARN)
            self.tv_ip.tag_configure(f"bad{i}", background=bg, foreground=ERR)
            self.tv_ip.tag_configure(f"wait{i}", background=bg, foreground=MUTED)
        self.tv_ip.bind("<Double-1>", self._on_ip_double)
        self.tv_ip.bind("<Button-3>", self._ip_menu)

        tk.Label(tab, text="状态 = ICMP 网络层可达（1.2 秒超时）；Web 可达 = DNS 解析 → TCP 443 → HTTPS 状态码。",
                 bg=BG, fg=MUTED, font=self.fp(11), anchor="w").pack(fill="x", pady=(self.px(8), 0))
        tk.Label(tab, text="「仅端口通」= 443 开放但非网页服务；「不可达」= 没有网页，如 8.8.8.8 本身是 DNS 服务器。"
                           "整行橙色 = 网络层在线但网页打不开。",
                 bg=BG, fg=MUTED, font=self.fp(11), anchor="w").pack(fill="x", pady=(self.px(2), 0))

        self._render_ip_table()

    # --- IP 检测逻辑 ---
    def _add_ip_item(self):
        ip = self.var_ip_addr.get().strip()
        name = self.var_ip_name.get().strip()
        if not ip:
            messagebox.showinfo(APP_NAME, "请输入 IP 地址。")
            return
        if not netinfo.is_ip(ip):
            messagebox.showwarning(APP_NAME, f"“{ip}” 不是合法的 IP 地址。")
            return
        if any(it["ip"] == ip for it in self.ip_items):
            self._toast(f"{ip} 已在列表中", "info")
            return
        self._ip_seq += 1
        item = {"id": self._ip_seq, "name": name or ip, "ip": ip, "note": "",
                "ok": None, "ms": 0.0, "err": "", "ts": "",
                "web": None, "web_label": "", "web_detail": "", "web_ts": 0.0}
        self.ip_items.append(item)
        self.var_ip_name.set("")
        self.var_ip_addr.set("")
        self._render_ip_table()
        self._save_config()
        self._check_ips([item])

    def _del_ip_items(self):
        sel = set(self.tv_ip.selection())
        if not sel:
            return
        self.ip_items = [it for it in self.ip_items if f"ip{it['id']}" not in sel]
        self._render_ip_table()
        self._save_config()

    def _clear_ip_items(self):
        if not self.ip_items:
            return
        if messagebox.askyesno(APP_NAME, f"确定清空全部 {len(self.ip_items)} 个 IP 吗？"):
            self.ip_items = []
            self._render_ip_table()
            self._save_config()

    def _on_auto_check(self):
        self._save_config()
        if self.var_auto_check.get() and self.ip_items:
            self._check_ips(self.ip_items)

    def _render_ip_table(self):
        tv = self.tv_ip
        yv = tv.yview()
        tv.delete(*tv.get_children())
        for i, it in enumerate(self.ip_items):
            kind, state = self._ip_state(it)
            tv.insert("", "end", iid=f"ip{it['id']}", tags=(f"{kind}{i % 2}",),
                      values=self._ip_values(it, state))
        self._update_ip_stat()
        try:
            tv.yview_moveto(yv[0])
        except Exception:
            pass

    def _web_text(self, it):
        lvl = it.get("web")
        if not lvl or not it.get("web_ts"):
            return "○ 待检测"
        if lvl == "ok":
            return f"● {it.get('web_label', '')} 可达"
        if lvl == "tcp":
            return "◐ 仅端口通"
        if lvl == "dns":
            return "○ 解析失败"
        return "○ 不可达"

    def _ip_values(self, it, state):
        return (it["name"] or it["ip"], it["ip"], state,
                f"{it['ms']:.1f} ms" if it["ok"] is True else "—",
                "", self._web_text(it), "",
                it["ts"] or "—", it["note"])

    def _update_ip_stat(self):
        online = sum(1 for it in self.ip_items if it["ok"] is True)
        offline = sum(1 for it in self.ip_items if it["ok"] is False)
        web_ok = sum(1 for it in self.ip_items
                     if it.get("web") == "ok" and it.get("web_ts"))
        self.lbl_ip_stat.configure(
            text=f"在线 {online}   ·   离线 {offline}   ·   网页可达 {web_ok}   ·   共 {len(self.ip_items)}")

    @staticmethod
    def _ip_state(it):
        if it["ok"] is True:
            if it.get("web_ts") and it.get("web") in ("tcp", "none", "dns"):
                return "warn", "● 在线"
            return "ok", "● 在线"
        if it["ok"] is False:
            return "bad", "● 离线"
        return "wait", "○ 检测中"

    def _check_ips(self, items, force_web=False):
        if not items:
            return
        targets = [(it["id"], it["ip"]) for it in items]
        now = time.time()
        web_targets = [(it["id"], it["ip"]) for it in items
                       if force_web or now - it.get("web_ts", 0) > 55]

        def one_ping(iid, ip):
            try:
                ok, ms, err = netinfo.ping_host(ip, 1200)
            except Exception as exc:
                ok, ms, err = False, 0.0, str(exc)
            self.ip_q.put(("ping", iid, ok, ms, err))

        def one_web(iid, ip):
            try:
                lvl, label, detail = netinfo.web_check(ip, 443, 2.5)
            except Exception as exc:
                lvl, label, detail = "none", "检测异常", str(exc)
            self.ip_q.put(("web", iid, lvl, label, detail))

        def worker():
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=16) as ex:
                for iid, ip in targets:
                    ex.submit(one_ping, iid, ip)
                for iid, ip in web_targets:
                    ex.submit(one_web, iid, ip)

        threading.Thread(target=worker, daemon=True).start()

    def _drain_ip(self):
        changed = False
        try:
            while True:
                msg = self.ip_q.get_nowait()
                kind, iid = msg[0], msg[1]
                it = next((x for x in self.ip_items if x["id"] == iid), None)
                if it is None:
                    continue
                if kind == "ping":
                    _, _, ok, ms, err = msg
                    it["ok"], it["ms"], it["err"] = ok, ms, err
                    it["ts"] = time.strftime("%H:%M:%S")
                else:
                    _, _, lvl, label, detail = msg
                    it["web"], it["web_label"] = lvl, label
                    it["web_detail"] = detail
                    it["web_ts"] = time.time()
                self._refresh_ip_row(it)
                changed = True
        except queue.Empty:
            pass
        if changed:
            self._update_ip_stat()

    def _refresh_ip_row(self, it):
        tv = self.tv_ip
        iid = f"ip{it['id']}"
        if not tv.exists(iid):
            return
        idx = tv.index(iid)
        kind, state = self._ip_state(it)
        tv.item(iid, tags=(f"{kind}{idx % 2}",), values=self._ip_values(it, state))

    def _auto_check_loop(self):
        try:
            if self.var_auto_check.get() and self.ip_items:
                self._check_ips(self.ip_items)
        except Exception:
            pass
        self.root.after(10000, self._auto_check_loop)

    def _health_loop(self):
        """每 60 秒核对实际出口是否与「内外网优先」一致。

        只改跃点不清目的缓存时，路由表看着是对的、流量却还走旧网卡，界面上完全
        看不出来（症状是「显示内网优先，但内网还是连不上」）。这里主动发现并提示。
        """
        self.root.after(60000, self._health_loop)
        try:
            if getattr(self, "_switching", False) or self.switch_mode not in ("lan", "wan"):
                return
            lan, wan = self._switch_adapters()
            if not lan or not wan:
                return
            threading.Thread(target=self._health_worker,
                             args=(self.switch_mode, lan, wan), daemon=True).start()
        except Exception:
            pass

    def _health_worker(self, mode, lan, wan):
        try:
            ok, src = self._check_egress(mode, lan, wan)
        except Exception:
            return
        if ok is False and getattr(self, "_egress_warned", None) != (mode, src):
            self._egress_warned = (mode, src)
            label = "内网" if mode == "lan" else "外网"
            self.root.after(0, lambda: self._toast(
                f"出口与{label}优先不一致（当前从 {src} 发出），点一次切换即可修复", "warn"))
        elif ok is not False:
            self._egress_warned = None

    def _sync_nrpt_loop(self):
        """每 30 秒校验 NRPT 规则与当前内外网优先状态是否一致。

        用户可能在应用之外（如直接用 netsh）修改跃点，导致切到外网优先后
        NRPT 规则残留——域名仍被强制走内网 DNS，解析到内网视图地址而无法连接。
        这里根据跃点实际状态自动同步：内网优先则确保规则存在，外网优先则移除。
        """
        self.root.after(30000, self._sync_nrpt_loop)
        try:
            domains = list(self.switch_cfg.get("lan_domains") or [])
            lan_name = self.switch_cfg.get("lan_name") or ""
            wan_name = self.switch_cfg.get("wan_name") or ""
            if not domains or not lan_name or not wan_name:
                return
            if getattr(self, "_switching", False):
                return
            if getattr(self, "_sig_busy", False):
                return
            threading.Thread(target=self._sync_nrpt_worker,
                             args=(domains, lan_name, wan_name), daemon=True).start()
        except Exception:
            pass

    def _sync_nrpt_worker(self, domains, lan_name, wan_name):
        try:
            adapters = {a["name"]: a for a in netinfo.get_adapters()}
            lan = adapters.get(lan_name)
            wan = adapters.get(wan_name)
            if not lan or not wan:
                return
            want_lan = (lan.get("metric_v4") or 9999) < (wan.get("metric_v4") or 9999)
            rules = netinfo.nrpt_list()          # 一次查全部，原来每条域名查一次
            add = [ns for ns in domains if want_lan and ns not in rules]
            drop = [ns for ns in domains if not want_lan and ns in rules]
            if not add and not drop:
                return
            if add:
                servers = netinfo.dns_servers(lan_name)
                if not servers:
                    return
                ok, _ = netinfo.nrpt_apply([(ns, servers[0]) for ns in add])
                changed = ok
            else:
                ok, _ = netinfo.nrpt_apply(remove_names=drop)
                changed = ok
            if changed:
                netinfo.flush_dns()
                mode = "内网" if want_lan else "外网"
                self.root.after(0, lambda m=mode: self._toast(
                    f"检测到{mode}优先，域名分流已自动同步", "info"))
        except Exception:
            pass

    def _merge_items(self, parsed):
        added = updated = 0
        index = {it["ip"]: it for it in self.ip_items}
        for name, ip, note in parsed:
            if not netinfo.is_ip(ip):
                continue
            if ip in index:
                it = index[ip]
                if name:
                    it["name"] = name
                if note:
                    it["note"] = note
                updated += 1
                continue
            self._ip_seq += 1
            it = {"id": self._ip_seq, "name": name or ip, "ip": ip, "note": note,
                  "ok": None, "ms": 0.0, "err": "", "ts": "",
                  "web": None, "web_label": "", "web_detail": "", "web_ts": 0.0}
            self.ip_items.append(it)
            index[ip] = it
            added += 1
        self._render_ip_table()
        self._save_config()
        return added, updated

    def _bulk_dialog(self):
        dlg = tk.Toplevel(self.root)
        dlg.title("批量导入 IP")
        dlg.configure(bg=CARD)
        dlg.transient(self.root)
        w, h = self.px(580), self.px(460)
        self.root.update_idletasks()
        x = self.root.winfo_rootx() + (self.root.winfo_width() - w) // 2
        y = self.root.winfo_rooty() + max(30, (self.root.winfo_height() - h) // 3)
        dlg.geometry(f"{w}x{h}+{x}+{y}")
        try:
            ico = resource_path("icon.ico")
            if os.path.exists(ico):
                dlg.iconbitmap(ico)
        except Exception:
            pass

        tk.Label(dlg, text="批量导入 IP 地址", bg=CARD, fg=TEXT,
                 font=self.fp(13, True)).pack(anchor="w", padx=self.px(18), pady=(self.px(14), self.px(4)))
        tk.Label(dlg, text="每行一条。支持「设备名,IP」「设备名 IP」「IP」；逗号 / 分号 / Tab / 空格均可分隔，\n"
                           "第三个字段作为备注。重复 IP 只更新设备名，不会重复添加。",
                 bg=CARD, fg=MUTED, font=self.fp(11), justify="left").pack(anchor="w", padx=self.px(18))

        txt = tk.Text(dlg, height=12, font=self.fp(12), bg="#FBFCFE", fg=TEXT, relief="flat",
                      highlightthickness=1, highlightbackground=LINE, highlightcolor=PRIMARY,
                      wrap="none", padx=self.px(8), pady=self.px(6))
        txt.pack(fill="both", expand=True, padx=self.px(18), pady=(self.px(10), 0))
        txt.focus_set()

        btns = tk.Frame(dlg, bg=CARD)
        btns.pack(fill="x", padx=self.px(18), pady=self.px(12))
        msg = tk.Label(btns, text="", bg=CARD, fg=MUTED, font=self.fp(11))
        msg.pack(side="left")

        def do_import():
            parsed = parse_bulk_text(txt.get("1.0", "end"))
            if not parsed:
                msg.configure(text="没有解析到有效 IP", fg=ERR)
                return
            added, updated = self._merge_items(parsed)
            dlg.destroy()
            self._toast(f"导入完成：新增 {added} 条，更新 {updated} 条", "ok")
            self._check_ips([it for it in self.ip_items
                             if it["ok"] is None or not it.get("web_ts")])

        def load_file():
            path = filedialog.askopenfilename(
                parent=dlg, title="选择 IP 列表文件",
                filetypes=[("文本/CSV 文件", "*.txt *.csv *.list"), ("所有文件", "*.*")])
            if not path:
                return
            body = ""
            for enc in ("utf-8-sig", "gbk", "utf-8"):
                try:
                    with open(path, "r", encoding=enc) as f:
                        body = f.read()
                    break
                except Exception:
                    continue
            if not body:
                msg.configure(text="文件读取失败", fg=ERR)
                return
            txt.delete("1.0", "end")
            txt.insert("1.0", body)
            msg.configure(text=f"已载入 {os.path.basename(path)}，确认后点“导入”", fg=MUTED)

        ttk.Button(btns, text="导入", style="Primary.TButton", command=do_import).pack(side="right")
        ttk.Button(btns, text="取消", command=dlg.destroy).pack(side="right", padx=(0, self.px(8)))
        ttk.Button(btns, text="从文件读取…", command=load_file).pack(side="right", padx=(0, self.px(8)))
        dlg.grab_set()

    def _on_ip_double(self, event):
        iid = self.tv_ip.identify_row(event.y)
        if not iid:
            return
        for it in self.ip_items:
            if f"ip{it['id']}" == iid:
                self._edit_ip_item(it)
                return

    def _ip_menu(self, event):
        iid = self.tv_ip.identify_row(event.y)
        if not iid:
            return
        if iid not in self.tv_ip.selection():
            self.tv_ip.selection_set(iid)
        target = None
        for it in self.ip_items:
            if f"ip{it['id']}" == iid:
                target = it
                break
        menu = tk.Menu(self.root, tearoff=0, font=self.fp(11))
        menu.add_command(label="立即检测", command=lambda: self._check_ips([target] if target else [], force_web=True))
        menu.add_command(label="编辑设备名 / 备注",
                         command=lambda: self._edit_ip_item(target) if target else None)
        menu.add_command(label="复制 IP", command=lambda: self._copy(target["ip"]) if target else None)
        menu.add_separator()
        menu.add_command(label="删除", command=self._del_ip_items)
        menu.tk_popup(event.x_root, event.y_root)

    def _edit_ip_item(self, item):
        if not item:
            return
        dlg = tk.Toplevel(self.root)
        dlg.title("编辑设备信息")
        dlg.configure(bg=CARD)
        dlg.transient(self.root)
        dlg.resizable(False, False)
        w, h = self.px(420), self.px(240)
        self.root.update_idletasks()
        x = self.root.winfo_rootx() + (self.root.winfo_width() - w) // 2
        y = self.root.winfo_rooty() + (self.root.winfo_height() - h) // 3
        dlg.geometry(f"{w}x{h}+{x}+{y}")

        tk.Label(dlg, text="编辑设备信息", bg=CARD, fg=TEXT,
                 font=self.fp(13, True)).pack(anchor="w", padx=self.px(18), pady=(self.px(14), self.px(8)))
        body = tk.Frame(dlg, bg=CARD)
        body.pack(fill="x", padx=self.px(18))

        tk.Label(body, text="IP 地址", bg=CARD, fg=MUTED, font=self.fp(11)).grid(
            row=0, column=0, sticky="w", pady=self.px(4))
        tk.Label(body, text=item["ip"], bg=CARD, fg=TEXT, font=self.fp(12, True)).grid(
            row=0, column=1, sticky="w", padx=self.px(10), pady=self.px(4))

        tk.Label(body, text="设备名", bg=CARD, fg=MUTED, font=self.fp(11)).grid(
            row=1, column=0, sticky="w", pady=self.px(4))
        var_name = tk.StringVar(value=item["name"])
        ttk.Entry(body, textvariable=var_name, width=28).grid(
            row=1, column=1, sticky="w", padx=self.px(10), pady=self.px(4))

        tk.Label(body, text="备注", bg=CARD, fg=MUTED, font=self.fp(11)).grid(
            row=2, column=0, sticky="w", pady=self.px(4))
        var_note = tk.StringVar(value=item["note"])
        ttk.Entry(body, textvariable=var_note, width=28).grid(
            row=2, column=1, sticky="w", padx=self.px(10), pady=self.px(4))

        btns = tk.Frame(dlg, bg=CARD)
        btns.pack(fill="x", padx=self.px(18), pady=self.px(16))

        def save():
            item["name"] = var_name.get().strip() or item["ip"]
            item["note"] = var_note.get().strip()
            self._render_ip_table()
            self._save_config()
            dlg.destroy()

        ttk.Button(btns, text="保存", style="Primary.TButton", command=save).pack(side="right")
        ttk.Button(btns, text="取消", command=dlg.destroy).pack(side="right", padx=(0, self.px(8)))
        dlg.grab_set()

    # --- Tab2 端口 ---
    def _build_tab_ports(self):
        tab = self.tab_port
        bar = tk.Frame(tab, bg=BG)
        bar.pack(fill="x", pady=(0, self.px(10)))

        tk.Label(bar, text="搜索", bg=BG, fg=MUTED, font=self.fp(11)).pack(side="left")
        self.var_search = tk.StringVar()
        ent = ttk.Entry(bar, textvariable=self.var_search, width=34)
        ent.pack(side="left", padx=(self.px(6), self.px(14)))
        self.var_search.trace_add("write", lambda *a: self._invalidate_ports())

        self.var_listen = tk.BooleanVar(value=False)
        chk = tk.Checkbutton(bar, text="仅显示监听端口", variable=self.var_listen, bg=BG, fg=TEXT,
                             font=self.fp(12), activebackground=BG, selectcolor=CARD,
                             highlightthickness=0, bd=0, command=self._invalidate_ports)
        chk.pack(side="left")

        self.var_tcp = tk.BooleanVar(value=True)
        self.var_udp = tk.BooleanVar(value=True)
        for var, label in ((self.var_tcp, "TCP"), (self.var_udp, "UDP")):
            tk.Checkbutton(bar, text=label, variable=var, bg=BG, fg=TEXT, font=self.fp(12),
                           activebackground=BG, selectcolor=CARD, highlightthickness=0, bd=0,
                           command=self._invalidate_ports).pack(side="left", padx=(self.px(10), 0))

        self.lbl_port_count = tk.Label(bar, text="", bg=BG, fg=MUTED, font=self.fp(11))
        self.lbl_port_count.pack(side="right")

        card = tk.Frame(tab, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        card.pack(fill="both", expand=True)

        cols = [("proto", "协议", 66, "w"), ("local", "本地地址", 245, "w"), ("port", "端口", 72, "center"),
                ("remote", "远端地址", 225, "w"), ("status", "状态", 118, "w"),
                ("pid", "PID", 72, "center"), ("proc", "进程", 200, "w")]
        self.tv_pt = ttk.Treeview(card, columns=[c[0] for c in cols], show="headings")
        for key, title, width, anchor in cols:
            self.tv_pt.heading(key, text=title, anchor=anchor)
            self.tv_pt.column(key, width=self.px(width), anchor=anchor,
                              stretch=(key in ("local", "remote", "proc")))
        self.tv_pt.grid(row=0, column=0, sticky="nsew", padx=(1, 0), pady=1)
        sb = ttk.Scrollbar(card, orient="vertical", command=self.tv_pt.yview,
                           style="Slim.Vertical.TScrollbar")
        sb.grid(row=0, column=1, sticky="ns", pady=1, padx=(0, 1))
        self.tv_pt.configure(yscrollcommand=sb.set)
        card.rowconfigure(0, weight=1)
        card.columnconfigure(0, weight=1)

        for i, bg in ((0, CARD), (1, ROW_ALT)):
            self.tv_pt.tag_configure(f"l{i}", background=bg, foreground=OK)
            self.tv_pt.tag_configure(f"e{i}", background=bg, foreground=TEXT)
            self.tv_pt.tag_configure(f"o{i}", background=bg, foreground=MUTED)
        self.tv_pt.bind("<Button-3>", self._port_menu)

    # --- Tab3 探活 ---
    def _build_tab_probe(self):
        tab = self.tab_probe
        bar = tk.Frame(tab, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        bar.pack(fill="x", pady=(0, self.px(10)))
        inner = tk.Frame(bar, bg=CARD)
        inner.pack(fill="x", padx=self.px(14), pady=self.px(10))

        tk.Label(inner, text="名称", bg=CARD, fg=MUTED, font=self.fp(11)).pack(side="left")
        self.var_p_name = tk.StringVar()
        ttk.Entry(inner, textvariable=self.var_p_name, width=14).pack(side="left", padx=(self.px(6), self.px(12)))
        tk.Label(inner, text="主机", bg=CARD, fg=MUTED, font=self.fp(11)).pack(side="left")
        self.var_p_host = tk.StringVar(value="127.0.0.1")
        ttk.Entry(inner, textvariable=self.var_p_host, width=20).pack(side="left", padx=(self.px(6), self.px(12)))
        tk.Label(inner, text="端口", bg=CARD, fg=MUTED, font=self.fp(11)).pack(side="left")
        self.var_p_port = tk.StringVar()
        e_port = ttk.Entry(inner, textvariable=self.var_p_port, width=8)
        e_port.pack(side="left", padx=(self.px(6), self.px(12)))
        e_port.bind("<Return>", lambda ev: self._add_probe())

        ttk.Button(inner, text="添加", style="Primary.TButton", command=self._add_probe).pack(side="left")
        ttk.Button(inner, text="全部检测", command=self._probe_all).pack(side="left", padx=(self.px(8), 0))
        ttk.Button(inner, text="删除选中", command=self._del_probe).pack(side="left", padx=(self.px(8), 0))

        card = tk.Frame(tab, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        card.pack(fill="both", expand=True)
        cols = [("name", "名称", 180, "w"), ("target", "目标地址", 300, "w"),
                ("result", "连通性", 110, "w"), ("lat", "延迟", 110, "w"),
                ("ts", "最近检测", 180, "w")]
        self.tv_pb = ttk.Treeview(card, columns=[c[0] for c in cols], show="headings")
        for key, title, width, anchor in cols:
            self.tv_pb.heading(key, text=title, anchor=anchor)
            self.tv_pb.column(key, width=self.px(width), anchor=anchor, stretch=(key == "target"))
        self.tv_pb.grid(row=0, column=0, sticky="nsew", padx=(1, 0), pady=1)
        sb = ttk.Scrollbar(card, orient="vertical", command=self.tv_pb.yview,
                           style="Slim.Vertical.TScrollbar")
        sb.grid(row=0, column=1, sticky="ns", pady=1, padx=(0, 1))
        self.tv_pb.configure(yscrollcommand=sb.set)
        card.rowconfigure(0, weight=1)
        card.columnconfigure(0, weight=1)
        for i, bg in ((0, CARD), (1, ROW_ALT)):
            self.tv_pb.tag_configure(f"ok{i}", background=bg, foreground=OK)
            self.tv_pb.tag_configure(f"bad{i}", background=bg, foreground=ERR)
            self.tv_pb.tag_configure(f"wait{i}", background=bg, foreground=MUTED)

        tk.Label(tab, text="每 5 秒自动检测一次已添加的目标；探活使用 TCP 连接，超时 2 秒。",
                 bg=BG, fg=MUTED, font=self.fp(11), anchor="w").pack(fill="x", pady=(self.px(8), 0))

    # --- Tab: USB 流量监控 ---
    def _build_tab_usb(self):
        tab = self.tab_usb
        cfg = self.usb_cfg

        card = tk.Frame(tab, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        card.pack(fill="x", pady=(0, self.px(10)))

        head = tk.Frame(card, bg=CARD)
        head.pack(fill="x", padx=self.px(16), pady=(self.px(10), 0))
        tk.Label(head, text="USB 网卡流量监控", bg=CARD, fg=TEXT,
                 font=self.fp(12, True)).pack(side="left")
        self.lbl_usb_conn = tk.Label(head, text="等待数据…", bg=CARD, fg=MUTED,
                                     font=self.fp(11, True))
        self.lbl_usb_conn.pack(side="right")
        self.var_usb_nic = tk.StringVar(value=str(cfg.get("nic", "") or ""))
        self.cb_usb_nic = ttk.Combobox(head, textvariable=self.var_usb_nic, width=19,
                                       state="readonly")
        self.cb_usb_nic.pack(side="right", padx=(self.px(6), self.px(14)))
        self.cb_usb_nic.bind("<<ComboboxSelected>>", self._on_usb_nic_pick)
        tk.Label(head, text="监控网卡", bg=CARD, fg=MUTED,
                 font=self.fp(11)).pack(side="right")

        self.usb_banner = tk.Label(card, text="正在检测 USB 网卡…", bg=PRIMARY_BG, fg=PRIMARY_DK,
                                   font=self.fp(11, True), anchor="w",
                                   padx=self.px(10), pady=self.px(6))
        self.usb_banner.pack(fill="x", padx=self.px(16), pady=(self.px(8), 0))

        stat = tk.Frame(card, bg=CARD)
        stat.pack(fill="x", padx=self.px(16), pady=(self.px(8), 0))
        self.usb_stats = {}
        self.usb_subs = {}
        specs = (("down", "当前下行速率", "接收"), ("up", "当前上行速率", "发送"),
                 ("day", "今日累计流量", "↓ 0 B  ↑ 0 B"), ("month", "本月累计流量", "↓ 0 B  ↑ 0 B"))
        for i, (key, title, sub_txt) in enumerate(specs):
            cell = tk.Frame(stat, bg=ROW_ALT, highlightthickness=1, highlightbackground=LINE)
            cell.pack(side="left", fill="x", expand=True,
                      padx=(0, self.px(8) if i < len(specs) - 1 else 0))
            tk.Label(cell, text=title, bg=ROW_ALT, fg=MUTED,
                     font=self.fp(10)).pack(anchor="w", padx=self.px(9), pady=(self.px(5), 0))
            lab = tk.Label(cell, text="—", bg=ROW_ALT, fg=TEXT, font=self.fp(12, True))
            lab.pack(anchor="w", padx=self.px(9))
            sub = tk.Label(cell, text=sub_txt, bg=ROW_ALT, fg=MUTED, font=self.fp(9))
            sub.pack(anchor="w", padx=self.px(9), pady=(0, self.px(5)))
            self.usb_stats[key] = lab
            self.usb_subs[key] = sub

        prog = tk.Frame(card, bg=CARD)
        prog.pack(fill="x", padx=self.px(16), pady=(self.px(10), self.px(10)))
        self.usb_bar = tk.Canvas(prog, height=self.px(10), bg="#E6EDF5",
                                 highlightthickness=0, bd=0)
        self.usb_bar.pack(fill="x")
        self.usb_bar.bind("<Configure>", lambda e: self._draw_usb_bar())
        self.lbl_usb_limit = tk.Label(prog, text="", bg=CARD, fg=MUTED,
                                      font=self.fp(10), anchor="w")
        self.lbl_usb_limit.pack(fill="x", pady=(self.px(4), 0))

        alarm = tk.Frame(tab, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        alarm.pack(fill="x", pady=(0, self.px(10)))
        row = tk.Frame(alarm, bg=CARD)
        row.pack(fill="x", padx=self.px(16), pady=(self.px(10), 0))
        tk.Label(row, text="流量报警设置", bg=CARD, fg=TEXT,
                 font=self.fp(12, True)).pack(side="left")
        self.var_usb_enabled = tk.BooleanVar(value=bool(cfg.get("enabled", True)))
        tk.Checkbutton(row, text="启用报警", variable=self.var_usb_enabled, bg=CARD, fg=TEXT,
                       font=self.fp(11), activebackground=CARD, selectcolor=CARD,
                       highlightthickness=0, bd=0).pack(side="left", padx=(self.px(14), 0))
        tk.Label(row, text="统计周期", bg=CARD, fg=MUTED,
                 font=self.fp(11)).pack(side="left", padx=(self.px(16), 0))
        self.var_usb_period = tk.StringVar(
            value="本月累计" if cfg.get("period") == "month" else "今日累计")
        cbp = ttk.Combobox(row, textvariable=self.var_usb_period,
                           values=["今日累计", "本月累计"], width=9, state="readonly")
        cbp.pack(side="left", padx=(self.px(6), 0))
        tk.Label(row, text="报警值", bg=CARD, fg=MUTED,
                 font=self.fp(11)).pack(side="left", padx=(self.px(16), 0))
        try:
            val_txt = "%g" % float(cfg.get("value", 10.0))
        except Exception:
            val_txt = "10"
        self.var_usb_value = tk.StringVar(value=val_txt)
        ttk.Entry(row, textvariable=self.var_usb_value, width=8).pack(
            side="left", padx=(self.px(6), 0))
        self.var_usb_unit = tk.StringVar(
            value="MB" if str(cfg.get("unit", "GB")) == "MB" else "GB")
        cbu = ttk.Combobox(row, textvariable=self.var_usb_unit, values=["MB", "GB"],
                           width=4, state="readonly")
        cbu.pack(side="left", padx=(self.px(6), 0))
        ttk.Button(row, text="保存设置", style="Primary.TButton",
                   command=self._save_usb_settings).pack(side="left", padx=(self.px(14), 0))
        ttk.Button(row, text="重置本期统计",
                   command=self._reset_usb_period).pack(side="left", padx=(self.px(8), 0))

        tk.Label(alarm, text="达到或超过报警值时：触发红色横幅、提示音与弹窗提醒；同一周期内只提醒一次，"
                             "调高阈值或进入新周期后自动恢复。累计值按程序运行期间的网卡字节增量统计。",
                 bg=CARD, fg=MUTED, font=self.fp(11), anchor="w").pack(
                     fill="x", padx=self.px(16), pady=(self.px(6), self.px(10)))

        self.usb_traffic_panel = TrafficPanel(tab, self, height=self.px(140),
                                              initial_nic=str(cfg.get("nic", "") or "") or None,
                                              initial_range="今日", follow=False)
        self._traffic_panels.append(self.usb_traffic_panel)
        self._update_usb_monitor()

    def _usb_target_name(self):
        """优先使用指定网卡；未指定时自动匹配名称包含 usb + phone 的网卡。"""
        cfg_nic = str(self.usb_cfg.get("nic", "") or "").strip()
        if cfg_nic:
            return cfg_nic
        adapters = getattr(self, "adapters", []) or []
        for ad in adapters:
            low = str(ad.get("name", "")).lower()
            if "usb" in low and "phone" in low:
                return ad["name"]
        for ad in adapters:
            low = str(ad.get("name", "")).lower()
            if low in ("phone-usb", "usb-phone") or "phone-usb" in low or "usb-phone" in low:
                return ad["name"]
        return ""

    def _usb_limit_bytes(self):
        try:
            val = float(self.usb_cfg.get("value", 0) or 0)
        except Exception:
            return 0.0
        if val <= 0:
            return 0.0
        unit = "GB" if str(self.usb_cfg.get("unit", "GB")).upper() == "GB" else "MB"
        return val * (1024 ** 3 if unit == "GB" else 1024 ** 2)

    def _refresh_usb_nic_choices(self):
        names = [ad["name"] for ad in self.adapters]
        sig = tuple(names)
        if sig != self._usb_nic_sig:
            self._usb_nic_sig = sig
            self.cb_usb_nic["values"] = names
        target = self._usb_target_name()
        if target:
            if self.var_usb_nic.get() != target:
                self.var_usb_nic.set(target)
        elif self.var_usb_nic.get() not in names:
            self.var_usb_nic.set("")

    def _on_usb_nic_pick(self, _evt=None):
        name = self.var_usb_nic.get().strip()
        if not name:
            return
        self.usb_cfg["nic"] = name
        self._usb_alarm_key = None
        self._save_config()
        self._sync_usb_panel(force=True)
        self._update_usb_monitor()

    def _save_usb_settings(self):
        try:
            val = float(str(self.var_usb_value.get()).strip().replace(",", ""))
        except Exception:
            self._toast("报警值请输入大于 0 的数字", "err")
            return
        if val <= 0:
            self._toast("报警值必须大于 0", "err")
            return
        self.usb_cfg["enabled"] = bool(self.var_usb_enabled.get())
        self.usb_cfg["period"] = "month" if self.var_usb_period.get() == "本月累计" else "day"
        self.usb_cfg["value"] = val
        self.usb_cfg["unit"] = "MB" if self.var_usb_unit.get() == "MB" else "GB"
        self._usb_alarm_key = None
        self._save_config()
        self._update_usb_monitor()
        self._toast(f"USB 流量报警设置已保存："
                    f"{'本月' if self.usb_cfg['period'] == 'month' else '今日'} "
                    f"{val:g} {self.usb_cfg['unit']}", "ok")

    def _reset_usb_period(self):
        target = self._usb_target_name()
        if not target:
            self._toast("未检测到 USB 网卡，无法重置", "err")
            return
        period = "month" if self.usb_cfg.get("period") == "month" else "day"
        label = "本月" if period == "month" else "今日"
        if not messagebox.askyesno("重置流量统计",
                                   f"确定清零 {target} 的{label}累计流量吗？",
                                   parent=self.root):
            return
        self.traffic.reset_period(target, period)
        self.traffic.save(traffic_path(), force=True)
        self._usb_alarm_key = None
        self._update_usb_monitor()
        self._toast(f"已重置 {target} 的{label}累计流量", "ok")

    def _draw_usb_bar(self):
        cv = getattr(self, "usb_bar", None)
        if not cv or not cv.winfo_exists():
            return
        w, h = cv.winfo_width(), cv.winfo_height()
        if w < 4 or h < 2:
            return
        cv.delete("all")
        ratio, color = self._usb_bar_state
        cv.create_rectangle(0, 0, w, h, fill="#E6EDF5", outline="")
        fw = int(max(0.0, min(1.0, ratio)) * (w - 2))
        if fw > 0:
            cv.create_rectangle(1, 1, 1 + fw, h - 1, fill=color, outline="")

    def _update_usb_monitor(self):
        if not hasattr(self, "usb_stats"):
            return
        if not self.root.winfo_exists():
            return
        self._refresh_usb_nic_choices()
        target = self._usb_target_name()
        cur = next((ad for ad in self.adapters if ad["name"] == target), None) if target else None
        if target:
            rx, tx = self.rates.get(target, (0.0, 0.0))
            day = self.traffic.period_totals(target, "day")
            month = self.traffic.period_totals(target, "month")
            conn_txt = f"● {target} 已连接" if (cur and cur.get("up")) else f"○ {target} 未连接"
            conn_fg = OK if (cur and cur.get("up")) else WARN
        else:
            rx = tx = 0.0
            day = {"rx": 0.0, "tx": 0.0, "total": 0.0, "key": ""}
            month = {"rx": 0.0, "tx": 0.0, "total": 0.0, "key": ""}
            conn_txt = "未检测到 USB 网卡"
            conn_fg = MUTED
        self.lbl_usb_conn.configure(text=conn_txt, fg=conn_fg)

        self.usb_stats["down"].configure(text=fmt_rate(rx) if target else "—")
        self.usb_stats["up"].configure(text=fmt_rate(tx) if target else "—")
        self.usb_stats["day"].configure(text=fmt_bytes(day["total"]) if target else "—")
        self.usb_stats["month"].configure(text=fmt_bytes(month["total"]) if target else "—")
        self.usb_subs["day"].configure(
            text=f"↓ {fmt_bytes(day['rx'])}  ↑ {fmt_bytes(day['tx'])}" if target else "—")
        self.usb_subs["month"].configure(
            text=f"↓ {fmt_bytes(month['rx'])}  ↑ {fmt_bytes(month['tx'])}" if target else "—")

        period = "month" if self.usb_cfg.get("period") == "month" else "day"
        period_label = "本月累计" if period == "month" else "今日累计"
        use = month if period == "month" else day
        total, key = use["total"], use["key"]
        limit = self._usb_limit_bytes()
        enabled = bool(self.usb_cfg.get("enabled", True))
        ratio = (total / limit) if (limit > 0 and target) else 0.0
        pct = ratio * 100.0

        if not target:
            self.usb_banner.configure(
                text="未检测到 USB 网卡：请确认设备已插入，或在上方“监控网卡”中手动选择",
                bg="#F4F6F9", fg=MUTED)
            self._usb_bar_state = (0.0, "#94A3B8")
            self.lbl_usb_limit.configure(text="默认自动匹配名称包含 usb 与 phone 的网卡（如 Phone-USB）")
        elif not enabled:
            self.usb_banner.configure(
                text="流量报警未启用：在下方勾选“启用报警”并设置报警值后点击保存设置",
                bg="#F4F6F9", fg=MUTED)
            self._usb_bar_state = (min(ratio, 1.0), "#94A3B8")
            self.lbl_usb_limit.configure(
                text=f"{period_label}：{fmt_bytes(total)} · 历史数据来自 {os.path.basename(traffic_path())}")
        elif limit <= 0:
            self.usb_banner.configure(text="报警阈值无效，请设置大于 0 的报警值",
                                      bg="#FEF3C7", fg=WARN)
            self._usb_bar_state = (0.0, "#94A3B8")
            self.lbl_usb_limit.configure(text="请检查“报警值”是否为正数")
        else:
            if ratio >= 1.0:
                self._usb_bar_state = (1.0, ERR)
                self.usb_banner.configure(
                    text=f"⚠ 已超过流量报警值：{period_label} {fmt_bytes(total)} ≥ {fmt_bytes(limit)}",
                    bg="#FDECEA", fg=ERR)
            elif ratio >= 0.8:
                self._usb_bar_state = (ratio, WARN)
                self.usb_banner.configure(
                    text=f"接近流量报警值：{period_label} {fmt_bytes(total)}，已达 {pct:.1f}%（阈值 {fmt_bytes(limit)}）",
                    bg="#FEF3C7", fg=WARN)
            else:
                self._usb_bar_state = (ratio, PRIMARY)
                self.usb_banner.configure(
                    text=f"流量正常：{period_label} {fmt_bytes(total)} / {fmt_bytes(limit)}（已用 {pct:.1f}%）",
                    bg=PRIMARY_BG, fg=PRIMARY_DK)
            self.lbl_usb_limit.configure(
                text=f"报警值 {fmt_bytes(limit)}（{period_label}） · 已用 {pct:.1f}% · 今日 {fmt_bytes(day['total'])}"
                     f" · 本月 {fmt_bytes(month['total'])} · 按程序运行期间累计")
        self._draw_usb_bar()

        # 达到阈值时触发提醒；同一周期 + 同一阈值只触发一次
        alarm_key = (period, key, int(limit))
        if target and enabled and limit > 0 and total >= limit:
            if self._usb_alarm_key != alarm_key:
                self._usb_alarm_key = alarm_key
                self._fire_usb_alarm(target, period_label, total, limit)
        elif self._usb_alarm_key == alarm_key:
            self._usb_alarm_key = None

        self._sync_usb_panel()

    def _sync_usb_panel(self, force=False):
        panel = getattr(self, "usb_traffic_panel", None)
        if not panel:
            return
        try:
            if not panel.cb_nic.winfo_exists():
                return
            target = self._usb_target_name()
            if not target:
                return
            panel._refresh_nics()
            vals = list(panel.cb_nic["values"])
            if target not in vals:
                return
            if force or not self._usb_panel_linked:
                self._usb_panel_linked = True
                panel.select_nic(target)
        except Exception:
            pass

    def _fire_usb_alarm(self, nic, period_label, total, limit):
        msg = f"{nic} {period_label}流量已达 {fmt_bytes(total)}，超过报警值 {fmt_bytes(limit)}。"
        self._toast("USB 流量报警：" + msg, "err")
        try:
            import winsound
            winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
        except Exception:
            try:
                self.root.bell()
            except Exception:
                pass
        try:
            self.root.attributes("-topmost", True)
            self.root.after(1200, lambda: self.root.attributes("-topmost", False))
        except Exception:
            pass
        self.root.after(60, lambda: messagebox.showwarning("USB 流量报警", msg, parent=self.root))

    # ---------- 数据流 ----------
    def push_snapshot(self, snap):
        try:
            while self.q.qsize() > 1:
                self.q.get_nowait()
        except Exception:
            pass
        self.q.put(snap)

    def push_error(self, msg):
        try:
            while self.q.qsize() > 1:
                self.q.get_nowait()
        except Exception:
            pass
        self.q.put({"error": msg})

    def _tick(self):
        try:
            while True:
                snap = self.q.get_nowait()
                if "error" in snap:
                    self._report_error(snap["error"])
                else:
                    self._apply(snap)
        except queue.Empty:
            pass
        self._drain_probe()
        self._drain_ip()
        self.root.after(130, self._tick)

    def _report_error(self, msg):
        if not self._error_shown:
            self._error_shown = True
            self.lbl_stat_right.configure(text=f"采集异常：{msg}")

    def _apply(self, snap):
        self.snap = snap
        self.adapters = snap["adapters"]
        self.ports = snap["ports"]
        self.rates = snap["rates"]
        self.last_ts = snap["ts"]
        self._error_shown = False
        self.traffic.add(snap["ts"], snap.get("io_totals", {}))
        self.traffic.save(traffic_path())
        for panel in list(self._traffic_panels):
            try:
                panel.refresh_throttled()
            except Exception:
                pass
        self._update_usb_monitor()
        self._render_adapters()
        self._render_ports()
        self._update_status()
        self._update_switch_ui()

    def open_traffic_zoom(self):
        """打开独立的放大窗口，与主面板共享同一份历史数据。"""
        if self._traffic_zoom is not None:
            try:
                if self._traffic_zoom.winfo_exists():
                    self._traffic_zoom.lift()
                    return
            except Exception:
                pass
        win = tk.Toplevel(self.root)
        win.title(f"{APP_NAME} · 网卡流量统计")
        win.configure(bg=BG)
        win.geometry(f"{self.px(1080)}x{self.px(560)}")
        win.minsize(self.px(760), self.px(420))
        self._traffic_zoom = win
        panel = TrafficPanel(win, self, height=self.px(320), zoom=True)
        self._traffic_panels.append(panel)
        win.protocol("WM_DELETE_WINDOW", lambda: self._close_traffic_zoom(win, panel))

    def _close_traffic_zoom(self, win, panel):
        try:
            self._traffic_panels.remove(panel)
        except ValueError:
            pass
        self._traffic_zoom = None
        win.destroy()

    def _update_status(self):
        active_ips = sum(1 for a in self.adapters if a["up"] for i in a["ips"] if not i["ip"].startswith("169.254"))
        listening = sum(1 for p in self.ports if p["status"] == "LISTEN")
        conns = sum(1 for p in self.ports if p["status"] == "ESTABLISHED")
        up_count = sum(1 for a in self.adapters if a["up"])
        ts = time.strftime("%H:%M:%S", time.localtime(self.last_ts)) if self.last_ts else "—"
        self.lbl_stat_left.configure(
            text=f"适配器 {len(self.adapters)}（已连接 {up_count}）   ·   活跃 IP {active_ips}   ·   "
                 f"监听端口 {listening}   ·   已建立连接 {conns}")
        extra = "已暂停" if self.paused else f"更新于 {ts}"
        if time.time() >= getattr(self, "_toast_until", 0):
            self.lbl_stat_right.configure(text=f"{extra}   ·   刷新间隔 {int(self.interval)} 秒", fg=MUTED)

    # ---------- 内外网快速切换 ----------
    def _switch_adapters(self):
        """按配置的名称/IP 定位内网、外网网卡；找不到时按特征回退。"""
        lan = wan = None
        lan_ip = str(self.switch_cfg.get("lan_ip", "")).strip()
        lan_name = str(self.switch_cfg.get("lan_name", "")).strip()
        wan_name = str(self.switch_cfg.get("wan_name", "")).strip()

        def v4(ad):
            return [i["ip"] for i in ad["ips"] if i["family"] == "IPv4"]

        for ad in self.adapters:
            name = ad["name"]
            if lan_name and name == lan_name:
                lan = ad
            elif lan_ip and lan is None and lan_ip in v4(ad):
                lan = ad
            elif lan_ip and lan is None and lan_ip.rsplit(".", 1)[0] and \
                    any(ip.startswith(lan_ip.rsplit(".", 1)[0] + ".") for ip in v4(ad)):
                lan = ad
            if wan_name and name == wan_name:
                wan = ad
        if lan is None:
            for ad in self.adapters:
                if any(ip.startswith("10.") for ip in v4(ad)) and ad["up"]:
                    lan = ad
                    break
        if wan is None:
            for ad in self.adapters:
                if ad is not lan and ad["up"] and ad["gateways"] and \
                        (ad["if_type"] == 71 or any(k in ad["name"] for k in ("WLAN", "Wi-Fi", "无线"))):
                    wan = ad
                    break
        return lan, wan

    @staticmethod
    def _mode_of(lan, wan):
        if not lan or not wan:
            return "unknown"
        if lan["metric_v4"] < wan["metric_v4"]:
            return "lan"
        if wan["metric_v4"] < lan["metric_v4"]:
            return "wan"
        return "auto"

    def _repair_network(self):
        """不改优先级，只做一次清理：重放跃点 + 清目的缓存 + 清 DNS + 摘僵连接。

        用于「明显是网断了/应用发不出东西，但不想来回切换」的场景。
        """
        if self.switch_mode not in ("lan", "wan"):
            messagebox.showinfo(APP_NAME, "当前没有明确的优先级状态，请先用左侧按钮切换一次。")
            return
        self._toggle_mode(force=self.switch_mode)

    def _health_state(self, intent):
        """按真实连通判定显示状态：内网优先 / 外网优先 / 切换中。

        - 内网优先：http 探测到内网站点通（默认 coa.crrcgc.cc）
        - 外网优先：探测到百度通
        - 任一条件不满足（含尚未探测出结果）：切换中
        """
        health = getattr(self, "health", {})
        miss = getattr(self, "_health_miss", {})
        prev = getattr(self, "display_state", "switching")

        def ok(key):
            res = health.get(key)
            hit = bool(res and res[0])
            if hit:
                return True
            # 连续失败不到 2 次且刚才就是这个状态，沿用上次结论，避免单次抖动
            return miss.get(key, 9) < 2 and prev == key

        lan_ok, wan_ok = ok("lan"), ok("wan")
        if intent == "lan":
            return "lan" if lan_ok else "switching"
        if intent == "wan":
            return "wan" if wan_ok else "switching"
        if lan_ok:
            return "lan"
        if wan_ok:
            return "wan"
        return "switching"

    def _update_switch_ui(self, mode=None):
        if self._switching or not hasattr(self, "btn_switch"):
            return
        lan, wan = self._switch_adapters()
        self.switch_mode = mode or self._mode_of(lan, wan)
        state = self._health_state(self.switch_mode)
        self.display_state = state

        labels = {
            "lan": ("● 当前：内网优先", PRIMARY),
            "wan": ("● 当前：外网优先", PRIMARY),
            "switching": ("◐ 切换中…", WARN),
        }
        if self.switch_mode == "unknown" and not (getattr(self, "health", {}).get("wan")
                                                  or getattr(self, "health", {}).get("lan")):
            text, color = "○ 未检测到内外网双网卡", MUTED
        else:
            text, color = labels.get(state, labels["switching"])
        self.lbl_mode.configure(text=text, fg=color)

        # 按钮动作按「意图」（跃点比较结果）决定，不受探测延迟影响
        intent = self.switch_mode
        if intent == "unknown":
            self.btn_switch.configure(text="无法切换", state="disabled")
        else:
            target = "外网优先" if intent == "lan" else "内网优先"
            self.btn_switch.configure(text="切换到" + target, state="normal")

        def describe(ad, role):
            ips = [i["ip"] for i in ad["ips"] if i["family"] == "IPv4"]
            return f"{role} {ad['name']} · {ips[0] if ips else '—'} · 跃点 {ad['metric_v4']}"

        parts = []
        health = getattr(self, "health", {})
        for key, name in (("wan", "外网"), ("lan", "内网")):
            res = health.get(key)
            parts.append(f"{name}检测 {'✓' if res[0] else '✗'} {res[1]}" if res
                         else f"{name}检测 …")
        if lan:
            parts.append(describe(lan, "内网"))
        if wan:
            parts.append(describe(wan, "外网"))
        if getattr(self, "_last_switch_ms", 0):
            parts.append(f"上次切换 {self._last_switch_ms:.0f} ms")
        self.lbl_switch_info.configure(text="      ".join(parts) if parts else "未识别到配置中的网卡")

    # ---------- 状态判定：真实连通探测 ----------
    def _probe_health_loop(self):
        """每 8 秒探测一次「外网是否真通」「内网是否真通」，用于三态显示。"""
        self.root.after(8000, self._probe_health_loop)
        self._probe_once()

    def _probe_once(self):
        if getattr(self, "_health_busy", False) or getattr(self, "_switching", False):
            return
        self._health_busy = True
        wan_url = self.switch_cfg.get("wan_check") or "http://www.baidu.com/"
        lan_url = self.switch_cfg.get("lan_check") or "http://coa.crrcgc.cc/"

        def work():
            res = {}

            def one(key, url):
                try:
                    res[key] = netinfo.http_ok(url, 5.0)
                except Exception:
                    res[key] = (False, "异常")

            try:
                ts = [threading.Thread(target=one, args=("wan", wan_url), daemon=True),
                      threading.Thread(target=one, args=("lan", lan_url), daemon=True)]
                for t in ts:
                    t.start()
                for t in ts:
                    t.join(7)
            finally:
                self.root.after(0, lambda: self._health_done(res))

        threading.Thread(target=work, daemon=True).start()

    def _health_done(self, res):
        self._health_busy = False
        self.health.update({k: v for k, v in res.items() if v})
        for k in ("wan", "lan"):
            if k in res:
                self._health_miss[k] = 0 if res[k][0] else self._health_miss.get(k, 0) + 1
        self._update_switch_ui()

    def _toggle_mode(self, force=None):
        """force 为 "lan"/"wan" 时不翻转、直接重放到该优先级（供「修复网络」使用）。"""
        if self._switching:
            return
        if not self.admin:
            if messagebox.askyesno(APP_NAME, "切换网卡优先级需要管理员权限，是否以管理员身份重新启动？"):
                self._elevate()
            return
        lan, wan = self._switch_adapters()
        if not lan or not wan:
            messagebox.showwarning(APP_NAME, "未同时找到内网与外网网卡，无法切换。\n"
                                            "可在程序目录 config.json 的 switch 段修改网卡名称/IP。")
            return
        target = "wan" if self.switch_mode == "lan" else "lan"
        # 若当前实际出口与优先级不符（目的缓存残留），这次点击用于重放+清缓存，不翻转
        repair = False
        if self.switch_mode in ("lan", "wan"):
            ok_egress, _src = self._check_egress(self.switch_mode, lan, wan)
            repair = ok_egress is False
        if repair:
            target = self.switch_mode
        if force in ("lan", "wan"):
            target, repair = force, True
        try:
            low = int(self.switch_cfg.get("low", 10))
            high = int(self.switch_cfg.get("high", 100))
        except Exception:
            low, high = 10, 100
        if low >= high:                     # 配置异常时退回默认
            low, high = 10, 100
        jobs = [(lan["name"], low if target == "lan" else high),
                (wan["name"], low if target == "wan" else high)]
        label = "内网" if target == "lan" else "外网"

        # 保证内外网处于前 2 优先级：其他已连接且有 IPv4 默认网关的网卡
        # 若跃点数不高于 high（可能排进前二），统一抬到 high+1
        pair_names = {lan["name"], wan["name"]}
        bump_val = high + 1
        bumped = []
        for ad in self.adapters:
            if ad["name"] in pair_names or not ad["up"] or "Loopback" in ad["name"]:
                continue
            has_v4_gw = any(":" not in g for g in (ad["gateways"] or []))
            if not has_v4_gw:
                continue                # 无 IPv4 默认网关，不参与默认路由竞争
            if ad["metric_v4"] <= high:
                bumped.append(ad["name"])
                jobs.append((ad["name"], bump_val))
        bump_note = (f"；已抬升 {len(bumped)} 张干扰网卡跃点至 {bump_val}"
                     f"（{'、'.join(bumped)}）" if bumped else "")

        # 内网域名分流：切到内网优先时，配置的后缀强制用内网 DNS 解析
        # （避免公共 DNS 先应答给出外网视图 IP，导致内网资源访问失败）；
        # 切回外网优先时移除规则，恢复公共解析。
        lan_domains = self.switch_cfg.get("lan_domains") or []

        self._switching = True
        self.health = {}            # 清掉旧结论：切换期间先显示「切换中」，等切完重新探测
        self._health_miss = {}
        self.btn_switch.configure(text="正在切换…", state="disabled")
        self.lbl_mode.configure(text="◐ 切换中…", fg=WARN)
        self._toast("正在刷新出口并清缓存…" if repair else f"正在切换到{label}优先…", "info")

        def worker():
            # 第一阶段：写跃点（IP Helper 直调，单张网卡 <2ms）
            t0 = time.perf_counter()
            results = [(name, val) + netinfo.set_metric(name, 4, val) for name, val in jobs]
            metric_ms = (time.perf_counter() - t0) * 1000

            # 关键一步：只改跃点，Windows 不会丢弃已有的目的缓存，同一目标会同时挂着
            # 「旧网关」「新网关」两条记录，实际发包仍走旧网卡（表现为跃点改了但连不上内网）。
            t0 = time.perf_counter()
            cache_ok = netinfo.flush_route_cache()
            cache_ms = (time.perf_counter() - t0) * 1000

            # 顺手摘掉 CLOSE_WAIT 僵连接：应用（微信等）网络变化后常留下对端已关的半连接，
            # 卡住发送队列但不报错，表现就是「网络是通的，文件就是发不出去」。
            try:
                closed, _cerr = netinfo.close_stale_tcp()
            except Exception:
                closed = 0

            self.root.after(0, lambda: self._switch_applied(
                target, results, metric_ms, cache_ms, cache_ok, bump_note,
                bool(lan_domains), closed))

            # 第二阶段（不阻塞界面）：域名分流 → 清 DNS 缓存 → 出口校验 → 实际连通确认
            nrpt_res = []
            if lan_domains:
                if target == "lan":
                    servers = netinfo.dns_servers(lan["name"])
                    if servers:
                        ok, msg = netinfo.nrpt_apply([(ns, servers[0]) for ns in lan_domains])
                        for ns in lan_domains:
                            nrpt_res.append((f"内网DNS分流 {ns}", ok, msg or f"经 {servers[0]}"))
                    else:
                        for ns in lan_domains:
                            nrpt_res.append((f"内网DNS分流 {ns}", False, "未读取到内网 DNS 服务器"))
                else:
                    ok, msg = netinfo.nrpt_apply(remove_names=lan_domains)
                    for ns in lan_domains:
                        nrpt_res.append((f"域名分流恢复 {ns}", ok, msg or "已恢复公共解析"))
            netinfo.flush_dns()
            egress = self._check_egress(target, lan, wan)
            verify = self._verify_switch(lan, wan)
            self.root.after(0, lambda: self._switch_verified(
                target, nrpt_res, verify, egress, lan, wan))

        threading.Thread(target=worker, daemon=True).start()

    @staticmethod
    def _check_egress(target, lan, wan):
        """确认流量真的从优先网卡出去。返回 (是否符合预期, 实际源地址)。"""
        src = netinfo.egress_ip("223.5.5.5")
        if not src:
            return None, ""
        def ips(ad):
            return {i["ip"] for i in ad.get("ips", []) if i["family"] == "IPv4"}
        want, other = (lan, wan) if target == "lan" else (wan, lan)
        if src in ips(want):
            return True, src
        if src in ips(other):
            return False, src
        return None, src

    @staticmethod
    def _verify_switch(lan, wan):
        """两侧网关 + 公网并发探测，确认路由真的通了（而不是只看 netsh 返回码）。"""
        targets = []
        for role, ad in (("内网网关", lan), ("外网网关", wan)):
            gw = next((g for g in (ad.get("gateways") or []) if ":" not in g), "")
            if gw:
                targets.append((role, gw))
        targets.append(("公网", "223.5.5.5"))
        try:
            return netinfo.probe_many(targets, 1000)
        except Exception:
            return []

    def _switch_applied(self, target, results, metric_ms, cache_ms=0.0, cache_ok=True,
                        bump_note="", nrpt_pending=False, closed_stale=0):
        """跃点与目的缓存已处理：立刻刷新界面，不等域名分流。"""
        self._switching = False
        bad = [r for r in results if not r[2]]
        label = "内网" if target == "lan" else "外网"
        if bad:
            detail = "\n".join(f"{r[0]} → 跃点 {r[1]}：{r[3]}" for r in bad)
            self._toast(f"切换失败：{detail}", "err")
            messagebox.showerror(APP_NAME, f"切换到{label}优先失败：\n\n{detail}")
            self._switch_failed = True
        else:
            self._switch_failed = False
            self._last_switch_ms = metric_ms
            tail = " · 域名分流处理中…" if nrpt_pending else ""
            cache_note = f" · 清缓存 {cache_ms:.0f} ms" if cache_ok else " · 清缓存失败"
            stale_note = f" · 清理僵连接 {closed_stale} 条" if closed_stale else ""
            self._toast(
                f"已切换到{label}优先 · 跃点 {metric_ms:.0f} ms{cache_note}{stale_note}{bump_note}{tail}",
                "ok" if cache_ok else "warn")
        self._ad_sig = None
        self._metric_dirty = False
        self._reload_metric_fields(force=True)
        self._update_switch_ui(mode=target if not bad else None)
        self._force_refresh()

    def _switch_verified(self, target, nrpt_res=(), verify=(), egress=None, lan=None, wan=None):
        """域名分流、出口校验与连通探测结果回填（第二阶段）。"""
        self.root.after(400, self._probe_once)      # 切完立刻重判一次状态
        if getattr(self, "_switch_failed", False):
            return
        label = "内网" if target == "lan" else "外网"
        ok_egress, src = egress if isinstance(egress, tuple) else (None, "")
        if ok_egress is False:
            self._toast(f"已切到{label}优先，但流量仍从 {src} 出去（目的缓存未刷新），"
                        f"请再点一次切换，或重启网卡后再试", "warn")
            return
        nrpt_bad = [r for r in nrpt_res if not r[1]]
        need = f"{label}网关"
        bad_need = [v for v in verify if v[0] == need and not v[1]]
        good = " ".join(f"{lbl} {ms:.0f}ms" for lbl, ok, ms in verify if ok)
        if bad_need:
            self._toast(f"已切到{label}优先，但{label}网关无响应，请检查网线/网关配置", "warn")
            return
        if nrpt_bad:
            detail = "；".join(f"{r[0]}：{r[2]}" for r in nrpt_bad)
            self._toast(f"跃点已生效，但域名分流未完全生效：{detail}", "warn")
            return
        msg = f"已切换到{label}优先 · 跃点 {self._last_switch_ms:.0f} ms"
        if ok_egress:
            msg += f" · 出口 {src}"
        if good:
            msg += f" · 实测 {good}"
        if nrpt_res:
            msg += " · 域名分流已更新" if target == "lan" else " · 域名分流已恢复"
        self._toast(msg, "ok")

    # ---------- 渲染：网卡 ----------
    @staticmethod
    def _ad_key(ad):
        name = ad["name"]
        is_loop = "Loopback" in name or name.lower().startswith("loopback")
        return (is_loop, 0 if ad["up"] else 1, ad["metric_v4"], name)

    def _render_adapters(self):
        sig = tuple((a["guid"], a["up"], a["metric_v4"], a["metric_v6"],
                     tuple(i["ip"] for i in a["ips"])) for a in self.adapters)
        if sig != self._ad_sig:
            self._ad_sig = sig

            tv = self.tv_ad
            self._busy = True
            sel = self.select_guid
            yv = tv.yview()
            tv.delete(*tv.get_children())

            meta = {}
            idx = 0
            for ad in sorted(self.adapters, key=self._ad_key):
                ips = ad["ips"] or [None]
                rate = self.rates.get(ad["name"], (0.0, 0.0))
                loop = "Loopback" in ad["name"]
                for i, info in enumerate(ips):
                    first = i == 0
                    if ad["up"]:
                        state = "● 已连接"
                    else:
                        state = "○ 未连接"
                    fam = info["family"] if info else ""
                    ip_txt = info["ip"] if info else "—"
                    prefix = f"/{info['prefix']}" if info else ""
                    gw = "—"
                    if ad["gateways"]:
                        same_fam = [g for g in ad["gateways"] if (":" in g) == (fam == "IPv6")]
                        if same_fam:
                            gw = same_fam[0]
                    metric = 0
                    if info:
                        metric = ad["metric_v4"] if fam == "IPv4" else ad["metric_v6"]
                    iid = f"{ad['guid']}#{idx}"
                    meta[iid] = (ad["name"], first, loop)
                    idx += 1
                    kind = "loop" if loop else ("on" if ad["up"] else "off")
                    tv.insert("", "end", iid=iid, tags=(f"{kind}{idx % 2}",), values=(
                        ad["name"] if first else "",
                        state if first else "",
                        fam,
                        ip_txt,
                        prefix,
                        gw if first else "",
                        metric if metric else "—",
                        fmt_rate(rate[0]) if first and not loop else "",
                        fmt_rate(rate[1]) if first and not loop else "",
                    ))
            self._row_meta = meta
            self._busy = False
            if sel:
                for child in tv.get_children():
                    if child.split("#")[0] == sel:
                        tv.selection_set(child)
                        tv.see(child)
                        break
            try:
                tv.yview_moveto(yv[0])
            except Exception:
                pass
        self._update_rates()

    def _update_rates(self):
        """只刷新下行/上行两列，避免整表重建覆盖用户操作。"""
        meta = getattr(self, "_row_meta", {})
        if not meta:
            return
        tv = self.tv_ad
        for iid, (name, first, loop) in meta.items():
            if not first or loop or not tv.exists(iid):
                continue
            rx, tx = self.rates.get(name, (0.0, 0.0))
            tv.set(iid, "down", fmt_rate(rx))
            tv.set(iid, "up", fmt_rate(tx))

    def _on_ad_select(self, _evt=None):
        if self._busy:
            return
        sel = self.tv_ad.selection()
        if not sel:
            self.select_guid = None
            self._set_metric_enabled(False)
            self.lbl_sel.configure(text="未选择适配器", fg=MUTED)
            return
        guid = sel[0].split("#")[0]
        if guid == self.select_guid:
            return  # 同一适配器的例行刷新，保留用户正在输入的内容
        self.select_guid = guid
        self._metric_dirty = False
        self._reload_metric_fields(force=True)
        ad = self._current_adapter()
        if ad:
            for panel in list(self._traffic_panels):
                try:
                    panel.follow_adapter(ad["name"])
                except Exception:
                    pass

    def _current_adapter(self):
        if not self.select_guid:
            return None
        for a in self.adapters:
            if a["guid"] == self.select_guid:
                return a
        return None

    def _mark_metric_dirty(self, _evt=None):
        self._metric_dirty = True

    def _reload_metric_fields(self, force=False):
        ad = self._current_adapter()
        if not ad:
            self._set_metric_enabled(False)
            return
        self._set_metric_enabled(True)
        if self._metric_dirty and not force:
            return  # 用户正在输入，跳过覆盖
        self.var_m4.set(str(ad["metric_v4"]) if ad["metric_v4"] else "")
        self.var_m6.set(str(ad["metric_v6"]) if ad["metric_v6"] else "")
        kind = "无线" if ad["if_type"] == 71 else ("以太网" if ad["if_type"] == 6 else "虚拟/其他")
        self.lbl_sel.configure(
            text=f"{ad['name']} · {kind} · MTU {ad['mtu']}",
            fg=TEXT)

    def _reset_metric_input(self):
        self._metric_dirty = False
        self._reload_metric_fields()

    def _set_metric_enabled(self, on):
        state = "normal" if on else "disabled"
        for w in (self.ent_m4, self.ent_m6, self.btn_apply, self.btn_auto, self.btn_reset):
            try:
                w.configure(state=state)
            except Exception:
                pass

    def _apply_metric(self, auto=False):
        ad = self._current_adapter()
        if not ad:
            messagebox.showinfo(APP_NAME, "请先在列表中选择一块网卡。")
            return
        if not self.admin:
            if messagebox.askyesno(APP_NAME, "修改跃点数需要管理员权限，是否以管理员身份重新启动？"):
                self._elevate()
            return

        jobs = []
        if auto:
            jobs = [(4, None), (6, None)]
        else:
            raw4, raw6 = self.var_m4.get().strip(), self.var_m6.get().strip()
            for fam, raw, cur in ((4, raw4, ad["metric_v4"]), (6, raw6, ad["metric_v6"])):
                if raw == "":
                    continue
                try:
                    val = int(raw)
                except ValueError:
                    messagebox.showwarning(APP_NAME, f"IPv{fam} 跃点数必须是 1–9999 的整数。")
                    return
                if not 1 <= val <= 9999:
                    messagebox.showwarning(APP_NAME, f"IPv{fam} 跃点数必须在 1–9999 之间。")
                    return
                if val != cur:
                    jobs.append((fam, val))
            if not jobs:
                self._toast("输入值与当前跃点数相同，无需修改。", "info")
                return

        name = ad["name"]
        self._toast("正在应用…", "info")
        self.btn_apply.configure(state="disabled")

        def worker():
            results = []
            for fam, val in jobs:
                ok, msg = netinfo.set_metric(name, fam, val)
                results.append((fam, val, ok, msg))
            self.root.after(0, lambda: self._metric_done(name, results))

        threading.Thread(target=worker, daemon=True).start()

    def _metric_done(self, name, results):
        self.btn_apply.configure(state="normal")
        bad = [r for r in results if not r[2]]
        if bad:
            detail = "\n".join(f"IPv{r[0]} → {r[3]}" for r in bad)
            self._toast(f"修改失败：{detail}", "err")
            messagebox.showerror(APP_NAME, f"设置 {name} 的跃点数失败：\n\n{detail}\n\n提示：请确认程序以管理员身份运行。")
        else:
            parts = []
            for f, v, _ok, _msg in results:
                parts.append(f"IPv{f}=" + ("自动" if v is None else str(v)))
            self._toast(f"{name} 已更新：" + ", ".join(parts), "ok")
        self._ad_sig = None
        self._metric_dirty = False
        self._reload_metric_fields(force=True)
        self._force_refresh()

    def _toast(self, msg, level="info"):
        color = {"ok": OK, "err": ERR, "warn": WARN}.get(level, MUTED)
        self._toast_until = time.time() + 4
        self.lbl_stat_right.configure(text=msg, fg=color)
        self._toast_seq = getattr(self, "_toast_seq", 0) + 1
        seq = self._toast_seq
        self.root.after(4000, lambda: self._clear_toast(seq))

    def _clear_toast(self, seq=None):
        if seq is not None and seq != getattr(self, "_toast_seq", 0):
            return                       # 已有更新的提示，别把新消息提前擦掉
        self._toast_until = 0
        self._update_status()
        self.lbl_stat_right.configure(fg=MUTED)

    # ---------- 渲染：端口 ----------
    def _invalidate_ports(self):
        self._port_sig = None
        self._render_ports(force=True)

    def _filtered_ports(self):
        q = self.var_search.get().strip().lower()
        only_listen = self.var_listen.get()
        use_tcp, use_udp = self.var_tcp.get(), self.var_udp.get()
        out = []
        for r in self.ports:
            is_tcp = r["proto"].startswith("TCP")
            if is_tcp and not use_tcp:
                continue
            if not is_tcp and not use_udp:
                continue
            if only_listen and r["status"] != "LISTEN":
                continue
            if q:
                hay = f'{r["local"]} {r["port"]} {r["pid"]} {r["proc"]} {r["remote"]} {r["proto"]}'.lower()
                if q not in hay:
                    continue
            out.append(r)
        out.sort(key=lambda r: (r["port"], r["proto"], r["local"]))
        return out

    def _render_ports(self, force=False):
        rows = self._filtered_ports()
        sig = tuple((r["proto"], r["local"], r["remote"], r["status"], r["pid"]) for r in rows)
        self.lbl_port_count.configure(text=f"共 {len(rows)} 条（全部 {len(self.ports)}）")
        if sig == self._port_sig and not force:
            return
        self._port_sig = sig

        tv = self.tv_pt
        yv = tv.yview()
        tv.delete(*tv.get_children())
        for i, r in enumerate(rows):
            if r["status"] == "LISTEN":
                kind = "l"
            elif r["status"] == "ESTABLISHED":
                kind = "e"
            else:
                kind = "o"
            tv.insert("", "end", tags=(f"{kind}{i % 2}",), values=(
                r["proto"], r["local"], r["port"], r["remote"], r["status"], r["pid"] or "—", r["proc"]))
        try:
            tv.yview_moveto(yv[0])
        except Exception:
            pass

    def _port_menu(self, event):
        iid = self.tv_pt.identify_row(event.y)
        if not iid:
            return
        self.tv_pt.selection_set(iid)
        vals = self.tv_pt.item(iid, "values")
        menu = tk.Menu(self.root, tearoff=0, font=self.fp(11))
        menu.add_command(label="复制本地地址", command=lambda: self._copy(vals[1]))
        menu.add_command(label="复制端口号", command=lambda: self._copy(vals[2]))
        menu.add_command(label="复制进程名", command=lambda: self._copy(vals[6]))
        menu.add_separator()
        menu.add_command(label="复制整行", command=lambda: self._copy("  ".join(str(v) for v in vals)))
        menu.tk_popup(event.x_root, event.y_root)

    def _ad_menu(self, event):
        iid = self.tv_ad.identify_row(event.y)
        if not iid:
            return
        self.tv_ad.selection_set(iid)
        self._on_ad_select()
        vals = self.tv_ad.item(iid, "values")
        menu = tk.Menu(self.root, tearoff=0, font=self.fp(11))
        menu.add_command(label="复制 IP", command=lambda: self._copy(vals[3]))
        menu.add_command(label="复制网卡名称", command=lambda: self._copy(vals[0]))
        menu.add_separator()
        menu.add_command(label="复制整行", command=lambda: self._copy("  ".join(str(v) for v in vals)))
        menu.tk_popup(event.x_root, event.y_root)

    def _copy(self, text):
        self.root.clipboard_clear()
        self.root.clipboard_append(str(text))
        self._toast("已复制到剪贴板", "ok")

    # ---------- 探活 ----------
    def _add_probe(self):
        host = self.var_p_host.get().strip() or "127.0.0.1"
        raw_port = self.var_p_port.get().strip()
        try:
            port = int(raw_port)
            assert 1 <= port <= 65535
        except Exception:
            messagebox.showwarning(APP_NAME, "端口号必须是 1–65535 的整数。")
            return
        name = self.var_p_name.get().strip() or f"{host}:{port}"
        for p in self.probes:
            if p["host"] == host and p["port"] == port:
                self._toast("该目标已在列表中", "info")
                return
        self._probe_seq += 1
        item = {"id": self._probe_seq, "name": name, "host": host, "port": port,
                "ok": None, "ms": 0.0, "err": "", "ts": ""}
        self.probes.append(item)
        self.var_p_name.set("")
        self.var_p_port.set("")
        self._refresh_probe_table()
        self._save_config()
        self._probe_one(item)

    def _del_probe(self):
        sel = self.tv_pb.selection()
        if not sel:
            return
        self.probes = [p for p in self.probes if f"p{p['id']}" not in sel]
        self._refresh_probe_table()
        self._save_config()

    def _refresh_probe_table(self):
        tv = self.tv_pb
        tv.delete(*tv.get_children())
        for i, p in enumerate(self.probes):
            if p["ok"] is True:
                kind, res = "ok", f"● 通  {p['ms']:.0f} ms"
                lat = f"{p['ms']:.1f} ms"
            elif p["ok"] is False:
                kind, res = "bad", "● 不通"
                lat = "—"
            else:
                kind, res = "wait", "○ 检测中"
                lat = "—"
            tv.insert("", "end", iid=f"p{p['id']}", tags=(f"{kind}{i % 2}",), values=(
                p["name"], f"{p['host']}:{p['port']}", res, lat, p["ts"] or "—"))

    def _probe_all(self):
        for p in self.probes:
            self._probe_one(p)

    def _probe_one(self, item):
        if item["id"] in self._probing:
            return
        self._probing.add(item["id"])

        def work():
            t0 = time.perf_counter()
            ok, err = False, ""
            try:
                with socket.create_connection((item["host"], item["port"]), timeout=2.0):
                    ok = True
            except Exception as e:
                err = str(e)
            ms = (time.perf_counter() - t0) * 1000
            self.probe_q.put((item["id"], ok, ms, err))

        threading.Thread(target=work, daemon=True).start()

    def _drain_probe(self):
        try:
            while True:
                pid, ok, ms, err = self.probe_q.get_nowait()
                self._probing.discard(pid)
                for p in self.probes:
                    if p["id"] == pid:
                        p["ok"], p["ms"], p["err"] = ok, ms, err
                        p["ts"] = time.strftime("%H:%M:%S")
                        iid = f"p{pid}"
                        if self.tv_pb.exists(iid):
                            idx = self.tv_pb.index(iid)
                            kind = "ok" if ok else "bad"
                            self.tv_pb.item(iid, tags=(f"{kind}{idx % 2}",), values=(
                                p["name"], f"{p['host']}:{p['port']}",
                                f"● 通  {ms:.0f} ms" if ok else "● 不通",
                                f"{ms:.1f} ms" if ok else "—", p["ts"]))
                        break
        except queue.Empty:
            pass

    def _auto_probe(self):
        if not self.paused and self.probes:
            self._probe_all()
        self.root.after(5000, self._auto_probe)

    # ---------- 交互 ----------
    def _on_interval(self, _evt=None):
        txt = self.var_interval.get()
        try:
            self.interval = float(txt.split()[0])
        except Exception:
            self.interval = 2.0
        self._update_status()
        self._save_config()

    def _toggle_pause(self):
        self.paused = not self.paused
        self.btn_pause.configure(text="继续" if self.paused else "暂停")
        self._update_status()

    def _force_refresh(self):
        self._ad_sig = None
        self._port_sig = None
        self.collector.stop_evt.set()
        self.collector = Collector(self)
        self.collector.start()

    def _elevate(self):
        try:
            if getattr(sys, "frozen", False):
                exe, params = sys.executable, ""
            else:
                exe = sys.executable
                params = f'"{os.path.abspath(__file__)}"'
            ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params,
                                                      os.path.dirname(exe), 1)
            if ret > 32:
                self.root.after(300, self.root.destroy)
        except Exception as e:
            messagebox.showerror(APP_NAME, f"提权失败：{e}")

    # ---------- 配置 ----------
    def _load_config(self):
        self._cfg = {}
        try:
            with open(config_path(), "r", encoding="utf-8") as f:
                self._cfg = json.load(f)
        except Exception:
            pass
        self.interval = float(self._cfg.get("interval", 2))
        self._hint_open = bool(self._cfg.get("hint_open", True))
        # 默认留空：按「10.x 网段 + 无线网卡特征」自动识别，用户可在 config.json 的 switch 段指定
        self.switch_cfg = {"lan_ip": "", "lan_name": "", "wan_name": "",
                           "low": 10, "high": 100,
                           "wan_check": "http://www.baidu.com/",
                           "lan_check": "http://coa.crrcgc.cc/"}
        user_switch = self._cfg.get("switch", {})
        if isinstance(user_switch, dict):
            self.switch_cfg.update(user_switch)
        user_usb = self._cfg.get("usb_alarm", {})
        if isinstance(user_usb, dict):
            self.usb_cfg["nic"] = str(user_usb.get("nic", "") or "")
            self.usb_cfg["enabled"] = bool(user_usb.get("enabled", True))
            if user_usb.get("period") in ("day", "month"):
                self.usb_cfg["period"] = user_usb["period"]
            try:
                uval = float(user_usb.get("value", 10.0))
                if uval > 0:
                    self.usb_cfg["value"] = uval
            except Exception:
                pass
            if user_usb.get("unit") in ("MB", "GB"):
                self.usb_cfg["unit"] = user_usb["unit"]
        probes = self._cfg.get("probes", [])
        for i, p in enumerate(probes):
            self._probe_seq = max(self._probe_seq, i + 1)
            self.probes.append({"id": i + 1, "name": p.get("name", ""), "host": p.get("host", ""),
                                "port": int(p.get("port", 0)), "ok": None, "ms": 0.0,
                                "err": "", "ts": ""})

        self.auto_check = bool(self._cfg.get("ip_auto_check", True))
        for i, it in enumerate(self._cfg.get("ip_list", [])):
            self._ip_seq = max(self._ip_seq, i + 1)
            self.ip_items.append({"id": i + 1, "name": it.get("name", ""),
                                  "ip": it.get("ip", ""), "note": it.get("note", ""),
                                  "ok": None, "ms": 0.0, "err": "", "ts": "",
                                  "web": None, "web_label": "", "web_detail": "", "web_ts": 0.0})

    def _save_config(self):
        cfg = {"interval": self.interval,
               "hint_open": bool(getattr(self, "_hint_open", True)),
               "switch": self.switch_cfg,
               "ip_auto_check": bool(self.var_auto_check.get()) if hasattr(self, "var_auto_check") else self.auto_check,
               "usb_alarm": dict(self.usb_cfg),
               "ip_list": [{"name": it["name"], "ip": it["ip"], "note": it["note"]}
                           for it in self.ip_items],
               "probes": [{"name": p["name"], "host": p["host"], "port": p["port"]} for p in self.probes]}
        try:
            with open(config_path(), "w", encoding="utf-8") as f:
                json.dump(cfg, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def _on_close(self):
        self._save_config()
        self.traffic.save(traffic_path(), force=True)
        try:
            self.collector.stop_evt.set()
        except Exception:
            pass
        netinfo.shutdown_ps()
        self.root.destroy()


def main():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass
    root = tk.Tk()
    app = App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
