"""界面自测：验证「状态判定说明」的展开/收起。"""
import os
import sys
import tkinter as tk

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import netmon  # noqa: E402

root = tk.Tk()
app = netmon.App(root)
root.after(6000, app._toggle_hint)     # 6 秒后点击"收起"
root.after(11000, app._toggle_hint)    # 11 秒后再点一次"展开"
root.after(16000, root.destroy)
root.mainloop()
print("done")
