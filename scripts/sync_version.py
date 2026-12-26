# -*- coding: utf-8 -*-
"""把单一版本号同步到各元数据文件。

版本号唯一来源：steadyftp/__init__.py 的 __version__。
同步目标：
- pyproject.toml 的 version
- version_info.txt 的文件版本/产品版本（元组 + 字符串）
- steadyftp/webui.html 的静态兜底版本号（运行时由接口下发实际版本）

用法：python scripts/sync_version.py
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


def save_if_changed(rel, old, new):
    if old == new:
        return False
    with open(os.path.join(ROOT, rel), "w", encoding="utf-8", newline="\n") as f:
        f.write(new)
    return True


def main():
    init = load("steadyftp/__init__.py")
    m = re.search(r'^__version__\s*=\s*"([^"]+)"', init, re.M)
    if not m:
        sys.exit("未在 steadyftp/__init__.py 中找到 __version__")
    ver = m.group(1)
    if not re.match(r"^\d+\.\d+\.\d+$", ver):
        sys.exit("版本号必须形如 X.Y.Z：%r" % ver)
    nums = [int(x) for x in ver.split(".")] + [0]
    tup = "(%d, %d, %d, %d)" % tuple(nums[:4])

    changed = []

    p = load("pyproject.toml")
    p2 = re.sub(r'(?m)^version = "[^"]+"', 'version = "%s"' % ver, p, count=1)
    if save_if_changed("pyproject.toml", p, p2):
        changed.append("pyproject.toml")

    vi = load("version_info.txt")
    vi2 = re.sub(r"filevers=\(\d+, \d+, \d+, \d+\)", "filevers=" + tup, vi)
    vi2 = re.sub(r"prodvers=\(\d+, \d+, \d+, \d+\)", "prodvers=" + tup, vi2)
    vi2 = re.sub(r"StringStruct\(u'FileVersion', u'[^']+'\)", "StringStruct(u'FileVersion', u'%s')" % ver, vi2)
    vi2 = re.sub(r"StringStruct\(u'ProductVersion', u'[^']+'\)", "StringStruct(u'ProductVersion', u'%s')" % ver, vi2)
    if save_if_changed("version_info.txt", vi, vi2):
        changed.append("version_info.txt")

    html = load("steadyftp/webui.html")
    html2 = re.sub(r'(<span id="ver">)v[^<]+(</span>)', r"\g<1>v%s\g<2>" % ver, html)
    html2 = re.sub(r'(<span id="aboutver">)v[^<]+(</span>)', r"\g<1>v%s\g<2>" % ver, html2)
    if save_if_changed("steadyftp/webui.html", html, html2):
        changed.append("steadyftp/webui.html")

    print("version %s synced: %s" % (ver, ", ".join(changed) if changed else "already up to date"))


if __name__ == "__main__":
    main()
