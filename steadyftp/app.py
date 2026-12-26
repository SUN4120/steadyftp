# -*- coding: utf-8 -*-
"""稳传 FTP 服务入口：FTP 核心 + 本机控制台(HTTP 127.0.0.1) + 托盘。"""
import argparse
import collections
import ctypes
import json
import logging
import logging.handlers
import os
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from . import __version__ as VERSION
from . import config as cfgmod
from .config import ConfigStore, generate_password, make_user, validate_config
from .ftp_core import FtpServer, local_ipv4_interfaces, local_ipv4_networks, primary_lan_ip

APP_NAME = "稳传 FTP"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE = "SteadyFTPServer"
# 定时维护到点时若仍有人在使用：不打断，改为多少秒后重试（而不是再等一整个间隔）
MAINT_RETRY_SEC = 60

log = logging.getLogger("steadyftp")


# --------------------------------------------------------------------------- logging
class RingHandler(logging.Handler):
    def __init__(self, maxlen=800):
        super().__init__()
        self.records = collections.deque(maxlen=maxlen)
        self._lock = threading.Lock()

    def emit(self, record):
        try:
            msg = self.format(record)
            with self._lock:
                self.records.append(msg)
        except Exception:
            pass

    def tail(self, n=200):
        with self._lock:
            return list(self.records)[-n:]


RING = RingHandler()


def setup_logging(log_dir):
    os.makedirs(log_dir, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s.%(msecs)03d | %(levelname)-7s | %(message)s", "%Y-%m-%d %H:%M:%S")
    logger = logging.getLogger("steadyftp")
    logger.setLevel(logging.INFO)
    for h in list(logger.handlers):
        logger.removeHandler(h)
    fh = logging.handlers.TimedRotatingFileHandler(
        os.path.join(log_dir, "ftp.log"), when="midnight", backupCount=60, encoding="utf-8", delay=True)
    fh.setFormatter(fmt)
    logger.addHandler(fh)
    RING.setFormatter(fmt)
    logger.addHandler(RING)
    return logger


# --------------------------------------------------------------------------- autostart
def _exe_command():
    if getattr(sys, "frozen", False):
        return '"%s" --tray' % sys.executable
    script = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "run_steadyftp.py")
    pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    exe = pyw if os.path.exists(pyw) else sys.executable
    return '"%s" "%s" --tray' % (exe, script)


def sync_autostart(enabled):
    """写/删当前用户的开机启动项（无需管理员权限）。设置 STEADYFTP_NO_REGISTRY=1 可禁用，供测试使用。"""
    if os.environ.get("STEADYFTP_NO_REGISTRY") == "1":
        return False
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            if enabled:
                winreg.SetValueEx(k, RUN_VALUE, 0, winreg.REG_SZ, _exe_command())
            else:
                try:
                    winreg.DeleteValue(k, RUN_VALUE)
                except FileNotFoundError:
                    pass
        return True
    except OSError:
        return False


def autostart_enabled():
    if os.environ.get("STEADYFTP_NO_REGISTRY") == "1":
        return False
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, RUN_VALUE)
            return bool(val)
    except OSError:
        return False


# --------------------------------------------------------------------------- application state
class App:
    def __init__(self, store, cfg, log_dir, headless=False):
        self.store = store
        self.cfg = cfg
        self.log_dir = log_dir
        self.headless = headless
        self.lock = threading.RLock()
        self.server = FtpServer(cfg, log_dir)
        self.last_error = None
        self.tray_icon = None
        self.admin_server = None
        self.exit_event = threading.Event()
        now = time.time()
        self.last_maint_check = now
        self.next_maint_check = now + self._maint_interval()
        self.last_auto_restart = None
        self.last_maint_result = None
        self.last_maint_busy = 0
        self._maint_thread = None

    def _maint_interval(self):
        try:
            minutes = int(self.cfg.get("auto_refresh_minutes", 30))
        except (TypeError, ValueError):
            minutes = 30
        return max(1, minutes) * 60

    # ---- server lifecycle ----
    def start_server(self):
        with self.lock:
            if self.server.is_running():
                return True, None
            try:
                self.server = FtpServer(self.cfg, self.log_dir)
                self.server.start()
                self.last_error = None
                # 从本次启动/重启起重新计算下一次定时维护时间
                now = time.time()
                self.last_maint_check = now
                self.next_maint_check = now + self._maint_interval()
                self.last_maint_result = None
                self.last_maint_busy = 0
                return True, None
            except Exception as exc:
                self.last_error = str(exc)
                log.error("START 启动失败：%s", exc)
                return False, str(exc)

    def stop_server(self):
        with self.lock:
            try:
                self.server.stop()
            except Exception as exc:
                log.error("STOP 停止异常：%s", exc)
            self.last_error = None
            return True

    def restart_server(self):
        with self.lock:
            self.stop_server()
            time.sleep(0.2)
            return self.start_server()

    # ---- periodic maintenance ----
    def start_maintenance(self):
        """启动后台定时维护线程：定期检查无人使用时自动重启 FTP 服务，释放长时间运行残留的状态。"""
        if self._maint_thread and self._maint_thread.is_alive():
            return
        self._maint_thread = threading.Thread(target=self._maintenance_loop, name="maintenance", daemon=True)
        self._maint_thread.start()

    def _maintenance_loop(self):
        while not self.exit_event.wait(5.0):
            try:
                self.maintenance_tick()
            except Exception:
                log.exception("MAINT 定时维护异常")

    def maintenance_tick(self, now=None):
        """执行一次定时维护判断（可传入 now 便于测试）。

        规则：每 auto_refresh_minutes 分钟检查一次；到点时若服务正在运行且没有任何连接在使用，
        就重启 FTP 服务重置状态。若检查时仍有连接/传输，不打断用户，改为约 1 分钟后重试，
        所有连接断开、服务空闲后立即重启，而不是再等一整个间隔。
        返回动作标记：disabled / not_due / stopped / busy / restarted / failed。
        """
        now = time.time() if now is None else float(now)
        if not self.cfg.get("auto_refresh_enabled", True):
            return "disabled"
        interval = self._maint_interval()
        if self.next_maint_check is None:
            self.next_maint_check = (self.last_maint_check or now) + interval
        if now < self.next_maint_check:
            return "not_due"
        self.last_maint_check = now
        srv = self.server
        if not srv.is_running():
            self.next_maint_check = now + interval
            self.last_maint_result = "stopped"
            self.last_maint_busy = 0
            return "stopped"
        with srv._lock:
            active = [s for s in srv.sessions.values() if not s.closed]
        if active:
            retry = min(MAINT_RETRY_SEC, interval)
            self.next_maint_check = now + retry
            self.last_maint_result = "busy"
            self.last_maint_busy = len(active)
            log.info("MAINT 定时检查：仍有 %d 个连接在使用，暂不重启（%d 秒后重试）", len(active), retry)
            return "busy"
        uptime = now - (srv.started_at or now)
        log.info("MAINT 定时检查：当前无人使用（服务已连续运行 %.0f 分钟），自动重启 FTP 服务以释放状态", uptime / 60)
        ok, err = self.restart_server()
        self.last_auto_restart = time.time()
        if ok:
            self.last_maint_result = "restarted"
            self.last_maint_busy = 0
            log.info("MAINT 自动重启完成，FTP 服务状态已重置")
            return "restarted"
        self.last_maint_result = "failed"
        self.last_maint_busy = 0
        self.next_maint_check = time.time() + min(MAINT_RETRY_SEC, interval)
        log.error("MAINT 自动重启失败：%s", err)
        return "failed"

    # ---- config updates ----
    def apply_config(self, payload):
        with self.lock:
            merged = dict(self.cfg)
            editable = ["root", "port", "allow_networks", "max_connections", "max_per_ip",
                        "idle_timeout_sec", "passive_port_min", "passive_port_max",
                        "welcome", "allow_anonymous", "allow_local_lan", "permissions", "autostart",
                        "auto_refresh_enabled", "auto_refresh_minutes"]
            for k in editable:
                if k in payload:
                    merged[k] = payload[k]
            if isinstance(merged.get("allow_networks"), str):
                merged["allow_networks"] = [x for x in merged["allow_networks"].replace(",", "\n").splitlines()]
            new_cfg = validate_config(merged)
            self.store.save(new_cfg)
            self.cfg.clear()
            self.cfg.update(new_cfg)
            sync_autostart(bool(new_cfg.get("autostart")))
            ok, err = self.restart_server()
            return ok, err

    def user_op(self, payload):
        with self.lock:
            op = payload.get("op")
            name = str(payload.get("name") or "").strip()
            password = str(payload.get("password") or "")
            users = list(self.cfg.get("users") or [])
            if op == "add":
                if not name:
                    return False, "用户名不能为空"
                if any(c.isspace() for c in name):
                    return False, "用户名不能包含空格"
                if len(name) > 32:
                    return False, "用户名最长 32 位"
                if any(u["name"].lower() == name.lower() for u in users):
                    return False, "用户名已存在"
                if len(password) < 4:
                    return False, "密码至少 4 位"
                users.append(make_user(name, password))
            elif op == "pass":
                if len(password) < 4:
                    return False, "密码至少 4 位"
                target = next((u for u in users if u["name"] == name), None)
                if not target:
                    return False, "用户不存在"
                target.update(make_user(name, password))
                del target["name"]
                target["name"] = name
            elif op == "del":
                before = len(users)
                users = [u for u in users if u["name"] != name]
                if len(users) == before:
                    return False, "用户不存在"
            else:
                return False, "未知操作"
            merged = dict(self.cfg)
            merged["users"] = users
            try:
                new_cfg = validate_config(merged)
            except ValueError as exc:
                return False, str(exc)
            self.store.save(new_cfg)
            self.cfg.clear()
            self.cfg.update(new_cfg)
            log.info("ADMIN 账号变更 op=%s name=%s", op, name)
            return True, None

    def _root_stats(self):
        """共享目录文件数与体积，结果缓存 10 秒，避免每次刷新都遍历大目录。"""
        now = time.time()
        cache = getattr(self, "_root_cache", None)
        key = self.cfg["root"]
        if cache and cache[0] == key and now - cache[1] < 10:
            return cache[2], cache[3]
        files = total = 0
        try:
            with os.scandir(key) as it:
                for e in it:
                    try:
                        if e.is_file():
                            files += 1
                            total += e.stat().st_size
                    except OSError:
                        pass
        except OSError:
            pass
        self._root_cache = (key, now, files, total)
        return files, total

    def status(self):
        srv = self.server
        with srv._lock:
            sessions = []
            for s in list(srv.sessions.values()):
                sessions.append({
                    "ip": s.peer_ip,
                    "user": s.user or "",
                    "authed": s.authed,
                    "cwd": s.cwd,
                    "seconds": int(time.time() - s.started),
                    "bytes": getattr(s, "bytes_sent", 0),
                })
        primary = primary_lan_ip()
        urls = ["ftp://%s/" % primary if int(self.cfg["port"]) == 21 else "ftp://%s:%d/" % (primary, int(self.cfg["port"]))]
        for addr, _net in local_ipv4_interfaces():
            if addr != primary:
                u = "ftp://%s/" % addr if int(self.cfg["port"]) == 21 else "ftp://%s:%d/" % (addr, int(self.cfg["port"]))
                if u not in urls:
                    urls.append(u)
        root_files, root_bytes = self._root_stats()
        maint_enabled = bool(self.cfg.get("auto_refresh_enabled", True))
        maint_minutes = max(1, int(self.cfg.get("auto_refresh_minutes", 30)))
        next_check = self.next_maint_check if (maint_enabled and self.next_maint_check) else None
        return {
            "app": APP_NAME,
            "version": VERSION,
            "running": srv.is_running(),
            "started_at": srv.started_at,
            "now": time.time(),
            "port": self.cfg["port"],
            "bind": self.cfg["bind"],
            "root": self.cfg["root"],
            "root_files": root_files,
            "root_bytes": root_bytes,
            "urls": urls,
            "lan_subnets": [str(n) for n in local_ipv4_networks()],
            "error": self.last_error,
            "stats": dict(srv.stats),
            "sessions": sessions,
            "autostart": autostart_enabled(),
            "require_login": not bool(self.cfg.get("allow_anonymous")),
            "maintenance": {
                "enabled": maint_enabled,
                "minutes": maint_minutes,
                "last_check": self.last_maint_check,
                "last_restart": self.last_auto_restart,
                "next_check": next_check,
                "last_result": self.last_maint_result,
                "busy_sessions": self.last_maint_busy,
                "retry_sec": min(MAINT_RETRY_SEC, maint_minutes * 60),
            },
            "log_dir": self.log_dir,
            "admin_url": "http://127.0.0.1:%d/" % int(self.cfg["admin_port"]),
        }

    def public_config(self):
        c = dict(self.cfg)
        return {
            "root": c["root"], "port": c["port"], "bind": c["bind"],
            "allow_networks": list(c["allow_networks"]),
            "max_connections": c["max_connections"], "max_per_ip": c["max_per_ip"],
            "idle_timeout_sec": c["idle_timeout_sec"],
            "passive_port_min": c["passive_port_min"], "passive_port_max": c["passive_port_max"],
            "welcome": c["welcome"], "allow_anonymous": c["allow_anonymous"],
            "allow_local_lan": c.get("allow_local_lan", True),
            "permissions": dict(c["permissions"]),
            "users": [{"name": u["name"]} for u in c["users"]],
            "admin_port": c["admin_port"], "autostart": autostart_enabled(),
            "auto_refresh_enabled": bool(c.get("auto_refresh_enabled", True)),
            "auto_refresh_minutes": int(c.get("auto_refresh_minutes", 30)),
            "log_dir": self.log_dir, "app_dir": cfgmod.app_dir(), "version": VERSION,
        }


def pick_folder(title="选择要共享的文件夹"):
    """调 Windows 原生“浏览文件夹”对话框，返回所选路径；取消返回 None。"""
    try:
        from ctypes import wintypes
        class BROWSEINFOW(ctypes.Structure):
            _fields_ = [("hwndOwner", ctypes.c_void_p), ("pidlRoot", ctypes.c_void_p),
                        ("pszDisplayName", ctypes.c_void_p), ("lpszTitle", ctypes.c_wchar_p),
                        ("ulFlags", ctypes.c_uint), ("lpfn", ctypes.c_void_p),
                        ("lParam", ctypes.c_void_p), ("iImage", ctypes.c_int)]
        ole32 = ctypes.windll.ole32
        shell32 = ctypes.windll.shell32
        user32 = ctypes.windll.user32
        try:
            ole32.CoInitializeEx(None, 2)  # STA
        except Exception:
            pass
        shell32.SHBrowseForFolderW.argtypes = [ctypes.POINTER(BROWSEINFOW)]
        shell32.SHBrowseForFolderW.restype = ctypes.c_void_p
        shell32.SHGetPathFromIDListW.argtypes = [ctypes.c_void_p, wintypes.LPWSTR]
        shell32.SHGetPathFromIDListW.restype = wintypes.BOOL
        name_buf = ctypes.create_unicode_buffer(260)
        bi = BROWSEINFOW()
        bi.hwndOwner = user32.GetForegroundWindow()
        bi.pszDisplayName = ctypes.cast(name_buf, ctypes.c_void_p)
        bi.lpszTitle = title
        bi.ulFlags = 0x0001 | 0x0040 | 0x0010  # RETURNONLYFSDIRS | NEWDIALOGSTYLE | EDITBOX
        pidl = shell32.SHBrowseForFolderW(ctypes.byref(bi))
        if not pidl:
            return None
        path_buf = ctypes.create_unicode_buffer(520)
        ok = shell32.SHGetPathFromIDListW(pidl, path_buf)
        try:
            ole32.CoTaskMemFree(ctypes.c_void_p(pidl))
        except Exception:
            pass
        return path_buf.value if ok else None
    except Exception as exc:
        log.warning("DIALOG 选择文件夹失败：%s", exc)
        return None


def open_console_window(admin_port):
    """以独立应用窗口（无地址栏）打开控制台；找不到 Edge/Chrome 则退回默认浏览器。"""
    url = "http://127.0.0.1:%d/" % int(admin_port)
    candidates = []
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"), os.environ.get("LocalAppData")):
        if not base:
            continue
        candidates.append(os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe"))
        candidates.append(os.path.join(base, "Google", "Chrome", "Application", "chrome.exe"))
    for exe in candidates:
        if os.path.exists(exe):
            try:
                subprocess.Popen([exe, "--app=" + url, "--window-size=920,980"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return True
            except OSError:
                continue
    try:
        webbrowser.open(url)
        return True
    except Exception:
        return False


# --------------------------------------------------------------------------- admin HTTP
def make_handler(app):
    candidates = []
    if getattr(sys, "_MEIPASS", None):
        candidates.append(os.path.join(sys._MEIPASS, "steadyftp", "webui.html"))
        candidates.append(os.path.join(sys._MEIPASS, "webui.html"))
    candidates.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "webui.html"))
    webui_path = next((c for c in candidates if os.path.exists(c)), candidates[-1])

    class Handler(BaseHTTPRequestHandler):
        server_version = "SteadyFTP-Admin/" + VERSION

        def log_message(self, fmt, *args):
            pass

        def _host_ok(self):
            host = (self.headers.get("Host") or "").split(":")[0].lower()
            return host in ("127.0.0.1", "localhost", "[::1]")

        def _send_json(self, obj, code=200):
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self):
            if (self.headers.get("X-SteadyFTP") or "") != "1":
                raise ValueError("缺少请求标识")
            length = int(self.headers.get("Content-Length") or 0)
            if length > 1024 * 1024:
                raise ValueError("请求过大")
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw.decode("utf-8"))

        def do_GET(self):
            if not self._host_ok():
                self.send_error(403)
                return
            parsed = urlparse(self.path)
            path = parsed.path
            if path in ("/", "/index.html"):
                try:
                    with open(webui_path, "rb") as f:
                        body = f.read()
                except OSError:
                    self.send_error(500, "webui missing")
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
            elif path == "/api/status":
                self._send_json(app.status())
            elif path in ("/favicon.ico", "/favicon.png", "/apple-touch-icon.png"):
                fp = asset_path("WenChuanFTP.ico" if path.endswith(".ico") else "WenChuanFTP.png")
                if not fp:
                    self.send_error(404)
                    return
                try:
                    with open(fp, "rb") as f:
                        body = f.read()
                except OSError:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "image/x-icon" if path.endswith(".ico") else "image/png")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "public, max-age=86400")
                self.end_headers()
                self.wfile.write(body)
            elif path == "/api/config":
                self._send_json(app.public_config())
            elif path == "/api/logs":
                qs = parse_qs(parsed.query)
                n = int((qs.get("n") or ["200"])[0])
                n = max(10, min(800, n))
                self._send_json({"lines": RING.tail(n)})
            else:
                self.send_error(404)

        def do_POST(self):
            if not self._host_ok():
                self.send_error(403)
                return
            path = urlparse(self.path).path
            try:
                payload = self._read_json()
            except Exception as exc:
                self._send_json({"ok": False, "error": "请求格式错误：%s" % exc}, 400)
                return
            try:
                if path == "/api/config":
                    ok, err = app.apply_config(payload)
                    if ok:
                        self._send_json({"ok": True})
                    else:
                        self._send_json({"ok": False, "error": err}, 200)
                elif path == "/api/user":
                    ok, err = app.user_op(payload)
                    self._send_json({"ok": ok, "error": err} if not ok else {"ok": True})
                elif path == "/api/action":
                    act = payload.get("action")
                    if act == "restart":
                        ok, err = app.restart_server()
                        self._send_json({"ok": ok, "error": err})
                    elif act == "stop":
                        app.stop_server()
                        self._send_json({"ok": True})
                    elif act == "start":
                        ok, err = app.start_server()
                        self._send_json({"ok": ok, "error": err})
                    elif act == "open_root":
                        try:
                            os.startfile(app.cfg["root"])
                        except OSError as exc:
                            self._send_json({"ok": False, "error": str(exc)})
                            return
                        self._send_json({"ok": True})
                    elif act == "open_logs":
                        try:
                            os.startfile(app.log_dir)
                        except OSError as exc:
                            self._send_json({"ok": False, "error": str(exc)})
                            return
                        self._send_json({"ok": True})
                    elif act == "pick_folder":
                        path = pick_folder()
                        self._send_json({"ok": True, "path": path})
                    elif act == "generate_password":
                        self._send_json({"ok": True, "password": generate_password()})
                    else:
                        self._send_json({"ok": False, "error": "未知操作"})
                else:
                    self.send_error(404)
            except ValueError as exc:
                self._send_json({"ok": False, "error": str(exc)}, 400)
            except Exception as exc:
                log.exception("ADMIN 处理请求失败")
                self._send_json({"ok": False, "error": "内部错误：%s" % exc}, 500)

    return Handler


def start_admin(app):
    port = int(app.cfg["admin_port"])
    for attempt in range(3):
        try:
            httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(app))
            httpd.daemon_threads = True
            app.admin_server = httpd
            t = threading.Thread(target=httpd.serve_forever, name="admin-http", daemon=True)
            t.start()
            log.info("ADMIN 控制台已启动：http://127.0.0.1:%d/", port)
            return httpd
        except OSError:
            time.sleep(0.4)
    log.error("ADMIN 控制台端口 %d 无法监听", port)
    return None


# --------------------------------------------------------------------------- tray icon
def asset_path(name):
    """在打包/源码两种运行方式下定位随程序分发的资源（图标等）。"""
    candidates = []
    if getattr(sys, "_MEIPASS", None):
        candidates.append(os.path.join(sys._MEIPASS, "steadyftp", "assets", name))
        candidates.append(os.path.join(sys._MEIPASS, "assets", name))
    here = os.path.dirname(os.path.abspath(__file__))
    candidates.append(os.path.join(here, "assets", name))
    candidates.append(os.path.join(cfgmod.app_dir(), name))
    return next((c for c in candidates if os.path.exists(c)), None)


def _make_icon_image():
    """托盘图标：使用 assets/WenChuanFTP.png 缩放到 64px；资源缺失时退回内置绘制。"""
    try:
        from PIL import Image
        p = asset_path("WenChuanFTP.png")
        if p:
            img = Image.open(p).convert("RGBA")
            return img.resize((64, 64), Image.LANCZOS)
    except Exception as exc:
        log.warning("TRAY 加载自定义图标失败，使用默认图标：%s", exc)
    from PIL import Image, ImageDraw
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((4, 4, 60, 60), radius=14, fill=(31, 111, 235, 255))
    # 向下的箭头（下载）
    d.polygon([(24, 14), (40, 14), (40, 32), (50, 32), (32, 52), (14, 32), (24, 32)], fill=(255, 255, 255, 255))
    return img


def run_tray(app):
    try:
        import pystray
    except Exception as exc:
        log.warning("TRAY 托盘组件不可用：%s", exc)
        return False

    def on_console(icon, item):
        open_console_window(app.cfg["admin_port"])

    def on_root(icon, item):
        try:
            os.startfile(app.cfg["root"])
        except OSError:
            pass

    def on_restart(icon, item):
        app.restart_server()

    def on_quit(icon, item):
        app.exit_event.set()
        try:
            app.stop_server()
        finally:
            if app.admin_server:
                try:
                    app.admin_server.shutdown()
                except Exception:
                    pass
            icon.stop()

    icon = pystray.Icon("SteadyFTP", _make_icon_image(), "稳传 FTP 服务", menu=pystray.Menu(
        pystray.MenuItem("打开控制面板", on_console, default=True),
        pystray.MenuItem("打开共享文件夹", on_root),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("重启共享服务", on_restart),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("退出", on_quit),
    ))
    app.tray_icon = icon
    icon.run()
    return True


# --------------------------------------------------------------------------- main
def acquire_single_instance():
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.CreateMutexW(None, False, "SteadyFTPServer_SingleInstance_v1")
    if kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
        return None
    return handle


def message_box(text, caption=APP_NAME):
    try:
        ctypes.windll.user32.MessageBoxW(None, text, caption, 0x40)
    except Exception:
        pass


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    parser = argparse.ArgumentParser(prog="SteadyFTP")
    parser.add_argument("--tray", action="store_true", help="仅托盘后台运行，不弹出面板（开机自启使用）")
    parser.add_argument("--headless", action="store_true", help="无托盘、日志输出到控制台（调试用）")
    parser.add_argument("--console", action="store_true", help="显示控制台窗口（无托盘）")
    parser.add_argument("--config", help="指定配置文件路径")
    args = parser.parse_args(argv)

    if args.config:
        os.environ["STEADYFTP_CONFIG"] = os.path.abspath(args.config)
    headless = args.headless or args.console

    base_dir = cfgmod.app_dir()
    store = ConfigStore()
    first_run_password = None
    try:
        cfg, first_run_password = store.ensure_default()
    except ValueError as exc:
        msg = "配置文件无效：%s\n配置文件位置：%s" % (exc, store.path)
        log.error(msg)
        if not headless:
            message_box(msg)
        return 2

    log_dir = os.path.join(os.path.dirname(store.path), "logs")
    setup_logging(log_dir)
    if headless:
        con = logging.StreamHandler()
        con.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%H:%M:%S"))
        log.addHandler(con)

    log.info("==== %s v%s 启动，配置=%s，模式=%s ====", APP_NAME, VERSION, store.path, "headless" if headless else "tray")

    if not headless:
        if acquire_single_instance() is None:
            # 已有实例在跑：把它的控制面板叫出来就行
            open_console_window(cfg["admin_port"])
            return 0

    app = App(store, cfg, log_dir, headless=headless)
    sync_autostart(bool(cfg.get("autostart")))
    start_admin(app)
    ok, err = app.start_server()
    app.start_maintenance()
    if first_run_password:
        log.info("FIRST 首次运行已创建默认账号 share，随机密码已写入 credentials.txt")

    if headless:
        if not ok:
            log.error("FTP 服务未启动：%s", err)
        try:
            while not app.exit_event.wait(0.5):
                pass
        except KeyboardInterrupt:
            pass
        finally:
            app.stop_server()
            if app.admin_server:
                app.admin_server.shutdown()
        return 0

    if not ok:
        log.error("FTP 服务未启动：%s（可在控制台修改端口后重启）", err)
    if not args.tray:
        # 用户主动双击启动：直接弹出控制面板（简单模式），关掉窗口后托盘继续在后台跑
        open_console_window(cfg["admin_port"])
    ran = run_tray(app)
    if not ran:
        log.warning("TRAY 托盘不可用，转入后台常驻模式")
        try:
            while not app.exit_event.wait(0.5):
                pass
        except KeyboardInterrupt:
            pass
        finally:
            app.stop_server()
            if app.admin_server:
                app.admin_server.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
