# -*- coding: utf-8 -*-
"""
FTP 核心服务。

设计要点：
1. 每个 TCP 连接对应一个 Session 对象，协议状态（登录态、当前目录、类型、PASV 监听、断点偏移）
   全部是 Session 的实例字段，连接结束即销毁，绝不存在跨连接的全局/共享“当前文件”状态。
2. 每一次 RETR 都在函数内部用局部变量 open() 打开文件、传输、关闭（with 语句），
   文件句柄不会在传输之间复用；任何异常都只影响当前这一条连接，且必定释放句柄与数据端口。
3. 被动模式数据端口每次新建监听、用完即关；接收数据连接时校验来源 IP 必须与控制连接一致，
   防止端口劫持 / FTP bounce。
4. 传输过程中同步计算 SHA-256 并写入日志，任何“内容不对”都可事后对账定位。
5. 应用层网段白名单 + 账号密码 + 默认只读权限，不依赖 Windows 防火墙是否开启。
"""
import errno
import hashlib
import ipaddress
import logging
import locale
import os
import posixpath
import secrets
import socket
import struct
import threading
import time
from datetime import datetime, timezone

log = logging.getLogger("steadyftp")


def local_ipv4_interfaces():
    """读取本机所有活动 IPv4 网卡 (ip, network)，纯 ctypes 调 iphlpapi，不依赖第三方库。"""
    if os.name != "nt":
        return []
    result = []
    try:
        import ctypes
        from ctypes import wintypes

        class MIB_IPADDRROW(ctypes.Structure):
            _fields_ = [
                ("dwAddr", wintypes.DWORD), ("dwIndex", wintypes.DWORD), ("dwMask", wintypes.DWORD),
                ("dwBCastAddr", wintypes.DWORD), ("dwReasmSize", wintypes.DWORD),
                ("unused1", wintypes.USHORT), ("wType", wintypes.USHORT),
            ]

        iphlpapi = ctypes.windll.iphlpapi
        iphlpapi.GetIpAddrTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL]
        iphlpapi.GetIpAddrTable.restype = wintypes.DWORD
        size = wintypes.DWORD(0)
        iphlpapi.GetIpAddrTable(None, ctypes.byref(size), False)
        if size.value == 0:
            return []
        buf = ctypes.create_string_buffer(size.value + 16)
        if iphlpapi.GetIpAddrTable(buf, ctypes.byref(size), False) != 0:
            return []
        count = struct.unpack_from("<I", buf.raw, 0)[0]
        row_size = ctypes.sizeof(MIB_IPADDRROW)
        for i in range(min(count, 64)):
            off = 4 + i * row_size
            if off + row_size > len(buf.raw):
                break
            addr_i, _idx, mask_i = struct.unpack_from("<III", buf.raw, off)
            addr = socket.inet_ntoa(struct.pack("<I", addr_i))
            if addr.startswith("127.") or addr == "0.0.0.0" or addr.startswith("169.254."):
                continue
            try:
                net = ipaddress.ip_interface("%s/%s" % (addr, socket.inet_ntoa(struct.pack("<I", mask_i)))).network
            except ValueError:
                continue
            # 198.18.0.0/15 是代理软件 TUN/基准测试保留段，不是真实局域网，跳过
            if net.overlaps(ipaddress.ip_network("198.18.0.0/15")):
                continue
            result.append((addr, net))
    except Exception:
        return []
    return result


def local_ipv4_networks():
    """本机所有活动 IPv4 网卡所在的局域网网段（实时读取，换网/改 IP 自动跟随）。"""
    return [net for _addr, net in local_ipv4_interfaces()]


def _ip_rank(addr):
    ip = ipaddress.ip_address(addr)
    if ip in ipaddress.ip_network("192.168.0.0/16"):
        return 0
    if ip in ipaddress.ip_network("10.0.0.0/8"):
        return 1
    if ip in ipaddress.ip_network("172.16.0.0/12"):
        return 2
    if ip.is_private:
        return 3
    return 4


def primary_lan_ip():
    """对外展示的访问地址：优先真实家用/办公局域网段（192.168 > 10 > 172.16），
    自动跳过代理 TUN 虚拟网卡，更换网络后自动跟随变化。"""
    ifaces = local_ipv4_interfaces()
    if ifaces:
        return sorted(ifaces, key=lambda t: (_ip_rank(t[0]), t[0]))[0][0]
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("223.5.5.5", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
        finally:
            s.close()
    except OSError:
        pass
    return "127.0.0.1"

CRLF = "\r\n"
CHUNK = 256 * 1024
MAX_LINE = 4096


class FTPError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def _now_utc():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _to_iso_utc(ts):
    return datetime.fromtimestamp(ts, timezone.utc).replace(tzinfo=None).strftime("%Y%m%d%H%M%S")


def _strip_telnet_iac(data):
    """去掉 Telnet IAC 序列（部分客户端发送 ABOR 前会带 0xFF F4 0xFF F2）。"""
    if b"\xff" not in data:
        return data
    out = bytearray()
    i, n = 0, len(data)
    while i < n:
        b = data[i]
        if b == 0xFF and i + 1 < n:
            if data[i + 1] == 0xFF:
                out.append(0xFF)
                i += 2
                continue
            if data[i + 1] in (0xFB, 0xFC, 0xFD, 0xFE) and i + 2 < n:
                i += 3
                continue
            i += 2
            continue
        out.append(b)
        i += 1
    return bytes(out)


class FtpServer:
    def __init__(self, cfg, log_dir):
        self.cfg = cfg
        self.log_dir = log_dir
        self._sock = None
        self._thread = None
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self.sessions = {}
        self.started_at = None
        self.port_actual = None
        self._passive_cursor = 0
        self._login_fail = {}  # ip -> list[timestamps]
        self.stats = {"connections": 0, "rejected": 0, "logins_ok": 0, "logins_fail": 0,
                      "files_served": 0, "bytes_served": 0, "transfer_errors": 0}

    # ---------------- lifecycle ----------------
    def start(self):
        if self._thread and self._thread.is_alive():
            return
        bind = self.cfg.get("bind") or "0.0.0.0"
        port = int(self.cfg["port"])
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((bind, port))
            sock.listen(128)
        except OSError as exc:
            sock.close()
            self._sock = None
            raise RuntimeError("无法监听 %s:%d（%s）。端口可能已被占用。" % (bind, port, exc))
        sock.settimeout(0.5)
        self._sock = sock
        self.port_actual = sock.getsockname()[1]
        self._stop.clear()
        self.started_at = time.time()
        self._thread = threading.Thread(target=self._accept_loop, name="ftp-accept", daemon=True)
        self._thread.start()
        log.info("START 服务已启动，监听 %s:%d，共享目录=%s，允许网段=%s",
                 bind, self.port_actual, self.cfg["root"], ",".join(self.cfg["allow_networks"]) or "（空=拒绝所有）")

    def stop(self):
        self._stop.set()
        sock, self._sock = self._sock, None
        if sock:
            try:
                sock.close()
            except OSError:
                pass
        with self._lock:
            sessions = list(self.sessions.values())
        for s in sessions:
            try:
                s.force_close()
            except Exception:
                pass
        t = self._thread
        if t and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=2.0)
        self._thread = None
        log.info("STOP 服务已停止")

    def is_running(self):
        return bool(self._thread and self._thread.is_alive())

    # ---------------- accept ----------------
    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            peer = addr[0]
            try:
                conn.settimeout(30)
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                conn.close()
                continue
            reason = self._admit(peer)
            if reason:
                self.stats["rejected"] += 1
                log.warning("REJECT 来自 %s 的连接被拒绝：%s", peer, reason)
                try:
                    conn.sendall(("421 " + reason + CRLF).encode("gbk", "replace"))
                except OSError:
                    pass
                try:
                    conn.close()
                except OSError:
                    pass
                continue
            sess = Session(self, conn, addr)
            with self._lock:
                self.sessions[id(sess)] = sess
                self.stats["connections"] += 1
            threading.Thread(target=sess.run, name="ftp-sess-%s" % peer, daemon=True).start()

    def _admit(self, peer):
        allowed, reason = self.peer_allowed(peer)
        if not allowed:
            return reason
        with self._lock:
            active = [s for s in self.sessions.values() if not s.closed]
            if len(active) >= int(self.cfg["max_connections"]):
                return "服务器连接数已满"
            if sum(1 for s in active if s.peer_ip == peer) >= int(self.cfg["max_per_ip"]):
                return "该设备连接数已达上限"
        return None

    def peer_allowed(self, peer):
        """判断来源 IP 是否允许访问。
        规则（按顺序，实时计算，换网/改 IP 无需改配置）：
        1. 本机回环永远允许；
        2. allow_local_lan 开启时，本机任一活动网卡的同一网段自动允许（跟着 DHCP/换 Wi-Fi 自动变）；
        3. 专业模式里手动填写的额外网段（allow_networks）允许。
        """
        try:
            ip = ipaddress.ip_address(peer)
        except ValueError:
            return False, "非法来源地址"
        if ip.is_loopback:
            return True, ""
        if self.cfg.get("allow_local_lan", True) and ip.version == 4:
            for net in local_ipv4_networks():
                if ip in net:
                    return True, ""
        for item in self.cfg.get("allow_networks") or []:
            try:
                if ip in ipaddress.ip_network(item, strict=False):
                    return True, ""
            except ValueError:
                continue
        return False, "来源设备不在允许范围（只允许本机及同一局域网设备）"

    def login_allowed(self, ip):
        """失败次数过多时短暂封禁该 IP。"""
        now = time.time()
        with self._lock:
            lst = [t for t in self._login_fail.get(ip, []) if now - t < 600]
            self._login_fail[ip] = lst
            return len(lst) < 6

    def note_login_fail(self, ip):
        with self._lock:
            self._login_fail.setdefault(ip, []).append(time.time())

    def next_passive_port(self):
        pmin = int(self.cfg.get("passive_port_min") or 0)
        pmax = int(self.cfg.get("passive_port_max") or 0)
        if not pmin or not pmax:
            return 0
        with self._lock:
            if self._passive_cursor < pmin or self._passive_cursor >= pmax:
                self._passive_cursor = pmin
            port = self._passive_cursor
            self._passive_cursor += 1
            return port


class Session:
    def __init__(self, server, conn, addr):
        self.server = server
        self.cfg = server.cfg
        self.conn = conn
        self.addr = addr
        self.peer_ip = addr[0]
        self.local_ip = conn.getsockname()[0]
        self.encoding = self._default_encoding()
        self.user = None
        self.pending_user = None
        self.authed = False
        self.cwd = "/"
        self.transfer_type = "I"
        self.epsv_all = False
        self.rest_offset = 0
        self.rename_from = None
        self.data_listener = None
        self.active_target = None
        self.closed = False
        self.bytes_sent = 0
        self._buf = b""
        self._io_lock = threading.Lock()
        self.started = time.time()

    @staticmethod
    def _default_encoding():
        """未协商 UTF-8 时使用 Windows 系统 ANSI 代码页（简体中文为 cp936/GBK），
        以兼容资源管理器等老客户端的“裸 GBK”行为；FileZilla 等会先发 OPTS UTF8 ON 切到 UTF-8。"""
        override = (os.environ.get("STEADYFTP_DEFAULT_ENCODING") or "").strip()
        if override:
            try:
                "测试".encode(override)
                return override
            except (LookupError, UnicodeEncodeError):
                pass
        if os.name == "nt":
            try:
                import ctypes
                cp = int(ctypes.windll.kernel32.GetACP())
                if cp:
                    name = "cp%d" % cp
                    "测试".encode(name)
                    return name
            except Exception:
                pass
        name = locale.getpreferredencoding(False) or "utf-8"
        try:
            "测试".encode(name)
            return name
        except Exception:
            return "utf-8"

    # ---------------- io ----------------
    def reply(self, code, text):
        line = "%d %s%s" % (code, text, CRLF)
        data = line.encode(self.encoding, "replace")
        with self._io_lock:
            try:
                self.conn.sendall(data)
            except OSError:
                self.closed = True

    def _read_line(self):
        while True:
            m = self._buf.find(b"\n")
            if m >= 0:
                raw, self._buf = self._buf[:m], self._buf[m + 1:]
                raw = raw.rstrip(b"\r")
                raw = _strip_telnet_iac(raw)
                if len(raw) > MAX_LINE:
                    return ""
                return raw.decode(self.encoding, "replace").strip()
            if len(self._buf) > MAX_LINE * 2:
                self._buf = b""
                return ""
            try:
                chunk = self.conn.recv(4096)
            except socket.timeout:
                self.reply(421, "Idle timeout, closing control connection")
                return None
            except OSError:
                return None
            if not chunk:
                return None
            self._buf += chunk

    def force_close(self):
        self.closed = True
        try:
            self.conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.conn.close()
        except OSError:
            pass
        self._close_passive()

    def _close_passive(self):
        ls, self.data_listener = self.data_listener, None
        if ls is not None:
            try:
                ls.close()
            except OSError:
                pass

    # ---------------- main loop ----------------
    def run(self):
        log.info("CONN  新连接 %s:%d", self.peer_ip, self.addr[1])
        try:
            self.conn.settimeout(int(self.cfg["idle_timeout_sec"]))
            self.reply(220, self.cfg.get("welcome") or "SteadyFTP ready")
            while not self.closed and not self.server._stop.is_set():
                line = self._read_line()
                if line is None:
                    break
                if line == "":
                    continue
                self._dispatch(line)
        except (OSError, ConnectionError):
            pass
        except Exception:
            log.exception("ERROR 会话异常 %s", self.peer_ip)
            try:
                self.reply(451, "Internal error, closing")
            except Exception:
                pass
        finally:
            self.force_close()
            with self.server._lock:
                self.server.sessions.pop(id(self), None)
            log.info("DISC  连接断开 %s（user=%s，时长 %.0fs）", self.peer_ip, self.user or "-", time.time() - self.started)

    def _dispatch(self, line):
        if " " in line:
            cmd, arg = line.split(" ", 1)
            arg = arg.lstrip(" ")
        else:
            cmd, arg = line, ""
        cmd = cmd.upper()
        if cmd == "PASS":
            log.info("CMD   %s | PASS ***", self.peer_ip)  # 密码不落盘
        else:
            log.info("CMD   %s | %s", self.peer_ip, line)
        handler = COMMANDS.get(cmd)
        if handler is None:
            self.reply(502, "Command not implemented: %s" % cmd)
            return
        if cmd not in PRE_AUTH and not self.authed:
            self.reply(530, "Please login with USER and PASS")
            return
        try:
            handler(self, arg)
        except FTPError as exc:
            self.reply(exc.code, exc.message)
        except (OSError, ConnectionError):
            self.closed = True

    # ---------------- permissions & paths ----------------
    def perm(self, name):
        return bool((self.cfg.get("permissions") or {}).get(name))

    def _virtual(self, arg):
        """把客户端给出的路径规范化为虚拟绝对路径（以 / 表示共享根）。"""
        raw = (arg or "").strip().replace("\\", "/")
        if "\x00" in raw:
            raise FTPError(550, "Invalid path")
        if raw == "":
            return self.cwd
        if raw.startswith("/"):
            combined = raw
        else:
            combined = posixpath.join(self.cwd, raw)
        parts = []
        for seg in combined.split("/"):
            if seg in ("", "."):
                continue
            if seg == "..":
                raise FTPError(550, "Invalid path")
            if ":" in seg:
                raise FTPError(550, "Invalid path")
            parts.append(seg)
        return "/" + "/".join(parts)

    def _fs(self, vpath, must_exist=True):
        """把虚拟路径映射到真实磁盘路径，并拦截越界、符号链接逃逸。"""
        root = os.path.realpath(self.cfg["root"])
        rel = vpath.strip("/").split("/") if vpath.strip("/") else []
        candidate = os.path.join(root, *rel) if rel else root
        real = os.path.realpath(candidate)
        root_cmp = os.path.normcase(root)
        real_cmp = os.path.normcase(real)
        if real_cmp != root_cmp and not real_cmp.startswith(root_cmp + os.sep):
            raise FTPError(550, "Invalid path")
        if must_exist and not os.path.exists(real):
            raise FTPError(550, "Path not found")
        return real

    def _to_virtual(self, fs_path):
        root = os.path.realpath(self.cfg["root"])
        rel = os.path.relpath(fs_path, root)
        if rel == ".":
            return "/"
        return "/" + rel.replace(os.sep, "/")

    # ---------------- data connections ----------------
    def _make_passive_listener(self):
        self._close_passive()
        self.active_target = None
        last_err = None
        for _ in range(3):
            port = self.server.next_passive_port() if self.cfg.get("passive_port_max") else 0
            ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                try:
                    ls.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                except OSError:
                    pass
            try:
                ls.bind((self.local_ip, port))
                ls.listen(1)
            except OSError as exc:
                last_err = exc
                ls.close()
                if port == 0:
                    break
                continue
            ls.settimeout(45)
            self.data_listener = ls
            return ls.getsockname()[1]
        raise FTPError(425, "Cannot open passive port")

    def _open_data(self):
        """建立当前传输的数据连接：PASV/EPSV 用监听器 accept，PORT 由服务端主动连回（仅限同一客户端 IP）。"""
        ls, self.data_listener = self.data_listener, None
        target, self.active_target = self.active_target, None
        if ls is not None:
            try:
                conn, peer = ls.accept()
            except OSError:
                self.reply(425, "Data connection timed out")
                return None
            finally:
                try:
                    ls.close()
                except OSError:
                    pass
            if peer[0] != self.peer_ip:
                try:
                    conn.close()
                except OSError:
                    pass
                log.warning("SEC   拒绝来自 %s 的数据连接（控制连接来源为 %s）", peer[0], self.peer_ip)
                self.reply(425, "Data connection rejected")
                return None
            try:
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                conn.settimeout(60)
            except OSError:
                pass
            return conn
        if target is not None:
            try:
                conn = socket.create_connection(target, timeout=15)
                conn.settimeout(60)
                return conn
            except OSError:
                self.reply(425, "Cannot connect to client data port")
                return None
        self.reply(425, "Use PASV, EPSV or PORT first")
        return None

    # ---------------- commands: auth & basic ----------------
    def cmd_user(self, arg):
        name = arg.strip()
        if not name:
            raise FTPError(501, "Missing user name")
        self.pending_user = name
        self.authed = False
        self.user = None
        if self.cfg.get("allow_anonymous") and name.lower() == "anonymous":
            self.reply(331, "Password required for anonymous")
        else:
            self.reply(331, "Password required")

    def cmd_pass(self, arg):
        if self.pending_user is None:
            raise FTPError(503, "Send USER first")
        password = arg
        name = self.pending_user
        ip = self.peer_ip
        if not self.server.login_allowed(ip):
            log.warning("SEC   %s 登录失败次数过多，暂时拒绝", ip)
            self.server.note_login_fail(ip)
            self.reply(421, "Too many failed logins, try again later")
            self.closed = True
            return
        ok = False
        shown = name
        if self.cfg.get("allow_anonymous") and name.lower() == "anonymous":
            ok = True
            shown = "anonymous"
        else:
            for u in self.cfg.get("users") or []:
                if u["name"] == name:
                    from .config import verify_password
                    ok = verify_password(password, u)
                    break
        if not ok:
            self.server.stats["logins_fail"] += 1
            self.server.note_login_fail(ip)
            time.sleep(0.6)
            log.warning("AUTH  登录失败 %s user=%s", ip, name)
            self.pending_user = None
            self.reply(530, "Login incorrect")
            return
        self.authed = True
        self.user = shown
        self.pending_user = None
        self.server.stats["logins_ok"] += 1
        log.info("AUTH  登录成功 %s user=%s", ip, shown)
        self.reply(230, "User logged in")

    def cmd_quit(self, arg):
        self.reply(221, "Goodbye")
        self.closed = True

    def cmd_noop(self, arg):
        self.reply(200, "OK")

    def cmd_syst(self, arg):
        self.reply(215, "UNIX Type: L8")

    def cmd_type(self, arg):
        t = arg.strip().upper().split(" ")[0]
        if t in ("I", "L8", "L"):
            self.transfer_type = "I"
            self.reply(200, "Type set to I")
        elif t == "A":
            self.transfer_type = "A"
            self.reply(200, "Type set to A")
        else:
            raise FTPError(504, "Unsupported TYPE: %s" % arg)

    def cmd_mode(self, arg):
        if arg.strip().upper() == "S":
            self.reply(200, "Mode set to S")
        else:
            raise FTPError(504, "Only stream mode supported")

    def cmd_stru(self, arg):
        if arg.strip().upper() == "F":
            self.reply(200, "Structure set to F")
        else:
            raise FTPError(504, "Only file structure supported")

    def cmd_clnt(self, arg):
        self.reply(200, "Noted")

    def cmd_opts(self, arg):
        parts = arg.strip().split()
        if len(parts) >= 2 and parts[0].upper() == "UTF8":
            val = parts[1].upper()
            if val == "ON":
                self.encoding = "utf-8"
                self.reply(200, "UTF8 mode enabled")
            elif val == "OFF":
                self.encoding = self._default_encoding()
                self.reply(200, "UTF8 mode disabled")
            else:
                raise FTPError(501, "Invalid argument")
            return
        raise FTPError(501, "Unsupported OPTS argument")

    def cmd_feat(self, arg):
        feats = ["UTF8", "MDTM", "SIZE", "REST STREAM", "MLST type*;size*;modify*;perm*;",
                 "MLSD", "TVFS", "EPSV", "PASV"]
        self.reply(211, "Features:")
        with self._io_lock:
            for f in feats:
                self.conn.sendall((" " + f + CRLF).encode("ascii"))
            self.conn.sendall(("211 End" + CRLF).encode("ascii"))

    def cmd_help(self, arg):
        self.reply(214, "Commands: USER PASS QUIT NOOP SYST TYPE MODE STRU PWD CWD CDUP PASV EPSV PORT EPRT "
                        "LIST NLST MLSD MLST SIZE MDTM RETR REST STOR APPE DELE RNFR RNTO MKD RMD ABOR OPTS FEAT STAT")

    def cmd_stat(self, arg):
        if not arg.strip():
            lines = ["Connected from %s" % self.peer_ip, "Logged in as %s" % (self.user or "-"),
                     "TYPE %s" % self.transfer_type, "Seconds elapsed %.0f" % (time.time() - self.started)]
            self.reply(211, "Status:")
            with self._io_lock:
                for l in lines:
                    self.conn.sendall((" " + l + CRLF).encode(self.encoding, "replace"))
                self.conn.sendall(("211 End" + CRLF).encode(self.encoding, "replace"))
            return
        self._send_listing(self._virtual(arg), names_only=False)

    def cmd_abor(self, arg):
        self.rest_offset = 0
        self._close_passive()
        self.active_target = None
        self.reply(226, "ABOR command successful")

    # ---------------- commands: navigation ----------------
    def cmd_pwd(self, arg):
        self.reply(257, '"%s" is the current directory' % self.cwd)

    def cmd_cwd(self, arg):
        v = self._virtual(arg)
        p = self._fs(v)
        if not os.path.isdir(p):
            raise FTPError(550, "Not a directory")
        self.cwd = v
        self.reply(250, "Directory changed to %s" % v)

    def cmd_cdup(self, arg):
        parent = posixpath.dirname(self.cwd.rstrip("/")) or "/"
        self.cwd = "/" + parent.strip("/") if parent.strip("/") else "/"
        self.reply(250, "Directory changed to %s" % self.cwd)

    # ---------------- commands: listing ----------------
    def _entries(self, vdir):
        path = self._fs(vdir)
        if os.path.isfile(path):
            st = os.stat(path)
            return [(os.path.basename(path), st, False)]
        if not os.path.isdir(path):
            raise FTPError(550, "Cannot list path")
        items = []
        with os.scandir(path) as it:
            for e in it:
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                items.append((e.name, st, e.is_dir(follow_symlinks=False)))
        items.sort(key=lambda x: x[0].lower())
        return items

    def _fmt_list(self, name, st, is_dir):
        size = 0 if is_dir else st.st_size
        mt = time.localtime(st.st_mtime)
        if abs(time.time() - st.st_mtime) > 180 * 24 * 3600:
            tpart = time.strftime("%b %d  %Y", mt)
        else:
            tpart = time.strftime("%b %d %H:%M", mt)
        mode = "drwxr-xr-x" if is_dir else "-r--r--r--"
        return "%s 1 ftp ftp %12d %s %s" % (mode, size, tpart, name)

    def _fmt_mlsd(self, name, st, is_dir):
        perm = "%s" % ("el" if is_dir else "r")
        if is_dir:
            return "type=dir;modify=%s;perm=el; %s" % (_to_iso_utc(st.st_mtime), name)
        return "type=file;size=%d;modify=%s;perm=r; %s" % (st.st_size, _to_iso_utc(st.st_mtime), name)

    def _send_listing(self, vdir, names_only=False, mlsd=False):
        entries = self._entries(vdir)
        lines = []
        for name, st, is_dir in entries:
            if mlsd:
                lines.append(self._fmt_mlsd(name, st, is_dir))
            elif names_only:
                lines.append(name)
            else:
                lines.append(self._fmt_list(name, st, is_dir))
        payload = ("".join(l + CRLF for l in lines)).encode(self.encoding, "replace")
        self.reply(150, "Opening data connection for directory listing")
        data = self._open_data()
        if data is None:
            return
        try:
            data.sendall(payload)
            try:
                data.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            self.reply(226, "Directory listing complete")
        finally:
            try:
                data.close()
            except OSError:
                pass

    def cmd_list(self, arg):
        target = arg.strip()
        if target.startswith("-"):
            parts = target.split(None, 1)
            target = parts[1] if len(parts) > 1 else ""
        self._send_listing(self._virtual(target), names_only=False)

    def cmd_nlst(self, arg):
        self._send_listing(self._virtual(arg.strip()), names_only=True)

    def cmd_mlsd(self, arg):
        v = self._virtual(arg.strip())
        if not os.path.isdir(self._fs(v)):
            raise FTPError(501, "MLSD requires a directory")
        self._send_listing(v, mlsd=True)

    def cmd_mlst(self, arg):
        v = self._virtual(arg.strip())
        p = self._fs(v)
        st = os.stat(p)
        is_dir = os.path.isdir(p)
        line = self._fmt_mlsd(os.path.basename(p.rstrip("\\/")) or "/", st, is_dir)
        self.reply(250, "Listing %s" % v)
        with self._io_lock:
            self.conn.sendall((" " + line + CRLF).encode(self.encoding, "replace"))
            self.conn.sendall(("250 End" + CRLF).encode("ascii"))

    # ---------------- commands: metadata ----------------
    def cmd_size(self, arg):
        p = self._fs(self._virtual(arg.strip()))
        if not os.path.isfile(p):
            raise FTPError(550, "Not a regular file")
        self.reply(213, str(os.path.getsize(p)))

    def cmd_mdtm(self, arg):
        p = self._fs(self._virtual(arg.strip()))
        if not os.path.exists(p):
            raise FTPError(550, "Path not found")
        self.reply(213, _to_iso_utc(os.path.getmtime(p)))

    # ---------------- commands: data channel setup ----------------
    def cmd_pasv(self, arg):
        if self.epsv_all:
            raise FTPError(500, "EPSV ALL active, PASV refused")
        port = self._make_passive_listener()
        ip = self.local_ip.replace(".", ",")
        self.reply(227, "Entering Passive Mode (%s,%d,%d)" % (ip, port // 256, port % 256))

    def cmd_epsv(self, arg):
        a = arg.strip().upper()
        if a == "ALL":
            self.epsv_all = True
            self.reply(200, "EPSV ALL accepted")
            return
        port = self._make_passive_listener()
        self.reply(229, "Entering Extended Passive Mode (|||%d|)" % port)

    def cmd_port(self, arg):
        if self.epsv_all:
            raise FTPError(500, "EPSV ALL active, PORT refused")
        nums = [x for x in arg.strip().split(",")]
        if len(nums) != 6 or not all(x.strip().isdigit() for x in nums):
            raise FTPError(501, "Invalid PORT argument")
        vals = [int(x) for x in nums]
        ip = ".".join(str(v) for v in vals[:4])
        port = vals[4] * 256 + vals[5]
        if ip != self.peer_ip:
            log.warning("SEC   拒绝 PORT 目标 %s（与控制连接来源 %s 不一致）", ip, self.peer_ip)
            raise FTPError(500, "PORT address must match client address")
        if not (1 <= port <= 65535):
            raise FTPError(501, "Invalid PORT number")
        self._close_passive()
        self.active_target = (ip, port)
        self.reply(200, "PORT command successful")

    def cmd_eprt(self, arg):
        if self.epsv_all:
            raise FTPError(500, "EPSV ALL active, EPRT refused")
        parts = arg.strip().split("|")
        if len(parts) < 4:
            raise FTPError(501, "Invalid EPRT argument")
        ip, port = parts[2], parts[3]
        if ip != self.peer_ip:
            raise FTPError(500, "EPRT address must match client address")
        if not port.isdigit() or not (1 <= int(port) <= 65535):
            raise FTPError(501, "Invalid EPRT number")
        self._close_passive()
        self.active_target = (ip, int(port))
        self.reply(200, "EPRT command successful")

    # ---------------- commands: download ----------------
    def cmd_rest(self, arg):
        try:
            val = int(arg.strip())
        except ValueError:
            raise FTPError(501, "Invalid REST argument")
        if val < 0:
            raise FTPError(501, "Invalid REST argument")
        self.rest_offset = val
        self.reply(350, "Restarting at %d, send transfer command" % val)

    def cmd_retr(self, arg):
        if not self.perm("download"):
            raise FTPError(550, "Permission denied: download disabled")
        if not arg.strip():
            raise FTPError(501, "Missing file name")
        offset = self.rest_offset
        self.rest_offset = 0
        if self.data_listener is None and self.active_target is None:
            raise FTPError(425, "Use PASV, EPSV or PORT first")
        vpath = self._virtual(arg.strip())
        path = self._fs(vpath)
        if not os.path.isfile(path):
            raise FTPError(550, "File not found")
        try:
            f = open(path, "rb")
        except OSError:
            raise FTPError(550, "Cannot open file")
        try:
            size = os.fstat(f.fileno()).st_size
            if offset > size:
                offset = 0
            self.reply(150, "Opening %s mode data connection (%d bytes)" % ("BINARY" if self.transfer_type == "I" else "ASCII", size - offset))
            data = self._open_data()
            if data is None:
                return
            digest = hashlib.sha256()
            sent = 0
            t0 = time.monotonic()
            status = "OK"
            try:
                if offset:
                    f.seek(offset)
                while True:
                    chunk = f.read(CHUNK)
                    if not chunk:
                        break
                    data.sendall(chunk)
                    sent += len(chunk)
                    digest.update(chunk)
                try:
                    data.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            except (OSError, ConnectionError) as exc:
                status = "ABORTED(%s)" % type(exc).__name__
                self.server.stats["transfer_errors"] += 1
                try:
                    self.reply(426, "Transfer aborted, data connection closed")
                except Exception:
                    pass
            finally:
                try:
                    data.close()
                except OSError:
                    pass
            ms = int((time.monotonic() - t0) * 1000)
            log.info("XFER  RETR | %s | user=%s | path=%s | offset=%d | bytes=%d | ms=%d | sha256=%s | %s",
                     self.peer_ip, self.user, vpath, offset, sent, ms, digest.hexdigest(), status)
            if status == "OK":
                self.server.stats["files_served"] += 1
                self.server.stats["bytes_served"] += sent
                self.bytes_sent += sent
                try:
                    self.reply(226, "Transfer complete (%d bytes)" % sent)
                except Exception:
                    pass
        finally:
            try:
                f.close()
            except OSError:
                pass

    # ---------------- commands: write side (default disabled) ----------------
    def cmd_stor(self, arg):
        self._store(arg, append=False)

    def cmd_appe(self, arg):
        self._store(arg, append=True)

    def _store(self, arg, append):
        if not self.perm("upload"):
            raise FTPError(550, "Permission denied: upload disabled")
        if not arg.strip():
            raise FTPError(501, "Missing file name")
        offset = self.rest_offset
        self.rest_offset = 0
        if self.data_listener is None and self.active_target is None:
            raise FTPError(425, "Use PASV, EPSV or PORT first")
        vpath = self._virtual(arg.strip())
        path = self._fs(vpath, must_exist=False)
        if os.path.isdir(path):
            raise FTPError(550, "Target is a directory")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".uploading-" + secrets.token_hex(4)
        mode = "ab" if (append and os.path.exists(path)) else "wb"
        self.reply(150, "Ready to receive data")
        data = self._open_data()
        if data is None:
            return
        digest = hashlib.sha256()
        received = 0
        status = "OK"
        try:
            with open(tmp, "wb") as f:
                while True:
                    chunk = data.recv(CHUNK)
                    if not chunk:
                        break
                    f.write(chunk)
                    received += len(chunk)
                    digest.update(chunk)
        except (OSError, ConnectionError) as exc:
            status = "ABORTED(%s)" % type(exc).__name__
            self.server.stats["transfer_errors"] += 1
        finally:
            try:
                data.close()
            except OSError:
                pass
        if status == "OK":
            if append and mode == "ab":
                with open(path, "ab") as dst, open(tmp, "rb") as src:
                    while True:
                        b = src.read(CHUNK)
                        if not b:
                            break
                        dst.write(b)
                os.remove(tmp)
            else:
                os.replace(tmp, path)
            self.server.stats["files_served"] += 0
            log.info("XFER  %s | %s | user=%s | path=%s | bytes=%d | sha256=%s | OK",
                     "APPE" if append else "STOR", self.peer_ip, self.user, vpath, received, digest.hexdigest())
            self.reply(226, "Upload complete (%d bytes)" % received)
        else:
            try:
                os.remove(tmp)
            except OSError:
                pass
            log.warning("XFER  %s | %s | path=%s | bytes=%d | %s", "APPE" if append else "STOR", self.peer_ip, vpath, received, status)
            try:
                self.reply(426, "Upload aborted")
            except Exception:
                pass

    def cmd_dele(self, arg):
        if not self.perm("delete"):
            raise FTPError(550, "Permission denied: delete disabled")
        p = self._fs(self._virtual(arg.strip()))
        if not os.path.isfile(p):
            raise FTPError(550, "File not found")
        os.remove(p)
        log.info("MUTATE DELE | %s | user=%s | path=%s", self.peer_ip, self.user, self._virtual(arg.strip()))
        self.reply(250, "File deleted")

    def cmd_rnfr(self, arg):
        if not self.perm("rename"):
            raise FTPError(550, "Permission denied: rename disabled")
        v = self._virtual(arg.strip())
        p = self._fs(v)
        self.rename_from = v
        self.reply(350, "Ready for RNTO")

    def cmd_rnto(self, arg):
        if not self.perm("rename"):
            raise FTPError(550, "Permission denied: rename disabled")
        if not self.rename_from:
            raise FTPError(503, "Send RNFR first")
        src = self._fs(self.rename_from)
        dst = self._fs(self._virtual(arg.strip()), must_exist=False)
        if not os.path.exists(src):
            raise FTPError(550, "Source not found")
        if os.path.exists(dst):
            raise FTPError(550, "Target already exists")
        os.rename(src, dst)
        log.info("MUTATE RNTO | %s | user=%s | %s -> %s", self.peer_ip, self.user, self.rename_from, arg.strip())
        self.rename_from = None
        self.reply(250, "Rename successful")

    def cmd_mkd(self, arg):
        if not self.perm("mkdir"):
            raise FTPError(550, "Permission denied: mkdir disabled")
        v = self._virtual(arg.strip())
        p = self._fs(v, must_exist=False)
        os.mkdir(p)
        log.info("MUTATE MKD | %s | user=%s | path=%s", self.peer_ip, self.user, v)
        self.reply(257, '"%s" created' % v)

    def cmd_rmd(self, arg):
        if not self.perm("delete"):
            raise FTPError(550, "Permission denied: delete disabled")
        v = self._virtual(arg.strip())
        p = self._fs(v)
        if not os.path.isdir(p) or os.path.realpath(p) == os.path.realpath(self.cfg["root"]):
            raise FTPError(550, "Cannot remove")
        os.rmdir(p)
        log.info("MUTATE RMD | %s | user=%s | path=%s", self.peer_ip, self.user, v)
        self.reply(250, "Directory removed")


PRE_AUTH = {"USER", "PASS", "QUIT", "NOOP", "SYST", "FEAT", "HELP", "OPTS", "CLNT"}

COMMANDS = {
    "USER": Session.cmd_user, "PASS": Session.cmd_pass, "QUIT": Session.cmd_quit,
    "NOOP": Session.cmd_noop, "SYST": Session.cmd_syst, "TYPE": Session.cmd_type,
    "MODE": Session.cmd_mode, "STRU": Session.cmd_stru, "CLNT": Session.cmd_clnt,
    "OPTS": Session.cmd_opts, "FEAT": Session.cmd_feat, "HELP": Session.cmd_help,
    "STAT": Session.cmd_stat, "ABOR": Session.cmd_abor,
    "PWD": Session.cmd_pwd, "XPWD": Session.cmd_pwd, "CWD": Session.cmd_cwd, "XCWD": Session.cmd_cwd,
    "CDUP": Session.cmd_cdup, "XCUP": Session.cmd_cdup,
    "LIST": Session.cmd_list, "NLST": Session.cmd_nlst, "MLSD": Session.cmd_mlsd, "MLST": Session.cmd_mlst,
    "SIZE": Session.cmd_size, "MDTM": Session.cmd_mdtm,
    "PASV": Session.cmd_pasv, "EPSV": Session.cmd_epsv, "PORT": Session.cmd_port, "EPRT": Session.cmd_eprt,
    "REST": Session.cmd_rest, "RETR": Session.cmd_retr,
    "STOR": Session.cmd_stor, "APPE": Session.cmd_appe, "DELE": Session.cmd_dele,
    "RNFR": Session.cmd_rnfr, "RNTO": Session.cmd_rnto, "MKD": Session.cmd_mkd, "XMKD": Session.cmd_mkd,
    "RMD": Session.cmd_rmd, "XRMD": Session.cmd_rmd,
}
