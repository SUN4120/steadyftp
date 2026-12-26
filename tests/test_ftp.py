# -*- coding: utf-8 -*-
"""稳传 FTP 自动化测试：协议正确性、并发/中断、安全边界、日志与控制台 API。"""
import ftplib
import hashlib
import io
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from steadyftp import config as cfgmod  # noqa: E402

FTP_PORT = 22121
ADMIN_PORT = 18686
# 测试客户端固定按 GBK 收发中文文件名；显式指定默认协议编码，避免英文系统 ANSI 代码页导致用例失败
os.environ["STEADYFTP_DEFAULT_ENCODING"] = "gbk"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def wait_port(port, timeout=15):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.5)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


class FtpTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="steadyftp_test_")
        cls.srv_dir = os.path.join(cls.tmp, "分享 目录")
        os.makedirs(os.path.join(cls.srv_dir, "子目录 甲"))
        cls.files = {}
        for i in range(8):
            name = "场景 %02d-正视图.png" % i
            data = os.urandom(1_000_000 + i * 137_003)
            cls.files[name] = data
            with open(os.path.join(cls.srv_dir, name), "wb") as f:
                f.write(data)
        cls.files["small.txt"] = b"hello steady ftp\r\n"
        with open(os.path.join(cls.srv_dir, "small.txt"), "wb") as f:
            f.write(cls.files["small.txt"])
        with open(os.path.join(cls.srv_dir, "子目录 甲", "里层.bin"), "wb") as f:
            f.write(b"inner-file-content")
        # 共享目录外的敏感文件，用于验证越界拦截
        cls.outside = os.path.join(cls.tmp, "secret.txt")
        with open(cls.outside, "w", encoding="utf-8") as f:
            f.write("TOP-SECRET")
        cls.cfg_path = os.path.join(cls.tmp, "config.json")
        cls.log_dir = os.path.join(cls.tmp, "logs")
        cfg = json.loads(json.dumps(cfgmod.DEFAULT_CONFIG))
        cfg.update({
            "root": cls.srv_dir, "port": FTP_PORT, "admin_port": ADMIN_PORT,
            "allow_networks": ["127.0.0.1/32"], "allow_local_lan": False, "allow_anonymous": False,
            "passive_port_min": 50200, "passive_port_max": 50260,
            "users": [cfgmod.make_user("share", "Passw0rd!2026")], "autostart": False,
        })
        cls.cfg = cfgmod.validate_config(cfg)
        with open(cls.cfg_path, "w", encoding="utf-8") as f:
            json.dump(cls.cfg, f, ensure_ascii=False, indent=2)
        env = dict(os.environ, STEADYFTP_CONFIG=cls.cfg_path, PYTHONIOENCODING="utf-8", STEADYFTP_NO_REGISTRY="1")
        cls.proc = subprocess.Popen([sys.executable, "-m", "steadyftp.app", "--headless"], cwd=ROOT, env=env,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        assert wait_port(FTP_PORT) and wait_port(ADMIN_PORT), "服务未启动"

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.wait(timeout=8)
        except Exception:
            cls.proc.kill()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def connect(self, encoding="gbk", login=True, user="share", pwd="Passw0rd!2026"):
        s = ftplib.FTP()
        s.encoding = encoding
        s.connect("127.0.0.1", FTP_PORT, timeout=30)
        if login:
            s.login(user, pwd)
        return s

    def download(self, sess, name):
        buf = bytearray()
        sess.retrbinary("RETR " + name, buf.extend)
        return bytes(buf)


class TestProtocol(FtpTestBase):
    def test_anonymous_rejected(self):
        s = self.connect(login=False)
        with self.assertRaises(ftplib.error_perm) as ctx:
            s.login("anonymous", "a@b.c")
        self.assertIn("530", str(ctx.exception))
        s.close()

    def test_wrong_password_rejected_then_right_ok(self):
        s = self.connect(login=False)
        with self.assertRaises(ftplib.error_perm):
            s.login("share", "wrong-pass")
        # 同一连接重试正确密码
        s.login("share", "Passw0rd!2026")
        self.assertIn("SteadyFTP", s.getwelcome())
        s.close()

    def test_requires_login(self):
        s = self.connect(login=False)
        with self.assertRaises(ftplib.error_perm) as ctx:
            s.retrbinary("RETR small.txt", lambda b: None)
        self.assertIn("530", str(ctx.exception))
        s.close()

    def test_list_size_mdtm_and_download_bytes_exact(self):
        s = self.connect()
        names = s.nlst()
        self.assertIn("small.txt", names)
        self.assertIn("场景 00-正视图.png", names)
        self.assertEqual(s.size("small.txt"), len(self.files["small.txt"]))
        self.assertTrue(s.sendcmd("MDTM small.txt").startswith("213 "))
        for name in ["small.txt", "场景 00-正视图.png", "场景 03-正视图.png", "场景 07-正视图.png"]:
            got = self.download(s, name)
            self.assertEqual(len(got), len(self.files[name]), name)
            self.assertEqual(sha(got), sha(self.files[name]), name)
        s.cwd("子目录 甲")
        self.assertEqual(s.pwd(), "/子目录 甲")
        buf = bytearray()
        s.retrbinary("RETR 里层.bin", buf.extend)
        self.assertEqual(bytes(buf), b"inner-file-content")
        s.sendcmd("CDUP")
        self.assertEqual(s.pwd(), "/")
        s.quit()

    def test_utf8_mode(self):
        # 纯 UTF-8 客户端：连上即发 OPTS UTF8 ON（协议回复均为 ASCII，任何阶段都能正确解码）
        s = self.connect(login=False, encoding="utf-8")
        self.assertIn("200", s.sendcmd("OPTS UTF8 ON"))
        self.assertIn("230", s.login("share", "Passw0rd!2026"))
        names = s.nlst()
        self.assertIn("场景 01-正视图.png", names)
        got = self.download(s, "场景 01-正视图.png")
        self.assertEqual(sha(got), sha(self.files["场景 01-正视图.png"]))
        s.quit()

    def test_mlsd_listing(self):
        s = self.connect()
        entries = list(s.mlsd())
        d = {n: facts for n, facts in entries}
        self.assertIn("small.txt", d)
        self.assertEqual(d["small.txt"]["size"], str(len(self.files["small.txt"])))
        self.assertEqual(d["small.txt"]["type"], "file")
        self.assertEqual(d["子目录 甲"]["type"], "dir")
        s.quit()

    def test_rest_resume(self):
        s = self.connect()
        name = "场景 02-正视图.png"
        data = self.files[name]
        for off in (1, 1024, 500_000):
            buf = bytearray()
            s.retrbinary("RETR " + name, buf.extend, rest=off)
            self.assertEqual(bytes(buf), data[off:], "offset %d" % off)
        s.quit()

    def test_epsv(self):
        c = socket.create_connection(("127.0.0.1", FTP_PORT), timeout=10)
        f = c.makefile("rwb", buffering=0)
        f.readline()
        def cmd(x):
            f.write((x + "\r\n").encode("gbk"))
            return f.readline().decode("gbk", "replace").strip()
        self.assertIn("331", cmd("USER share"))
        self.assertIn("230", cmd("PASS Passw0rd!2026"))
        r = cmd("EPSV")
        self.assertIn("229", r)
        port = int(r.split("|||")[1].split("|")[0])
        d = socket.create_connection(("127.0.0.1", port), timeout=10)
        r = cmd("MLSD")
        self.assertIn("150", r)
        content = b""
        while True:
            chunk = d.recv(65536)
            if not chunk:
                break
            content += chunk
        self.assertIn("small.txt", content.decode("gbk"))
        self.assertIn("226", f.readline().decode("gbk"))
        d.close(); c.close()

    def test_write_ops_denied_by_default(self):
        s = self.connect()
        for cmd in ["DELE small.txt", "MKD 新目录", "RNFR small.txt"]:
            with self.assertRaises(ftplib.error_perm):
                s.sendcmd(cmd)
        with self.assertRaises(ftplib.error_perm):
            s.storbinary("STOR evil.txt", io.BytesIO(b"x"))
        self.assertTrue(os.path.exists(os.path.join(self.srv_dir, "small.txt")))
        s.quit()


class TestRobustness(FtpTestBase):
    def test_sequential_many_in_one_session(self):
        s = self.connect()
        for _ in range(3):
            for name in sorted(self.files):
                got = self.download(s, name)
                self.assertEqual(sha(got), sha(self.files[name]))
        s.quit()

    def test_concurrent_six_clients(self):
        errors = []
        def worker(name):
            try:
                c = self.connect()
                got = self.download(c, name)
                c.quit()
                if sha(got) != sha(self.files[name]):
                    errors.append("mismatch " + name)
            except Exception as exc:
                errors.append("%s: %r" % (name, exc))
        names = ["场景 %02d-正视图.png" % i for i in range(6)]
        ts = [threading.Thread(target=worker, args=(n,)) for n in names]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(errors, [])

    def test_abrupt_reset_then_new_client_correct(self):
        names = sorted(k for k in self.files if k.endswith(".png"))
        for i in range(24):
            a, b = names[i % len(names)], names[(i + 3) % len(names)]
            ctrl = socket.create_connection(("127.0.0.1", FTP_PORT), timeout=10)
            f = ctrl.makefile("rwb", buffering=0); f.readline()
            def cmd(x):
                f.write((x + "\r\n").encode("gbk")); return f.readline().decode("gbk", "replace").strip()
            cmd("USER share"); cmd("PASS Passw0rd!2026"); cmd("TYPE I")
            r = cmd("PASV")
            nums = r[r.find("(") + 1:r.find(")")].split(",")
            ds = socket.create_connection(("127.0.0.1", int(nums[-2]) * 256 + int(nums[-1])), timeout=10)
            f.write(("RETR " + a + "\r\n").encode("gbk")); f.readline()
            ds.recv(4096)
            for sk in (ds, ctrl):
                try:
                    sk.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)); sk.close()
                except OSError:
                    pass
            if i % 4 == 3:
                c = self.connect()
                got = self.download(c, b)
                c.quit()
                self.assertEqual(sha(got), sha(self.files[b]), "第%d轮后取 %s 内容不对" % (i + 1, b))

    def test_max_connections_per_ip(self):
        held = []
        try:
            for _ in range(self.cfg["max_per_ip"] + 1):
                try:
                    s = socket.create_connection(("127.0.0.1", FTP_PORT), timeout=3)
                    s.settimeout(3)
                    line = s.recv(200)
                    if line.startswith(b"421"):
                        self.assertIn("上限", line.decode("gbk", "replace"))
                        s.close()
                        break
                    held.append(s)
                except OSError:
                    break
            else:
                self.fail("未触发单 IP 连接上限")
        finally:
            for s in held:
                s.close()

    def test_admin_api(self):
        def get(path):
            with urllib.request.urlopen("http://127.0.0.1:%d%s" % (ADMIN_PORT, path), timeout=5) as r:
                return r.status, r.read()
        code, body = get("/")
        self.assertEqual(code, 200)
        self.assertIn("稳传 FTP", body.decode("utf-8"))
        code, body = get("/api/status")
        st = json.loads(body)
        self.assertTrue(st["running"])
        self.assertEqual(st["port"], FTP_PORT)
        self.assertGreaterEqual(st["stats"]["files_served"] + st["stats"]["connections"], 1)
        self.assertTrue(str(st.get("urls", [""])[0]).startswith("ftp://"))
        self.assertIn("lan_subnets", st)
        self.assertIn("maintenance", st)
        self.assertEqual(st["maintenance"]["minutes"], 30)
        self.assertTrue(st["maintenance"]["enabled"])
        code, body = get("/api/config")
        pub = json.loads(body)
        self.assertEqual(pub["root"], self.srv_dir)
        self.assertIn("allow_local_lan", pub)
        self.assertTrue(pub["auto_refresh_enabled"])
        self.assertEqual(pub["auto_refresh_minutes"], 30)
        self.assertNotIn("hash", json.dumps(pub))
        code, body = get("/api/logs?n=50")
        logs = "\n".join(json.loads(body)["lines"])
        self.assertIn("XFER  RETR", logs)
        self.assertIn("sha256=", logs)
        # GET sha256 与实际文件对应
        import re
        m = re.search(r"path=/(small\.txt) \| offset=0 \| bytes=(\d+) \| ms=\d+ \| sha256=([0-9a-f]{64}) \| OK", logs)
        if m:
            self.assertEqual(m.group(3), sha(self.files["small.txt"]))
        # POST 缺少防伪头必须拒绝
        req = urllib.request.Request("http://127.0.0.1:%d/api/action" % ADMIN_PORT, data=b'{"action":"stop"}', method="POST")
        try:
            urllib.request.urlopen(req, timeout=5)
            self.fail("未携带 X-SteadyFTP 的 POST 应被拒绝")
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 400)
        # 携带头可以生成随机密码
        req = urllib.request.Request("http://127.0.0.1:%d/api/action" % ADMIN_PORT, data=b'{"action":"generate_password"}',
                                     headers={"X-SteadyFTP": "1", "Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            j = json.loads(r.read())
        self.assertTrue(j["ok"]); self.assertGreaterEqual(len(j["password"]), 10)


class TestSimpleDefaults(unittest.TestCase):
    """验证“开箱即用”的默认值：免密、自动同局域网放行、不需要手填网段。"""

    def test_default_config(self):
        d = cfgmod.DEFAULT_CONFIG
        self.assertTrue(d["allow_anonymous"])
        self.assertTrue(d["allow_local_lan"])
        self.assertEqual(d["allow_networks"], [])
        self.assertEqual(d["root"], "")
        cfg = cfgmod.validate_config(dict(d, root=tempfile.mkdtemp()))
        self.assertTrue(cfg["permissions"]["download"])
        self.assertFalse(cfg["permissions"]["upload"])
        self.assertFalse(cfg["permissions"]["delete"])
        self.assertFalse(cfg["autostart"])
        self.assertTrue(cfg["auto_refresh_enabled"])
        self.assertEqual(cfg["auto_refresh_minutes"], 30)
        clamps = cfgmod.validate_config(dict(d, root=tempfile.mkdtemp(), auto_refresh_minutes=0))
        self.assertEqual(clamps["auto_refresh_minutes"], 1)
        clamps = cfgmod.validate_config(dict(d, root=tempfile.mkdtemp(), auto_refresh_minutes=99999))
        self.assertEqual(clamps["auto_refresh_minutes"], 1440)

    def test_default_root_is_generic(self):
        root = cfgmod.default_root()
        self.assertTrue(root.endswith("SteadyFTP共享"))
        self.assertTrue(os.path.isabs(root))

    def test_auto_lan_allow_and_dynamic(self):
        from steadyftp.ftp_core import FtpServer, local_ipv4_interfaces
        cfg = cfgmod.validate_config(dict(cfgmod.DEFAULT_CONFIG, root=tempfile.mkdtemp(), users=[]))
        srv = FtpServer(cfg, tempfile.gettempdir())
        ifaces = local_ipv4_interfaces()
        self.assertTrue(ifaces, "本机应至少有一块局域网网卡")
        import ipaddress
        for addr, net in ifaces:
            hosts = list(net.hosts())
            probe = str(hosts[len(hosts) // 2]) if hosts else addr
            if probe == addr and len(hosts) < 2:
                probe = addr
            ok, _ = srv.peer_allowed(probe)
            self.assertTrue(ok, "同网段 %s 应自动允许（网段 %s）" % (probe, net))
        # 外网/其它网段默认拒绝
        for outside in ("8.8.8.8", "203.0.113.7"):
            ok, reason = srv.peer_allowed(outside)
            self.assertFalse(ok, outside)
            self.assertIn("同一局域网", reason)
        self.assertTrue(srv.peer_allowed("127.0.0.1")[0])

    def test_lan_toggle_off_rejects_lan_peer(self):
        from steadyftp.ftp_core import FtpServer, local_ipv4_interfaces
        ifaces = local_ipv4_interfaces()
        if not ifaces:
            self.skipTest("无局域网网卡")
        addr, net = ifaces[0]
        cfg = cfgmod.validate_config(dict(cfgmod.DEFAULT_CONFIG, root=tempfile.mkdtemp(), users=[],
                                          allow_local_lan=False, allow_networks=[]))
        srv = FtpServer(cfg, tempfile.gettempdir())
        self.assertFalse(srv.peer_allowed(addr)[0])
        self.assertTrue(srv.peer_allowed("127.0.0.1")[0])


class TestSecurity(FtpTestBase):
    def test_traversal_blocked(self):
        s = self.connect()
        for bad in ["../secret.txt", "..\\secret.txt", "/../secret.txt", "子目录 甲/../../secret.txt",
                    "C:\\Windows\\win.ini", "..", "/..", "a/../../secret.txt"]:
            with self.assertRaises(ftplib.error_perm, msg=bad) as ctx:
                s.retrbinary("RETR " + bad, lambda b: None)
            self.assertIn("550", str(ctx.exception), bad)
        with self.assertRaises(ftplib.error_perm):
            s.sendcmd("CWD ..")
        with self.assertRaises(ftplib.error_perm):
            s.sendcmd("CWD 子目录 甲/../..")
        with self.assertRaises(ftplib.error_perm):
            s.nlst("/..")
        s.quit()

    def test_upload_traversal_blocked_when_write_enabled(self):
        # 直接在进程内验证写路径校验逻辑（独立实例 + 临时根目录）
        root = os.path.join(self.tmp, "writeroot"); os.makedirs(root, exist_ok=True)
        port = 22123
        cfg = json.loads(json.dumps(cfgmod.DEFAULT_CONFIG))
        cfg.update({"root": root, "port": port, "admin_port": 18689, "allow_networks": ["127.0.0.1/32"],
                    "allow_local_lan": False, "allow_anonymous": False,
                    "users": [cfgmod.make_user("u", "pppp")], "autostart": False,
                    "permissions": {"download": True, "upload": True, "delete": False, "rename": True, "mkdir": True}})
        cfg_path = os.path.join(self.tmp, "cfg_write.json")
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False)
        env = dict(os.environ, STEADYFTP_CONFIG=cfg_path, PYTHONIOENCODING="utf-8", STEADYFTP_NO_REGISTRY="1")
        p = subprocess.Popen([sys.executable, "-m", "steadyftp.app", "--headless"], cwd=ROOT, env=env,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.assertTrue(wait_port(port))
            c = ftplib.FTP(); c.encoding = "gbk"; c.connect("127.0.0.1", port, timeout=20); c.login("u", "pppp")
            c.storbinary("STOR 正常 文件.txt", io.BytesIO(b"uploaded-ok"))
            self.assertEqual(open(os.path.join(root, "正常 文件.txt"), "rb").read(), b"uploaded-ok")
            for bad in ["../evil.txt", "..\\evil.txt", "/../evil.txt", "sub/../../evil.txt"]:
                with self.assertRaises(ftplib.error_perm, msg=bad):
                    c.storbinary("STOR " + bad, io.BytesIO(b"bad"))
                self.assertFalse(os.path.exists(os.path.join(self.tmp, "evil.txt")), bad)
            c.mkd("新目录 乙")
            self.assertTrue(os.path.isdir(os.path.join(root, "新目录 乙")))
            with self.assertRaises(ftplib.error_perm):
                c.delete("正常 文件.txt")  # delete 权限未开
            c.rename("正常 文件.txt", "改名后.txt")
            self.assertTrue(os.path.exists(os.path.join(root, "改名后.txt")))
            c.quit()
        finally:
            p.terminate()
            try:
                p.wait(timeout=6)
            except Exception:
                p.kill()

    def test_lan_peer_rejected_when_auto_off_and_no_whitelist(self):
        """关掉“自动允许本机局域网”且白名单为空时，即使同网段的真实网卡来源也应 421 拒绝（回环除外）。"""
        from steadyftp.ftp_core import local_ipv4_interfaces
        ifaces = local_ipv4_interfaces()
        if not ifaces:
            self.skipTest("本机无局域网网卡")
        local_ip = ifaces[0][0]
        port = 22124
        cfg = json.loads(json.dumps(cfgmod.DEFAULT_CONFIG))
        cfg.update({"root": self.srv_dir, "port": port, "admin_port": 18690, "allow_networks": [],
                    "allow_local_lan": False, "allow_anonymous": False,
                    "users": [cfgmod.make_user("u", "pppp")], "autostart": False})
        cfg_path = os.path.join(self.tmp, "cfg_net.json")
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False)
        env = dict(os.environ, STEADYFTP_CONFIG=cfg_path, PYTHONIOENCODING="utf-8", STEADYFTP_NO_REGISTRY="1")
        p = subprocess.Popen([sys.executable, "-m", "steadyftp.app", "--headless"], cwd=ROOT, env=env,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.assertTrue(wait_port(port))
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind((local_ip, 0))
            sock.settimeout(4)
            sock.connect((local_ip, port))
            data = sock.recv(400)
            sock.close()
            self.assertTrue(data.startswith(b"421"), data)
            self.assertIn("只允许本机及同一局域网", data.decode("gbk", "replace"))
            # 本机回环不受影响
            c = ftplib.FTP(); c.encoding = "gbk"; c.connect("127.0.0.1", port, timeout=10); c.login("u", "pppp"); c.quit()
        finally:
            p.terminate()
            try:
                p.wait(timeout=6)
            except Exception:
                p.kill()

    def test_login_throttle(self):
        port = 22125
        cfg = json.loads(json.dumps(cfgmod.DEFAULT_CONFIG))
        cfg.update({"root": self.srv_dir, "port": port, "admin_port": 18691, "allow_networks": ["127.0.0.1/32"],
                    "allow_local_lan": False, "allow_anonymous": False,
                    "users": [cfgmod.make_user("u", "pppp")], "autostart": False})
        cfg_path = os.path.join(self.tmp, "cfg_thr.json")
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False)
        env = dict(os.environ, STEADYFTP_CONFIG=cfg_path, PYTHONIOENCODING="utf-8", STEADYFTP_NO_REGISTRY="1")
        p = subprocess.Popen([sys.executable, "-m", "steadyftp.app", "--headless"], cwd=ROOT, env=env,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.assertTrue(wait_port(port))
            blocked = False
            for i in range(8):
                c = ftplib.FTP(); c.encoding = "gbk"; c.connect("127.0.0.1", port, timeout=10)
                try:
                    c.login("u", "bad%d" % i)
                except ftplib.all_errors as e:
                    if str(e).startswith("421") or "421" in str(e)[:6]:
                        blocked = True
                        break
                finally:
                    try: c.close()
                    except Exception: pass
            self.assertTrue(blocked, "连续错误登录未被封禁")
        finally:
            p.terminate()
            try:
                p.wait(timeout=6)
            except Exception:
                p.kill()


class AppHarness(unittest.TestCase):
    """进程内创建 App 实例，直接测试定时维护与账号操作，不依赖网络进程。"""

    def make_app(self, **overrides):
        from unittest import mock
        from steadyftp.app import App
        from steadyftp.config import ConfigStore
        # 测试进程不得改动真实注册表里的开机自启项
        self._autostart_sync = mock.patch("steadyftp.app.sync_autostart", return_value=True)
        self._autostart_read = mock.patch("steadyftp.app.autostart_enabled", return_value=False)
        self._autostart_sync.start(); self.addCleanup(self._autostart_sync.stop)
        self._autostart_read.start(); self.addCleanup(self._autostart_read.stop)
        tmp = tempfile.mkdtemp(prefix="steadyftp_app_")
        self.addCleanup(shutil.rmtree, tmp, True)
        root = os.path.join(tmp, "share")
        os.makedirs(root)
        cfg = json.loads(json.dumps(cfgmod.DEFAULT_CONFIG))
        cfg.update({"root": root, "port": 22160, "admin_port": 18692, "allow_networks": ["127.0.0.1/32"],
                    "allow_local_lan": False, "allow_anonymous": False,
                    "users": [cfgmod.make_user("u", "pppp")], "autostart": False})
        cfg.update(overrides)
        path = os.path.join(tmp, "config.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False)
        store = ConfigStore(path)
        app = App(store, store.load(), os.path.join(tmp, "logs"))
        self.addCleanup(app.exit_event.set)
        self.addCleanup(app.stop_server)
        return app


class TestMaintenance(AppHarness):
    def test_not_due_then_idle_restart(self):
        app = self.make_app()
        ok, err = app.start_server()
        self.assertTrue(ok, err)
        first_started = app.server.started_at
        self.assertEqual(app.maintenance_tick(), "not_due")
        app.next_maint_check = time.time() - 1
        self.assertEqual(app.maintenance_tick(), "restarted")
        self.assertIsNotNone(app.last_auto_restart)
        self.assertGreaterEqual(app.server.started_at, first_started)
        self.assertTrue(app.server.is_running())
        # 重启后仍能正常服务
        c = ftplib.FTP(); c.encoding = "gbk"; c.connect("127.0.0.1", 22160, timeout=10); c.login("u", "pppp"); c.quit()
        # 刚重启过，还没到下一次检查（重新计时 30 分钟）
        self.assertEqual(app.maintenance_tick(), "not_due")
        self.assertGreater(app.next_maint_check, time.time() + 29 * 60)

    def test_busy_retries_soon_then_restarts_when_idle(self):
        app = self.make_app()
        ok, err = app.start_server()
        self.assertTrue(ok, err)
        first_started = app.server.started_at
        class FakeSession:
            closed = False
            peer_ip = "127.0.0.1"
            user = "u"
            authed = True
            cwd = "/"
            started = time.time()
            bytes_sent = 0
        app.server.sessions[1] = FakeSession()
        try:
            app.next_maint_check = time.time() - 1
            self.assertEqual(app.maintenance_tick(), "busy")
            self.assertEqual(app.server.started_at, first_started)
            self.assertIsNone(app.last_auto_restart)
            # 关键：有人使用时不打断，但只等约 60 秒重试，而不是再等一整个 30 分钟
            wait = app.next_maint_check - time.time()
            self.assertGreater(wait, 50)
            self.assertLessEqual(wait, 61)
            self.assertEqual(app.status()["maintenance"]["last_result"], "busy")
            self.assertEqual(app.status()["maintenance"]["busy_sessions"], 1)
            self.assertEqual(app.status()["maintenance"]["retry_sec"], 60)
        finally:
            app.server.sessions.pop(1, None)
        # 对方断开后，到重试点立即重启
        app.next_maint_check = time.time() - 1
        self.assertEqual(app.maintenance_tick(), "restarted")
        self.assertIsNotNone(app.last_auto_restart)
        self.assertEqual(app.status()["maintenance"]["last_result"], "restarted")
        self.assertEqual(app.status()["maintenance"]["busy_sessions"], 0)

    def test_disabled_and_minutes_change(self):
        app = self.make_app(auto_refresh_enabled=False)
        ok, err = app.start_server()
        self.assertTrue(ok, err)
        app.next_maint_check = time.time() - 9999
        self.assertEqual(app.maintenance_tick(), "disabled")
        ok, err = app.apply_config({"auto_refresh_enabled": True, "auto_refresh_minutes": 5})
        self.assertTrue(ok, err)
        self.assertEqual(app.cfg["auto_refresh_minutes"], 5)
        self.assertTrue(app.cfg["auto_refresh_enabled"])
        self.assertEqual(app.public_config()["auto_refresh_minutes"], 5)
        # 保存并生效重启服务后，维护重新计时（5 分钟）
        self.assertGreater(app.next_maint_check, time.time() + 4 * 60)
        app.next_maint_check = time.time() - 1
        self.assertEqual(app.maintenance_tick(), "restarted")
        st = app.status()["maintenance"]
        self.assertTrue(st["enabled"]); self.assertEqual(st["minutes"], 5)
        self.assertIsNotNone(st["last_restart"]); self.assertIsNotNone(st["next_check"])
        self.assertGreater(st["next_check"], time.time() + 4 * 60)


class TestUserOps(AppHarness):
    def test_specific_validation_messages(self):
        app = self.make_app()
        self.assertEqual(app.user_op({"op": "add", "name": "", "password": "abcd"}), (False, "用户名不能为空"))
        self.assertEqual(app.user_op({"op": "add", "name": "a b", "password": "abcd"}), (False, "用户名不能包含空格"))
        self.assertEqual(app.user_op({"op": "add", "name": "x" * 33, "password": "abcd"}), (False, "用户名最长 32 位"))
        self.assertEqual(app.user_op({"op": "add", "name": "ok", "password": "123"}), (False, "密码至少 4 位"))
        self.assertEqual(app.user_op({"op": "add", "name": "u", "password": "abcd"}), (False, "用户名已存在"))
        self.assertEqual(app.user_op({"op": "add", "name": "新用户", "password": "abcd"}), (True, None))
        self.assertEqual([u["name"] for u in app.cfg["users"]], ["u", "新用户"])
        # 不允许删光账号（未开启匿名时）
        self.assertEqual(app.user_op({"op": "del", "name": "u"}), (True, None))
        ok, err = app.user_op({"op": "del", "name": "新用户"})
        self.assertFalse(ok)
        self.assertIn("至少需要保留一个账号", err)


if __name__ == "__main__":
    unittest.main(verbosity=2)
