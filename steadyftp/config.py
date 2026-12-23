# -*- coding: utf-8 -*-
"""配置、密码哈希与路径工具。"""
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import sys
import threading

DEFAULT_ROOT_NAME = "SteadyFTP共享"
PBKDF2_ROUNDS = 240_000


def default_root():
    """首次运行的默认共享目录：当前用户主目录下的 SteadyFTP共享。"""
    return os.path.join(os.path.expanduser("~"), DEFAULT_ROOT_NAME)


DEFAULT_CONFIG = {
    "port": 21,
    "bind": "0.0.0.0",
    "root": "",
    "allow_local_lan": True,
    "allow_networks": [],
    "max_connections": 64,
    "max_per_ip": 8,
    "idle_timeout_sec": 600,
    "passive_port_min": 50000,
    "passive_port_max": 50100,
    "welcome": "SteadyFTP ready",
    "allow_anonymous": True,
    "permissions": {
        "download": True,
        "upload": False,
        "delete": False,
        "rename": False,
        "mkdir": False,
    },
    "users": [],
    "admin_port": 8686,
    "log_retention_days": 30,
    "auto_refresh_enabled": True,
    "auto_refresh_minutes": 30,
    "autostart": False,
}

_CFG_LOCK = threading.RLock()


def app_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def config_path():
    return os.environ.get("STEADYFTP_CONFIG") or os.path.join(app_dir(), "config.json")


def hash_password(password, salt_hex=None, rounds=PBKDF2_ROUNDS):
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
    return salt.hex(), dk.hex(), rounds


def verify_password(password, user):
    try:
        salt = bytes.fromhex(user["salt"])
        rounds = int(user.get("rounds", PBKDF2_ROUNDS))
        expected = bytes.fromhex(user["hash"])
    except Exception:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
    return hmac.compare_digest(dk, expected)


def make_user(name, password):
    salt_hex, dk_hex, rounds = hash_password(password)
    return {"name": name, "salt": salt_hex, "hash": dk_hex, "rounds": rounds}


def generate_password(length=12):
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def normalize_cidrs(networks):
    cleaned = []
    for item in networks:
        text = str(item).strip()
        if not text:
            continue
        net = ipaddress.ip_network(text, strict=False)
        cleaned.append(str(net))
    return cleaned


def validate_config(cfg):
    """返回规范化后的配置，非法时抛出 ValueError。"""
    out = json.loads(json.dumps(DEFAULT_CONFIG))
    out.update(cfg or {})

    out["port"] = int(out["port"])
    if not (1 <= out["port"] <= 65535):
        raise ValueError("端口必须在 1-65535 之间")
    out["admin_port"] = int(out["admin_port"])
    if not (1 <= out["admin_port"] <= 65535) or out["admin_port"] == out["port"]:
        raise ValueError("控制台端口非法或与 FTP 端口冲突")
    out["bind"] = str(out.get("bind") or "0.0.0.0").strip()

    root = str(out.get("root") or "").strip()
    if not root:
        root = default_root()
        try:
            os.makedirs(root, exist_ok=True)
        except OSError as exc:
            raise ValueError("无法创建默认共享目录：%s（%s）" % (root, exc))
    if not os.path.isdir(root):
        raise ValueError("共享目录不存在或不是文件夹：%s" % root)
    out["root"] = os.path.normpath(os.path.abspath(root))

    try:
        out["allow_networks"] = normalize_cidrs(out.get("allow_networks") or [])
    except ValueError as exc:
        raise ValueError("允许网段格式错误：%s" % exc)

    out["max_connections"] = max(1, min(512, int(out["max_connections"])))
    out["max_per_ip"] = max(1, min(64, int(out["max_per_ip"])))
    out["idle_timeout_sec"] = max(30, min(86400, int(out["idle_timeout_sec"])))
    out["passive_port_min"] = int(out["passive_port_min"])
    out["passive_port_max"] = int(out["passive_port_max"])
    if not (0 <= out["passive_port_min"] <= 65535 and 0 <= out["passive_port_max"] <= 65535):
        raise ValueError("被动端口范围非法")
    if out["passive_port_max"] and out["passive_port_max"] < out["passive_port_min"]:
        raise ValueError("被动端口范围起点不能大于终点")
    out["welcome"] = str(out.get("welcome") or DEFAULT_CONFIG["welcome"])[:200]
    try:
        out["welcome"].encode("ascii")
    except UnicodeEncodeError:
        raise ValueError("欢迎语只能使用英文/ASCII 字符（避免不同客户端编码下乱码）")
    out["allow_anonymous"] = bool(out.get("allow_anonymous"))
    out["allow_local_lan"] = bool(out.get("allow_local_lan", True))
    out["autostart"] = bool(out.get("autostart"))
    out["auto_refresh_enabled"] = bool(out.get("auto_refresh_enabled", True))
    try:
        out["auto_refresh_minutes"] = max(1, min(1440, int(out.get("auto_refresh_minutes", 30))))
    except (TypeError, ValueError):
        raise ValueError("自动维护间隔必须是整数分钟")
    perms = dict(DEFAULT_CONFIG["permissions"])
    perms.update(out.get("permissions") or {})
    perms = {k: bool(v) for k, v in perms.items()}
    if not perms.get("download"):
        raise ValueError("必须保留下载权限，否则服务无意义")
    out["permissions"] = perms

    users = []
    for u in out.get("users") or []:
        if not isinstance(u, dict) or not u.get("name") or not u.get("salt") or not u.get("hash"):
            continue
        users.append({
            "name": str(u["name"]),
            "salt": str(u["salt"]),
            "hash": str(u["hash"]),
            "rounds": int(u.get("rounds", PBKDF2_ROUNDS)),
        })
    out["users"] = users
    if not out["allow_anonymous"] and not out["users"]:
        raise ValueError("未开启匿名访问时，至少需要保留一个账号")
    out["log_retention_days"] = max(1, min(365, int(out.get("log_retention_days", 30))))
    return out


class ConfigStore:
    def __init__(self, path=None):
        self.path = path or config_path()
        self._data = None

    def load(self):
        raw = {}
        if os.path.exists(self.path):
            with open(self.path, "r", encoding="utf-8-sig") as f:
                raw = json.load(f)
        return validate_config(raw)

    def exists(self):
        return os.path.exists(self.path)

    def save(self, cfg):
        cfg = validate_config(cfg)
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)
        return cfg

    def ensure_default(self):
        """首次运行：生成配置，并创建默认只读账号 share（随机密码写入 config 旁的 credentials.txt）。"""
        if self.exists():
            return self.load(), None
        cfg = json.loads(json.dumps(DEFAULT_CONFIG))
        password = generate_password()
        cfg["users"] = [make_user("share", password)]
        saved = self.save(cfg)
        cred_path = os.path.join(os.path.dirname(self.path), "credentials.txt")
        with open(cred_path, "w", encoding="utf-8") as f:
            f.write("稳传 FTP 初始账号\n用户名: share\n密码: %s\n" % password)
            f.write("登录后可在 http://127.0.0.1:%d/ 控制台修改密码。\n" % saved["admin_port"])
        return saved, password
