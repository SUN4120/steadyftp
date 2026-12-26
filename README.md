# 稳传 FTP（SteadyFTP）

面向 Windows 的局域网文件共享工具：选择一个文件夹，将访问地址提供给同一局域网内的其他设备，即可通过 FTP 客户端下载。单文件绿色版，解压即用，无需安装 Python 或任何运行库。

## 功能特点

- **绿色便携**：单个 exe，配置、日志与初始凭据均保存在程序所在目录，不写入系统目录。
- **开箱即用**：首次运行自动创建 `%USERPROFILE%\SteadyFTP共享` 作为默认共享目录，也可在面板中指定任意文件夹。
- **局域网自动识别**：默认仅允许本机及与本机处于同一网段的设备访问；更换网络、IP 变化时自动跟随，无需手动配置网段。
- **默认只读**：下载始终允许；上传、删除、改名、新建文件夹默认关闭，可按需逐项开启。
- **可选访问保护**：默认匿名（免密）；开启后使用账号密码验证，支持多账号与 PBKDF2 加盐哈希存储。
- **传输可校验**：每笔传输记录来源、路径、字节数、耗时与 SHA-256 校验值。
- **长时间运行更稳**：每个连接独立会话、每次下载独立打开文件、被动端口用完即弃；内置定时自动维护，空闲时按间隔重启服务释放状态（到点时有活动连接不会中断，约 1 分钟后重试，空闲后立即重启）。
- **状态透明**：控制面板显示当前连接、发送流量与自动维护状态；标题栏开关可一键启停服务。
- **协议兼容**：支持 PASV / EPSV / PORT / EPRT、REST 断点续传、MLSD、SIZE、MDTM、OPTS UTF8，兼容 FileZilla、WinSCP 与 Windows 资源管理器。

## 下载与使用

1. 前往 [Releases](https://github.com/SUN4120/steadyftp/releases) 下载 `SteadyFTP-v1.3.3-win-x64.exe`，或下载便携压缩包 `SteadyFTP-v1.3.3-win-x64.zip`（解压后运行 `SteadyFTP.exe`）。
2. 双击运行，将打开控制面板；关闭窗口后程序继续驻留系统托盘，右键托盘图标可重新打开面板或退出。
3. 点击「选择文件夹…」指定共享目录，点击「复制链接」获取访问地址，并提供给需要访问的设备；若开启密码访问，同时提供用户名与密码。
4. 默认访问地址形如 `ftp://192.168.x.x/`，端口 21。访问端建议使用 FileZilla Client 或 WinSCP 打开。

首次运行会在程序目录生成 `config.json`、`logs\ftp.log` 与 `credentials.txt`（初始账号密码，仅在开启密码访问时使用）。开机自启默认关闭，可在面板中开启。

### 系统要求

- Windows 10 / 11（64 位）
- 使用 21 端口需要相应权限；若端口被占用，可在专业模式中改为 1024 以上的端口，并放行对应端口（被动端口默认 50000–50100）

## 安全说明

- FTP 为明文协议，仅适用于**可信局域网**。请勿将 21 端口映射至公网，跨公网传输请使用 SFTP、网盘或企业协作工具。
- 匿名访问仅对本机及同一局域网设备开放；外网及跨网段来源直接拒绝。
- 建议同时启用 Windows 防火墙，并仅在需要时放行对应端口。
- 更多细节见 [SECURITY.md](SECURITY.md)。

## 从源码运行

需要 Python 3.9 及以上版本。

```powershell
pip install -r requirements-dev.txt
python run_steadyftp.py
```

常用启动参数：

| 参数 | 说明 |
|---|---|
| （无） | 打开控制面板并驻留托盘 |
| `--tray` | 仅驻留托盘，不弹出窗口（开机自启使用） |
| `--headless` | 不使用托盘，日志输出到控制台，适用于调试 |
| `--config <路径>` | 指定配置文件位置 |

## 自行构建

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```

脚本会依次执行：运行测试 → 同步版本元数据（`scripts\sync_version.py`）→ 用 PyInstaller 打包单文件 exe → 生成校验值与便携压缩包，输出到 `dist\`：

- `SteadyFTP.exe`
- `SteadyFTP-v1.3.3-win-x64.zip`（exe + README + LICENSE + 使用说明）
- `SHA256SUMS.txt`

推送 `v*` 标签时，GitHub Actions 会按同样流程运行测试、构建并创建 Release（见 `.github/workflows/build.yml`）。

## 版本迭代与发布

版本号唯一来源为 `steadyftp/__init__.py` 中的 `__version__`，其余位置由脚本同步，避免多处不一致。

1. 修改 `steadyftp/__init__.py` 的 `__version__`（例如 `1.3.3` → `1.4.0`）。
2. 在 `CHANGELOG.md` 顶部新增对应版本条目。
3. 执行 `python scripts\sync_version.py`（`build.ps1` 会自动调用），同步 `pyproject.toml`、`version_info.txt` 与页面静态兜底版本号。
4. 本地验证：`python -W ignore tests\test_ftp.py`，再运行 `build.ps1` 生成并检查 `dist\`。
5. 提交代码并打标签发布：

```powershell
git add -A
git commit -m "release: v1.4.0"
git tag v1.4.0
git push origin main --tags
```

6. 推送标签后，Actions 自动运行测试、打包并创建 GitHub Release，附带 exe、zip 与 `SHA256SUMS.txt`；也可在 Releases 页面手动上传 `dist\` 中的三个文件。

## 项目结构

```
steadyftp/
├─ steadyftp/
│  ├─ app.py            服务入口、控制面板 HTTP、托盘与自动维护
│  ├─ ftp_core.py       FTP 协议实现（会话、命令、传输）
│  ├─ config.py         配置校验、密码哈希、默认目录
│  ├─ webui.html        控制面板页面（帮助、日志、账号管理）
│  └─ assets/           应用图标
├─ tests/test_ftp.py    自动化测试
├─ scripts/
│  └─ sync_version.py   版本号同步脚本
├─ docs/                使用说明
├─ .github/workflows/   GitHub Actions 自动构建与发布
├─ build.ps1            一键构建脚本
├─ version_info.txt     Windows 文件版本信息
└─ run_steadyftp.py     源码入口
```

## 常见问题

**首次运行提示“Windows 已保护你的电脑”？**
可执行文件未购买代码签名证书，属于正常现象。点击「更多信息 → 仍要运行」即可；也可按上文步骤从源码自行构建。

**访问端无法连接？**
确认双方处于同一局域网、面板显示「运行中」、地址与端口填写正确。被拒绝的连接会在日志中记录 421 及原因。

**使用资源管理器下载，文件名正确但内容为旧版本或相同？**
资源管理器会缓存 FTP 下载内容。建议访问端改用 FileZilla / WinSCP，或关闭窗口重新打开、按 F5 刷新、清理 `INetCache` 缓存。服务端每次请求均独立读取文件。

**修改共享文件夹内容后需要重启服务吗？**
不需要。服务实时读取磁盘，访问端刷新目录并重新下载即可获取最新内容；已下载到本地的副本不会自动更新。

## 作者与许可

- 作者：SUN4120
- 许可：[MIT License](LICENSE)
- 项目主页：<https://github.com/SUN4120/steadyftp>

欢迎通过 Issue 反馈问题或建议。
