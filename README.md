# 稳传 FTP（SteadyFTP）

面向 Windows 的局域网文件分享小工具：选一个文件夹，把地址发给同事，对方用 FileZilla、WinSCP 或资源管理器就能下载。单文件绿色版，解压即用，不需要安装 Python 或任何运行库。

![主界面](docs/screenshot-main.png)

## 功能特点

- **绿色便携**：单个 exe，配置、日志、初始凭据都存在程序同目录，不写系统目录。
- **开箱即用**：首次运行自动创建 `%USERPROFILE%\SteadyFTP共享` 作为默认共享目录，也可以随时在面板里换成任意文件夹。
- **局域网自动识别**：只允许本机和与本机在同一网段的设备访问；换 Wi-Fi、换网线、IP 变了自动跟随，不用填网段。
- **默认只读**：下载始终允许；上传、删除、改名、新建文件夹默认关闭，需要时逐项勾选。
- **访问保护可选**：默认局域网免密；勾选后启用账号密码，支持多账号与 PBKDF2 加盐哈希存储。
- **每次下载可对账**：每笔传输记录来源、路径、字节数、耗时和 SHA-256 校验值。
- **长时间运行更稳**：每个连接独立会话、每次下载独立打开文件、被动端口用完即弃；另有定时自动维护，空闲时按间隔重启服务释放状态。
- **实时可见**：控制面板显示当前连接、已发送流量；标题栏开关一键启停服务，不用退出程序。
- **协议兼容**：PASV / EPSV / PORT / EPRT、REST 断点续传、MLSD、SIZE、MDTM、OPTS UTF8，兼容 FileZilla、WinSCP 与 Windows 资源管理器。

![专业模式](docs/screenshot-pro.png)

## 下载与使用

1. 到 [Releases](https://github.com/SUN4120/steadyftp/releases) 下载 `SteadyFTP-v1.3.0-win-x64.exe`（或便携压缩包 `SteadyFTP-v1.3.0-win-x64.zip`，解压后运行 `SteadyFTP.exe`）。
2. 双击运行，会弹出控制面板；关闭窗口后程序仍在右下角托盘运行，右键托盘图标可重新打开或退出。
3. 点「选择文件夹…」选要分享的目录，点「复制链接」把地址（或再附上账号密码）发给同事。
4. 默认访问地址形如 `ftp://192.168.x.x/`，端口 21；对方推荐用 FileZilla Client 或 WinSCP 打开。

首次运行会在程序目录生成 `config.json`、`logs\ftp.log` 和 `credentials.txt`（初始账号密码，仅开启密码访问时用到）。开机自启默认关闭，可在面板里勾选。

### 系统要求

- Windows 10 / 11（64 位）
- 使用 21 端口需要相应权限；如端口被占用，可在专业模式改成 1024 以上的端口，并在主动/被动模式下放行对应端口（被动端口默认 50000–50100）

## 安全说明

- FTP 是明文协议，只适合在**可信局域网**内使用。请不要把 21 端口映射到公网，跨公网传输请改用 SFTP、网盘或企业协作工具。
- 匿名访问只对本机和同一局域网设备开放；外网及跨网段来源直接拒绝。
- 建议同时开启 Windows 防火墙，并只在需要时放行对应端口。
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
| （无） | 直接弹出控制面板，托盘常驻 |
| `--tray` | 只驻留托盘，不弹窗口（开机自启使用） |
| `--headless` | 无托盘，日志输出到控制台，适合调试 |
| `--config <路径>` | 指定配置文件位置 |

## 自行构建

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```

脚本会先跑测试，然后用 PyInstaller 打包单文件 exe，并输出到 `dist\`：

- `SteadyFTP.exe`
- `SteadyFTP-v1.3.0-win-x64.zip`（exe + README + LICENSE + 使用说明）
- `SHA256SUMS.txt`

推送 `v*` 标签时，GitHub Actions 会自动跑测试、构建并创建 Release（见 `.github/workflows/build.yml`）。

## 项目结构

```
steadyftp/
├─ steadyftp/
│  ├─ app.py          服务入口、控制台 HTTP、托盘与定时维护
│  ├─ ftp_core.py     FTP 协议实现（会话、命令、传输）
│  ├─ config.py       配置校验、密码哈希、默认目录
│  ├─ webui.html      控制面板页面（帮助、日志、账号管理）
│  └─ assets/         应用图标
├─ tests/test_ftp.py  自动化测试
├─ docs/              截图与使用说明
├─ build.ps1          一键构建脚本
├─ version_info.txt   Windows 文件版本信息
└─ run_steadyftp.py   源码入口
```

## 常见问题

**首次运行被 Windows 提示"已保护你的电脑"？**
exe 没有购买代码签名证书，属于正常现象。点「更多信息 → 仍要运行」即可。介意的可以按上面的步骤从源码自行构建。

**同事打不开链接？**
确认双方在同一局域网、面板显示「运行中」、地址和端口正确。被拒绝的连接会在日志里记录 421 及原因。

**用资源管理器下载，文件名对但内容是旧图或同一张？**
资源管理器会缓存 FTP 下载内容，建议改用 FileZilla / WinSCP，或关掉窗口重开、按 F5、清理 `INetCache`。服务端每次请求都会重新读盘，不会串文件。

**改了文件夹里的内容，同事要重启吗？**
不用。服务实时读盘，对方刷新目录重新下载即可；已下载到本地的副本不会自动更新。

## 作者与许可

- 作者：SUN4120
- 许可：[MIT License](LICENSE)
- 项目主页：<https://github.com/SUN4120/steadyftp>

欢迎提 Issue 反馈问题或建议。
