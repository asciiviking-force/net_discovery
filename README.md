# Cisco Network Auto-Discovery

Automatically discover your entire Cisco network topology via SSH. The script logs into seed devices, extracts device info from `show version`, discovers neighbors through CDP / ARP / MAC tables, and recursively crawls deeper until it reaches the network edge.

## Features

- **Auto SSH login** with multi-credential fallback (try each account until one succeeds)
- **Device identification** — extracts hostname, model, IOS/NX-OS version, and uptime
- **Neighbor discovery** — CDP neighbors, ARP table, MAC address table
- **Recursive BFS crawl** — automatically SSH into discovered network devices up to configurable depth
- **Crash resilience** — intermediate results auto-saved; SIGINT (Ctrl+C) triggers graceful save
- **Offline replay** — raw command outputs saved to JSON; re-run parsing without SSH access
- **Mermaid topology** — generates a topology diagram in Mermaid syntax
- **Real-time console output** — colored progress bar, per-device status, neighbor details
- **Compatible with Python 3.6+** and both old (2.x/3.x) and new (4.x) netmiko

## Quick Start

```bash
# 1. Clone & enter directory
git clone <repo-url> && cd network_discovery

# 2. Install dependencies
pip install netmiko pyyaml
# Python 3.6 also needs: pip install dataclasses

# 3. Create config from example
cp config.yaml.example config.yaml
# Edit config.yaml — fill in real credentials and seed IPs

# 4. Run
python network_discovery.py
```

## Configuration

### config.yaml

```yaml
# Single credential
credentials:
  username: admin
  password: secret123
  secret: enable_pass     # optional

# Multiple credentials (tried in order)
credentials:
  - username: admin
    password: secret123
  - username: backup
    password: backup_pass

seed_devices:
  - 10.0.0.1
  - 10.0.0.2

ssh_port: 22
timeout: 30
max_depth: 10
```

### IP List File

One IP per line, `#` for comments:

```
# Core switches
10.0.0.1
10.0.0.2

# Distribution
10.0.1.1    # building A
10.0.1.2    # building B
```

## Usage

```
usage: network_discovery.py [-h] [-i FILE] [-c FILE] [--replay JSON_FILE]
                            [-u USER] [-p PASS] [-s SECRET] [-P PORT]
                            [-t TIMEOUT] [-d MAX_DEPTH] [-o DIR]
                            [--report NAME] [--mermaid NAME] [--raw NAME]
```

### Examples

```bash
# Use default config.yaml
python network_discovery.py

# Specify IP list + custom config
python network_discovery.py -i hosts.txt -c prod_config.yaml

# Multiple credentials via CLI
python network_discovery.py -i hosts.txt \
  -u admin -p pass1 \
  -u backup -p pass2

# Custom output directory and filenames
python network_discovery.py -o /tmp/network_scan \
  --report scan_report.txt \
  --mermaid network_topo.mmd

# Replay from saved raw data (no SSH needed)
python network_discovery.py --replay raw_data_20260319_143000.json

# Replay with custom output path
python network_discovery.py --replay data.json -o /tmp/out --mermaid custom.mmd
```

### CLI Arguments

| Argument | Description | Default |
|---|---|---|
| `-i, --ip-list FILE` | IP list file (overrides config `seed_devices`) | — |
| `-c, --config FILE` | Config file path | `config.yaml` in script dir |
| `--replay JSON_FILE` | Replay from raw data (offline mode) | — |
| `-u, --username USER` | SSH username (repeatable for multi-account) | from config |
| `-p, --password PASS` | SSH password (1:1 with `-u`) | from config |
| `-s, --secret SECRET` | Enable password (shared) | from config |
| `-P, --port PORT` | SSH port | `22` |
| `-t, --timeout SEC` | SSH timeout | `30` |
| `-d, --max-depth N` | Max recursion depth | `10` |
| `-o, --output-dir DIR` | Output directory | script directory |
| `--report NAME` | Report filename | `discovery_results.txt` |
| `--mermaid NAME` | Mermaid topology filename | `topology.mmd` |
| `--raw NAME` | Raw data filename | `raw_data_<timestamp>.json` |

## Output Files

| File | Description |
|---|---|
| `discovery_results.txt` | Human-readable report: per-device info, CDP neighbors, ARP/MAC tables |
| `topology.mmd` | Mermaid graph code — paste into [mermaid.live](https://mermaid.live) to visualize |
| `raw_data_<timestamp>.json` | Full raw command outputs for every device; use with `--replay` |

### Mermaid Topology

The generated `.mmd` file can be rendered with any Mermaid-compatible tool:

- [Mermaid Live Editor](https://mermaid.live)
- VS Code with Mermaid extension
- GitHub markdown (native support)

Discovered devices are shown as normal nodes; undiscovered CDP neighbors appear grayed out.

## How It Works

```
Seed IPs ──► BFS Queue
                │
                ▼
         ┌─────────────┐
         │  SSH Login   │◄── try credentials 1, 2, ... N
         └──────┬──────┘
                │
         ┌──────▼──────┐
         │ show version │──► hostname, model, version, uptime
         └──────┬──────┘
                │
    ┌───────────┼───────────┐
    ▼           ▼           ▼
  CDP         ARP         MAC
neighbors    table       table
    │           │           │
    ▼           ▼           ▼
 Network     (backup     (saved to
 devices  ──► discovery    report)
    │        if no CDP)
    ▼
 Add to BFS queue (depth + 1)
```

## Requirements

- Python 3.6+
- `netmiko` (any version — auto-adapts to 2.x/3.x/4.x API differences)
- `pyyaml`
- `dataclasses` (only for Python 3.6, built-in from 3.7+)

## License

MIT

---

# Cisco 网络自动发现

通过 SSH 自动发现整个 Cisco 网络拓扑。脚本从种子设备登录，通过 `show version` 提取设备信息，通过 CDP / ARP / MAC 表发现邻居，递归爬取直到网络边缘。

## 功能特性

- **自动 SSH 登录** — 支持多组凭据轮询（按顺序尝试，第一个成功的即采用）
- **设备识别** — 提取主机名、型号、IOS/NX-OS 版本、运行时间
- **邻居发现** — CDP 邻居、ARP 表、MAC 地址表
- **递归 BFS 遍历** — 自动登录发现的网络设备，可配置最大深度
- **崩溃恢复** — 中间结果自动保存；Ctrl+C 触发优雅保存
- **离线重放** — 原始命令输出保存为 JSON；修改解析逻辑后无需重新 SSH
- **Mermaid 拓扑图** — 生成 Mermaid 语法的网络拓扑图
- **实时控制台输出** — 彩色进度条、逐设备状态、邻居详情
- **兼容 Python 3.6+** 及新旧版 netmiko (2.x/3.x/4.x)

## 快速开始

```bash
# 1. 克隆并进入目录
git clone <repo-url> && cd network_discovery

# 2. 安装依赖
pip install netmiko pyyaml
# Python 3.6 还需要: pip install dataclasses

# 3. 从示例创建配置
cp config.yaml.example config.yaml
# 编辑 config.yaml — 填入真实凭据和种子 IP

# 4. 运行
python network_discovery.py
```

## 配置说明

### config.yaml

```yaml
# 单组凭据
credentials:
  username: admin
  password: secret123
  secret: enable_pass     # 可选

# 多组凭据（按顺序尝试）
credentials:
  - username: admin
    password: secret123
  - username: backup
    password: backup_pass

seed_devices:
  - 10.0.0.1
  - 10.0.0.2

ssh_port: 22
timeout: 30
max_depth: 10
```

### IP 清单文件

每行一个 IP，`#` 为注释：

```
# 核心交换机
10.0.0.1
10.0.0.2

# 汇聚层
10.0.1.1    # A 楼
10.0.1.2    # B 楼
```

## 使用方法

```
usage: network_discovery.py [-h] [-i FILE] [-c FILE] [--replay JSON_FILE]
                            [-u USER] [-p PASS] [-s SECRET] [-P PORT]
                            [-t TIMEOUT] [-d MAX_DEPTH] [-o DIR]
                            [--report NAME] [--mermaid NAME] [--raw NAME]
```

### 使用示例

```bash
# 使用默认 config.yaml
python network_discovery.py

# 指定 IP 清单 + 自定义配置
python network_discovery.py -i hosts.txt -c prod_config.yaml

# 命令行多账户
python network_discovery.py -i hosts.txt \
  -u admin -p pass1 \
  -u backup -p pass2

# 自定义输出目录和文件名
python network_discovery.py -o /tmp/network_scan \
  --report scan_report.txt \
  --mermaid network_topo.mmd

# 从原始数据重放（无需 SSH）
python network_discovery.py --replay raw_data_20260319_143000.json

# 重放时指定输出路径
python network_discovery.py --replay data.json -o /tmp/out --mermaid custom.mmd
```

### 命令行参数

| 参数 | 说明 | 默认值 |
|---|---|---|
| `-i, --ip-list FILE` | IP 清单文件（覆盖 config 中的 `seed_devices`） | — |
| `-c, --config FILE` | 配置文件路径 | 脚本目录下 `config.yaml` |
| `--replay JSON_FILE` | 从原始数据重放（离线模式） | — |
| `-u, --username USER` | SSH 用户名（可多次指定） | 来自 config |
| `-p, --password PASS` | SSH 密码（与 `-u` 一一对应） | 来自 config |
| `-s, --secret SECRET` | Enable 密码（所有凭据共用） | 来自 config |
| `-P, --port PORT` | SSH 端口 | `22` |
| `-t, --timeout SEC` | SSH 超时秒数 | `30` |
| `-d, --max-depth N` | 最大递归深度 | `10` |
| `-o, --output-dir DIR` | 输出目录 | 脚本所在目录 |
| `--report NAME` | 报告文件名 | `discovery_results.txt` |
| `--mermaid NAME` | Mermaid 拓扑文件名 | `topology.mmd` |
| `--raw NAME` | 原始数据文件名 | `raw_data_<时间戳>.json` |

## 输出文件

| 文件 | 说明 |
|---|---|
| `discovery_results.txt` | 可读报告：逐设备信息、CDP 邻居、ARP/MAC 表 |
| `topology.mmd` | Mermaid 拓扑图代码 — 粘贴到 [mermaid.live](https://mermaid.live) 可视化 |
| `raw_data_<时间戳>.json` | 每台设备的完整原始命令输出；配合 `--replay` 使用 |

### Mermaid 拓扑图

生成的 `.mmd` 文件可在以下工具中渲染：

- [Mermaid 在线编辑器](https://mermaid.live)
- VS Code Mermaid 插件
- GitHub Markdown（原生支持）

已发现设备显示为正常节点；未深入探测的 CDP 邻居显示为灰色。

## 工作原理

```
种子 IP ──► BFS 队列
               │
               ▼
        ┌─────────────┐
        │  SSH 登录    │◄── 尝试凭据 1, 2, ... N
        └──────┬──────┘
               │
        ┌──────▼──────┐
        │ show version │──► 主机名、型号、版本、运行时间
        └──────┬──────┘
               │
   ┌───────────┼───────────┐
   ▼           ▼           ▼
 CDP         ARP         MAC
 邻居         表           表
   │           │           │
   ▼           ▼           ▼
 网络设备    (无 CDP 时    (保存到
   │        备用发现)      报告)
   ▼
 加入 BFS 队列 (深度 + 1)
```

## 依赖

- Python 3.6+
- `netmiko`（任意版本 — 自动适配 2.x/3.x/4.x API 差异）
- `pyyaml`
- `dataclasses`（仅 Python 3.6 需要，3.7+ 内置）

## 许可证

MIT
