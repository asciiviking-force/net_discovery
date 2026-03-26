#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cisco 网络自动发现脚本
- SSH 登录 Cisco 设备，提取型号、版本、uptime
- 通过 CDP / ARP / CAM 表发现邻居
- 递归遍历所有网络设备
- 输出设备信息到 discovery_results.txt
- 生成 Mermaid 拓扑图到 topology.mmd
- 支持 Python 3.6+
"""

from __future__ import print_function

import argparse
import json
import re
import signal
import sys
import traceback
from collections import deque
from datetime import datetime
from pathlib import Path

try:
    from dataclasses import dataclass, field, asdict
except ImportError:
    print("Python 3.6 需要安装 dataclasses 后移包: pip install dataclasses")
    sys.exit(1)

try:
    import yaml
except ImportError:
    yaml = None  # 仅在用 config.yaml 时需要

from netmiko import ConnectHandler
from netmiko.ssh_autodetect import SSHDetect

# typing 兼容 Python 3.6
from typing import Dict, List, Optional, Set, Tuple


# ─── 实时彩色输出 ─────────────────────────────────────────────

class Colors:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    CYAN    = "\033[96m"
    GRAY    = "\033[90m"


def _ts():
    return datetime.now().strftime("%H:%M:%S")


def print_banner(msg):
    # type: (str) -> None
    print("\n{0}{1}{2}".format(Colors.BOLD, Colors.CYAN, "=" * 60), flush=True)
    print("  {0}".format(msg), flush=True)
    print("{0}{1}\n".format("=" * 60, Colors.RESET), flush=True)


def print_info(msg):
    # type: (str) -> None
    print("  {0}[{1}]{2} {3}".format(Colors.GRAY, _ts(), Colors.RESET, msg), flush=True)


def print_ok(msg):
    # type: (str) -> None
    print("  {0}[{1}]{2} {3}OK{4} {5}".format(
        Colors.GRAY, _ts(), Colors.RESET, Colors.GREEN, Colors.RESET, msg), flush=True)


def print_warn(msg):
    # type: (str) -> None
    print("  {0}[{1}]{2} {3}WARN{4} {5}".format(
        Colors.GRAY, _ts(), Colors.RESET, Colors.YELLOW, Colors.RESET, msg), flush=True)


def print_err(msg):
    # type: (str) -> None
    print("  {0}[{1}]{2} {3}FAIL{4} {5}".format(
        Colors.GRAY, _ts(), Colors.RESET, Colors.RED, Colors.RESET, msg), flush=True)


def print_detail(label, value):
    # type: (str, str) -> None
    print("  {0}[{1}]{2}   {3}{4:<10s}{5} {6}".format(
        Colors.GRAY, _ts(), Colors.RESET, Colors.BOLD, label, Colors.RESET, value), flush=True)


def print_neighbor(n, is_network):
    icon = "{0}NET{1}".format(Colors.GREEN, Colors.RESET) if is_network \
        else "{0}END{1}".format(Colors.GRAY, Colors.RESET)
    print("  {0}[{1}]{2}   [{3}] {4} ({5}) {6} <-> {7} [{8}]".format(
        Colors.GRAY, _ts(), Colors.RESET, icon,
        n.hostname, n.platform, n.local_intf, n.remote_intf, n.ip), flush=True)


def print_progress(visited, queued, depth, max_depth):
    # type: (int, int, int, int) -> None
    bar_total = 30
    total = visited + queued
    filled = int(bar_total * visited / total) if total else bar_total
    bar = "{0}{1}{2}{3}{4}".format(
        Colors.GREEN, "\u2588" * filled, Colors.GRAY, "\u2591" * (bar_total - filled), Colors.RESET)
    print("\n  {0} visited:{1}{2}{3} queue:{4} depth:{5}/{6}\n".format(
        bar, Colors.BOLD, visited, Colors.RESET, queued, depth, max_depth), flush=True)


# Cisco 平台关键字，用于判断 CDP 邻居是否为网络设备
NETWORK_DEVICE_KEYWORDS = [
    "cisco", "switch", "router", "catalyst", "nexus", "asr", "isr",
    "ws-c", "c9", "n5k", "n7k", "n9k", "ie-",
]


@dataclass
class CDPNeighbor:
    hostname = ""   # type: str
    ip = ""         # type: str
    platform = ""   # type: str
    local_intf = "" # type: str
    remote_intf = ""# type: str

    def __init__(self, hostname="", ip="", platform="", local_intf="", remote_intf=""):
        self.hostname = hostname
        self.ip = ip
        self.platform = platform
        self.local_intf = local_intf
        self.remote_intf = remote_intf


@dataclass
class DeviceInfo:
    ip = ""           # type: str
    hostname = ""     # type: str
    model = ""        # type: str
    version = ""      # type: str
    uptime = ""       # type: str
    device_type = ""  # type: str

    def __init__(self, ip="", hostname="", model="", version="",
                 uptime="", device_type="",
                 cdp_neighbors=None, arp_entries=None,
                 mac_entries=None, raw_data=None):
        self.ip = ip
        self.hostname = hostname
        self.model = model
        self.version = version
        self.uptime = uptime
        self.device_type = device_type
        self.cdp_neighbors = cdp_neighbors if cdp_neighbors is not None else []
        self.arp_entries = arp_entries if arp_entries is not None else []
        self.mac_entries = mac_entries if mac_entries is not None else []
        self.raw_data = raw_data if raw_data is not None else {}


# ─── 解析函数 ────────────────────────────────────────────────

def parse_show_version(output):
    # type: (str) -> Dict[str, str]
    """从 show version 输出中提取 hostname、型号、版本、uptime。
    兼容 IOS / IOS-XE / NX-OS 格式。
    """
    info = {"hostname": "", "model": "", "version": "", "uptime": ""}

    # ── Hostname ──
    m = re.search(r"[Dd]evice\s+name:\s*(\S+)", output)
    if m:
        info["hostname"] = m.group(1)
    else:
        m = re.search(r"^(\S+)\s+uptime is", output, re.MULTILINE)
        if m and m.group(1).lower() != "kernel":
            info["hostname"] = m.group(1)

    # ── Uptime ──
    m = re.search(r"[Kk]ernel uptime is\s+(.+)", output)
    if m:
        info["uptime"] = m.group(1).strip()
    else:
        m = re.search(r"\S+\s+uptime is\s+(.+)", output)
        if m:
            info["uptime"] = m.group(1).strip()

    # ── Version ──
    m = re.search(r"NXOS:\s*version\s+(\S+)", output, re.IGNORECASE)
    if m:
        info["version"] = m.group(1).strip(", ")
    else:
        m = re.search(
            r"(?:Cisco IOS.*?Version|IOS.*?Software.*?Version)\s+"
            r"([^\s,\]]+)",
            output, re.IGNORECASE,
        )
        if m:
            info["version"] = m.group(1).strip(", ")
        else:
            m = re.search(r"System\s+version:\s*(\S+)", output, re.IGNORECASE)
            if m:
                info["version"] = m.group(1).strip(", ")

    # ── Model ──
    m = re.search(r"[Mm]odel\s+[Nn]umber\s*:\s*(\S+)", output)
    if m:
        info["model"] = m.group(1)
    else:
        m = re.search(
            r"[Cc]isco\s+\S+\s+((?:N\d+K|WS-C|C\d{4}|IE-|ASR|ISR)[\w-]+)",
            output,
        )
        if m:
            info["model"] = m.group(1)
        else:
            m = re.search(
                r"[Cc]isco\s+([\w-]+).*?(?:processor|memory|bytes|Chassis)",
                output,
            )
            if m:
                info["model"] = m.group(1)

    return info


def parse_cdp_neighbors_detail(output):
    # type: (str) -> List[CDPNeighbor]
    neighbors = []
    blocks = re.split(r"-{5,}", output)
    for block in blocks:
        if "Device ID" not in block:
            continue
        n = CDPNeighbor()

        m = re.search(r"Device ID:\s*(\S+)", block)
        if m:
            n.hostname = m.group(1).split(".")[0]

        m = re.search(r"(?:IP|IPv4)\s+[Aa]ddress:\s*(\d+\.\d+\.\d+\.\d+)", block)
        if m:
            n.ip = m.group(1)

        m = re.search(r"Platform:\s*(.+?),", block)
        if m:
            n.platform = m.group(1).strip()

        m = re.search(r"Interface:\s*(\S+),\s*Port ID.*?:\s*(\S+)", block)
        if m:
            n.local_intf = m.group(1)
            n.remote_intf = m.group(2)

        if n.hostname or n.ip:
            neighbors.append(n)

    return neighbors


def parse_arp_table(output):
    # type: (str) -> List[Dict]
    entries = []
    for line in output.splitlines():
        m = re.match(
            r"\S+\s+(\d+\.\d+\.\d+\.\d+)\s+\S+\s+([\da-fA-F.]+)\s+\S+\s+(\S+)",
            line,
        )
        if m:
            entries.append({
                "ip": m.group(1),
                "mac": m.group(2),
                "interface": m.group(3),
            })
    return entries


def parse_mac_table(output):
    # type: (str) -> List[Dict]
    entries = []
    for line in output.splitlines():
        m = re.match(
            r"\s*(\d+)\s+([\da-fA-F.]+)\s+\S+\s+(\S+)",
            line,
        )
        if m:
            entries.append({
                "vlan": m.group(1),
                "mac": m.group(2),
                "port": m.group(3),
            })
    return entries


def is_network_device(platform):
    # type: (str) -> bool
    p = platform.lower()
    return any(kw in p for kw in NETWORK_DEVICE_KEYWORDS)


# ─── SSH 连接 ────────────────────────────────────────────────

def _build_remote(ip, device_type, creds, port, timeout):
    # type: (str, str, Dict, int, int) -> Dict
    remote = {
        "device_type": device_type,
        "host": ip,
        "username": creds["username"],
        "password": creds["password"],
        "port": port,
        "timeout": timeout,
    }
    if creds.get("secret"):
        remote["secret"] = creds["secret"]
    return remote


def detect_device_type(ip, creds_list, port, timeout):
    # type: (str, List[Dict], int, int) -> Tuple[Optional[str], Optional[Dict]]
    """尝试用多组凭据自动检测设备类型。返回 (device_type, 成功的 creds) 或 (None, None)。"""
    for idx, creds in enumerate(creds_list):
        tag = "[cred{0}: {1}]".format(idx + 1, creds['username']) if len(creds_list) > 1 else ""
        try:
            remote = _build_remote(ip, "autodetect", creds, port, timeout)
            detector = SSHDetect(**remote)
            best = detector.autodetect()
            detector.connection.disconnect()
            if best:
                if tag:
                    print_info("{0} detect OK -> {1}".format(tag, best))
                return best, creds
        except Exception as e:
            if len(creds_list) > 1:
                print_warn("{0} detect fail: {1}".format(tag, e))
            else:
                print_warn("detect fail {0}: {1}".format(ip, e))
    return None, None


def connect_device(ip, device_type, creds, port, timeout):
    # type: (str, str, Dict, int, int) -> ConnectHandler
    remote = _build_remote(ip, device_type, creds, port, timeout)
    conn = ConnectHandler(**remote)
    if creds.get("secret"):
        try:
            conn.enable()
        except Exception:
            pass
    return conn


def try_connect(ip, device_type, creds_list, port, timeout):
    # type: (str, str, List[Dict], int, int) -> Optional[Tuple]
    """依次尝试多组凭据连接设备，返回 (conn, creds) 或 None。"""
    for idx, creds in enumerate(creds_list):
        tag = "[cred{0}: {1}]".format(idx + 1, creds['username']) if len(creds_list) > 1 else ""
        try:
            conn = connect_device(ip, device_type, creds, port, timeout)
            if tag:
                print_ok("{0} connected".format(tag))
            return conn, creds
        except Exception as e:
            if len(creds_list) > 1:
                print_warn("{0} connect fail: {1}".format(tag, e))
            else:
                print_err("connect fail {0}: {1}".format(ip, e))
    return None


def _safe_send(conn, command, timeout=60):
    # type: (ConnectHandler, str, int) -> Optional[str]
    """安全执行命令，捕获所有异常。返回输出或 None。
    自动适配新旧版 netmiko：
      4.x+  → read_timeout
      3.x/2.x → delay_factor (倍数，基于 global_delay_factor)
    """
    try:
        import inspect
        sig_params = inspect.signature(conn.send_command).parameters
        if "read_timeout" in sig_params:
            return conn.send_command(command, read_timeout=timeout)
        else:
            # 旧版 netmiko: delay_factor 是倍数，默认基础约 100s
            # 设 delay_factor=2 给足等待时间
            return conn.send_command(command, delay_factor=2, max_loops=1000)
    except Exception as e:
        print_warn("cmd '{0}' fail: {1}".format(command, e))
        return None


def collect_device_info(ip, creds_list, port, timeout):
    # type: (str, List[Dict], int, int) -> Optional[DeviceInfo]
    """连接设备并采集全部信息。支持多组凭据轮询。"""
    info = DeviceInfo(ip=ip)

    # 检测设备类型
    print_info("detect type {0} ...".format(ip))
    dtype, working_creds = detect_device_type(ip, creds_list, port, timeout)
    if dtype is None:
        dtype = "cisco_ios"
        working_creds = None
        print_warn("detect fail, fallback cisco_ios")

    if "cisco" not in dtype:
        print_warn("skip non-cisco {0} (type={1})".format(ip, dtype))
        return None

    print_info("SSH connect {0} (type={1}) ...".format(ip, dtype))
    if working_creds:
        result = try_connect(ip, dtype, [working_creds], port, timeout)
    else:
        result = try_connect(ip, dtype, creds_list, port, timeout)

    if result is None:
        print_err("all creds failed {0}".format(ip))
        return None

    conn, used_creds = result
    print_ok("connected {0} (user={1})".format(ip, used_creds['username']))
    info.device_type = dtype

    try:
        # show version
        print_info("exec: show version ...")
        ver_output = _safe_send(conn, "show version")
        if ver_output:
            info.raw_data["show_version"] = ver_output
            parsed = parse_show_version(ver_output)
            info.hostname = parsed["hostname"] or ip
            info.model = parsed["model"]
            info.version = parsed["version"]
            info.uptime = parsed["uptime"]
        else:
            info.hostname = ip
        print_detail("Hostname", info.hostname)
        print_detail("Model", info.model or "(unknown)")
        print_detail("Version", info.version or "(unknown)")
        print_detail("Uptime", info.uptime or "(unknown)")

        # CDP
        print_info("exec: show cdp neighbors detail ...")
        cdp_output = _safe_send(conn, "show cdp neighbors detail")
        if cdp_output:
            info.raw_data["show_cdp_neighbors_detail"] = cdp_output
            info.cdp_neighbors = parse_cdp_neighbors_detail(cdp_output)
            print_ok("found {0} CDP neighbors".format(len(info.cdp_neighbors)))
            for n in info.cdp_neighbors:
                print_neighbor(n, is_network_device(n.platform))

        # ARP
        print_info("exec: show ip arp ...")
        arp_output = _safe_send(conn, "show ip arp")
        if arp_output:
            info.raw_data["show_ip_arp"] = arp_output
            info.arp_entries = parse_arp_table(arp_output)
            print_ok("{0} ARP entries".format(len(info.arp_entries)))

        # MAC table
        print_info("exec: show mac address-table ...")
        mac_output = _safe_send(conn, "show mac address-table")
        if mac_output:
            info.raw_data["show_mac_address_table"] = mac_output
            info.mac_entries = parse_mac_table(mac_output)
            print_ok("{0} MAC entries".format(len(info.mac_entries)))

    except Exception as e:
        print_err("collect error on {0}: {1}".format(ip, e))
    finally:
        try:
            conn.disconnect()
        except Exception:
            pass
        print_info("disconnect {0}".format(ip))

    return info


# ─── BFS 发现引擎 ────────────────────────────────────────────

def discover_network(seed_ips, creds_list, port, timeout, max_depth, output_dir):
    # type: (List[str], List[Dict], int, int, int, Path) -> List[DeviceInfo]
    """BFS 遍历网络，返回所有已发现设备的信息列表。
    每采集成功一台设备就增量保存 raw data，防止崩溃丢失数据。
    """
    visited = set()   # type: Set[str]
    results = []      # type: List[DeviceInfo]
    queue = deque()   # type: deque

    for ip in seed_ips:
        queue.append((ip, 0))
        visited.add(ip)

    device_num = 0
    autosave_path = str(output_dir / "raw_data_autosave.json")

    while queue:
        ip, depth = queue.popleft()
        device_num += 1

        print_banner("[{0}] target: {1}  (depth {2}/{3})".format(
            device_num, ip, depth, max_depth))
        print_progress(len(visited) - len(queue), len(queue), depth, max_depth)

        try:
            info = collect_device_info(ip, creds_list, port, timeout)
        except Exception as e:
            print_err("UNEXPECTED error on {0}: {1}".format(ip, e))
            traceback.print_exc()
            info = None

        if info is None:
            print_warn("skip {0}".format(ip))
            continue

        results.append(info)

        # ── 增量自动保存 ──
        if len(results) % 10 == 0:
            _autosave(results, autosave_path)

        if depth >= max_depth:
            print_warn("max depth {0}, stop expanding {1}".format(max_depth, info.hostname))
            continue

        # CDP 邻居
        new_count = 0
        for n in info.cdp_neighbors:
            if not n.ip or n.ip in visited:
                continue
            if is_network_device(n.platform):
                visited.add(n.ip)
                queue.append((n.ip, depth + 1))
                new_count += 1

        # ARP 补充（仅在无 CDP 时）
        if not info.cdp_neighbors:
            for entry in info.arp_entries:
                arp_ip = entry["ip"]
                if arp_ip in visited:
                    continue
                if arp_ip.endswith(".255") or arp_ip == ip:
                    continue
                print_info("ARP probe queued: {0}".format(arp_ip))
                visited.add(arp_ip)
                queue.append((arp_ip, depth + 1))
                new_count += 1

        if new_count:
            print_ok("{0} new targets, queue={1}".format(new_count, len(queue)))
        else:
            print_info("no new neighbors")

    # 最终保存
    _autosave(results, autosave_path)
    return results


def _autosave(results, filepath):
    # type: (List[DeviceInfo], str) -> None
    """增量自动保存，防止崩溃丢失数据。"""
    try:
        _write_raw_data_impl(results, filepath)
        print_info("autosave: {0} devices -> {1}".format(len(results), filepath))
    except Exception as e:
        print_warn("autosave fail: {0}".format(e))


# ─── 输出生成 ────────────────────────────────────────────────

def write_results(results, filepath):
    # type: (List[DeviceInfo], str) -> None
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("Network Discovery Report\n")
        f.write("Devices found: {0}\n".format(len(results)))
        f.write("=" * 60 + "\n\n")

        for dev in results:
            f.write("=" * 60 + "\n")
            f.write("Hostname : {0}\n".format(dev.hostname))
            f.write("IP       : {0}\n".format(dev.ip))
            f.write("Model    : {0}\n".format(dev.model))
            f.write("Version  : {0}\n".format(dev.version))
            f.write("Uptime   : {0}\n".format(dev.uptime))
            f.write("CDP nbrs : {0}\n".format(len(dev.cdp_neighbors)))
            f.write("ARP ents : {0}\n".format(len(dev.arp_entries)))
            f.write("MAC ents : {0}\n".format(len(dev.mac_entries)))
            f.write("-" * 60 + "\n")

            if dev.cdp_neighbors:
                f.write("CDP Neighbors:\n")
                for n in dev.cdp_neighbors:
                    f.write("  -> {0} ({1}) via {2} <-> {3} [IP: {4}]\n".format(
                        n.hostname, n.platform, n.local_intf, n.remote_intf, n.ip))

            if dev.arp_entries:
                f.write("ARP Table (first 20):\n")
                for entry in dev.arp_entries[:20]:
                    f.write("  {0:>15s}  {1}  {2}\n".format(
                        entry['ip'], entry['mac'], entry['interface']))
                if len(dev.arp_entries) > 20:
                    f.write("  ... total {0}\n".format(len(dev.arp_entries)))

            if dev.mac_entries:
                f.write("MAC Table (first 20):\n")
                for entry in dev.mac_entries[:20]:
                    f.write("  VLAN {0:>4s}  {1}  {2}\n".format(
                        entry['vlan'], entry['mac'], entry['port']))
                if len(dev.mac_entries) > 20:
                    f.write("  ... total {0}\n".format(len(dev.mac_entries)))

            f.write("\n")

    print_ok("report -> {0}".format(filepath))


def sanitize_id(name):
    # type: (str) -> str
    return re.sub(r"[^a-zA-Z0-9_]", "_", name)


def write_mermaid(results, filepath):
    # type: (List[DeviceInfo], str) -> None
    known_hosts = set(dev.hostname for dev in results)

    nodes = []
    edges = set()  # type: Set[Tuple]

    for dev in results:
        nid = sanitize_id(dev.hostname)
        label = "{0}<br/>{1}<br/>{2}".format(dev.hostname, dev.model, dev.ip)
        nodes.append('    {0}["{1}"]'.format(nid, label))

        for n in dev.cdp_neighbors:
            peer_name = n.hostname
            peer_id = sanitize_id(peer_name)
            if peer_name not in known_hosts:
                peer_label = "{0}<br/>{1}<br/>{2}".format(peer_name, n.platform, n.ip)
                nodes.append('    {0}["{1}"]:::undiscovered'.format(peer_id, peer_label))

            intf_label = "{0} -- {1}".format(n.local_intf, n.remote_intf)
            pair = tuple(sorted([nid, peer_id]))
            edge_key = (pair[0], pair[1], intf_label)
            if edge_key not in edges:
                edges.add(edge_key)

    with open(filepath, "w", encoding="utf-8") as f:
        f.write("graph TD\n")
        f.write("    classDef undiscovered fill:#ccc,stroke:#999,color:#666\n\n")
        seen_nodes = set()
        for node_line in nodes:
            nid = node_line.strip().split("[")[0].strip()
            if nid not in seen_nodes:
                seen_nodes.add(nid)
                f.write(node_line + "\n")
        f.write("\n")
        for a, b, label in sorted(edges):
            f.write('    {0} -->|"{1}"| {2}\n'.format(a, label, b))

    print_ok("mermaid -> {0}".format(filepath))


# ─── Raw Data 保存与加载 ──────────────────────────────────────

def _device_to_dict(dev):
    # type: (DeviceInfo) -> Dict
    """将 DeviceInfo 转为可 JSON 序列化的 dict。"""
    return {
        "ip": dev.ip,
        "hostname": dev.hostname,
        "model": dev.model,
        "version": dev.version,
        "uptime": dev.uptime,
        "device_type": dev.device_type,
        "cdp_neighbors": [
            {"hostname": n.hostname, "ip": n.ip, "platform": n.platform,
             "local_intf": n.local_intf, "remote_intf": n.remote_intf}
            for n in dev.cdp_neighbors
        ],
        "arp_entries": dev.arp_entries,
        "mac_entries": dev.mac_entries,
        "raw_data": dev.raw_data,
    }


def _write_raw_data_impl(results, filepath):
    # type: (List[DeviceInfo], str) -> None
    data = {
        "meta": {
            "timestamp": datetime.now().isoformat(),
            "device_count": len(results),
        },
        "devices": [_device_to_dict(dev) for dev in results],
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def write_raw_data(results, filepath):
    # type: (List[DeviceInfo], str) -> None
    _write_raw_data_impl(results, filepath)
    print_ok("raw data -> {0}".format(filepath))


def load_raw_data(filepath):
    # type: (str) -> List[DeviceInfo]
    with open(filepath, "r", encoding="utf-8") as f:
        data = json.load(f)

    print_info("load {0}, time: {1}".format(filepath, data['meta']['timestamp']))
    print_info("{0} devices in raw data".format(data['meta']['device_count']))

    results = []
    for d in data["devices"]:
        info = DeviceInfo(ip=d["ip"], device_type=d.get("device_type", ""))
        info.raw_data = d.get("raw_data", {})

        raw_ver = info.raw_data.get("show_version", "")
        if raw_ver:
            parsed = parse_show_version(raw_ver)
            info.hostname = parsed["hostname"] or d.get("hostname", d["ip"])
            info.model = parsed["model"]
            info.version = parsed["version"]
            info.uptime = parsed["uptime"]
        else:
            info.hostname = d.get("hostname", d["ip"])
            info.model = d.get("model", "")
            info.version = d.get("version", "")
            info.uptime = d.get("uptime", "")

        raw_cdp = info.raw_data.get("show_cdp_neighbors_detail", "")
        if raw_cdp:
            info.cdp_neighbors = parse_cdp_neighbors_detail(raw_cdp)
        else:
            info.cdp_neighbors = [CDPNeighbor(**n) for n in d.get("cdp_neighbors", [])]

        raw_arp = info.raw_data.get("show_ip_arp", "")
        info.arp_entries = parse_arp_table(raw_arp) if raw_arp else d.get("arp_entries", [])

        raw_mac = info.raw_data.get("show_mac_address_table", "")
        info.mac_entries = parse_mac_table(raw_mac) if raw_mac else d.get("mac_entries", [])

        print_ok("re-parse: {0} ({1}) model={2}".format(info.hostname, info.ip, info.model))
        results.append(info)

    return results


# ─── 辅助：凭据与 IP 加载 ────────────────────────────────────

def normalize_creds_list(config_creds):
    # type: (object) -> List[Dict]
    if isinstance(config_creds, dict):
        return [config_creds]
    if isinstance(config_creds, list):
        return config_creds
    raise ValueError("credentials format error: need dict or list, got {0}".format(type(config_creds)))


def load_ip_list(filepath):
    # type: (str) -> List[str]
    ips = []
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            ip = line.split()[0].split("#")[0].strip()
            if ip:
                ips.append(ip)
    return ips


# ─── 主函数 ──────────────────────────────────────────────────

def build_parser():
    # type: () -> argparse.ArgumentParser
    p = argparse.ArgumentParser(
        description="Cisco Network Auto-Discovery via SSH/CDP/ARP/MAC",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
Examples:
  # default config.yaml
  %(prog)s

  # IP list file + multi-credential config
  %(prog)s -i hosts.txt -c config_multi.yaml

  # custom output dir and filenames
  %(prog)s -o /tmp/net_output --report report.txt --mermaid topo.mmd

  # replay from raw data (no SSH)
  %(prog)s --replay raw_data_20260319_143000.json

  # replay with custom output
  %(prog)s --replay data.json -o /tmp/out --mermaid custom.mmd
""",
    )

    src = p.add_argument_group("Input")
    src.add_argument("-i", "--ip-list", metavar="FILE",
                     help="IP list file (one IP per line, # comments). Overrides config seed_devices")
    src.add_argument("-c", "--config", metavar="FILE", default=None,
                     help="Config file path (default: config.yaml in script dir)")
    src.add_argument("--replay", metavar="JSON_FILE",
                     help="Replay from raw data file (offline, no SSH)")

    conn = p.add_argument_group("Connection (overrides config)")
    conn.add_argument("-u", "--username", metavar="USER", action="append",
                      help="SSH username (repeat for multiple accounts)")
    conn.add_argument("-p", "--password", metavar="PASS", action="append",
                      help="SSH password (1:1 with -u)")
    conn.add_argument("-s", "--secret", metavar="SECRET", default=None,
                      help="Enable password (shared across all credentials)")
    conn.add_argument("-P", "--port", type=int, default=None,
                      help="SSH port (default: 22)")
    conn.add_argument("-t", "--timeout", type=int, default=None,
                      help="SSH timeout seconds (default: 30)")
    conn.add_argument("-d", "--max-depth", type=int, default=None,
                      help="Max recursion depth (default: 10)")

    out = p.add_argument_group("Output")
    out.add_argument("-o", "--output-dir", metavar="DIR", default=None,
                     help="Output directory (default: script dir)")
    out.add_argument("--report", metavar="NAME", default="discovery_results.txt",
                     help="Report filename (default: discovery_results.txt)")
    out.add_argument("--mermaid", metavar="NAME", default="topology.mmd",
                     help="Mermaid topology filename (default: topology.mmd)")
    out.add_argument("--raw", metavar="NAME", default=None,
                     help="Raw data filename (default: raw_data_<timestamp>.json)")

    return p


def main():
    parser = build_parser()
    args = parser.parse_args()

    script_dir = Path(__file__).resolve().parent
    output_dir = Path(args.output_dir) if args.output_dir else script_dir
    output_dir.mkdir(parents=True, exist_ok=True)

    results_file = output_dir / args.report
    mermaid_file = output_dir / args.mermaid

    # ── Replay mode ──
    if args.replay:
        raw_path = Path(args.replay)
        if not raw_path.exists():
            print_err("raw data file not found: {0}".format(raw_path))
            sys.exit(1)

        print_banner("REPLAY MODE  file: {0}".format(raw_path.name))
        results = load_raw_data(str(raw_path))

        if not results:
            print_warn("no devices in raw data")
            sys.exit(0)

        write_results(results, str(results_file))
        write_mermaid(results, str(mermaid_file))

        print_banner("REPLAY DONE")
        print("  {0}Devices{1}  : {2}{3}{4}".format(
            Colors.BOLD, Colors.RESET, Colors.GREEN, len(results), Colors.RESET), flush=True)
        print("  {0}Report{1}   : {2}".format(Colors.BOLD, Colors.RESET, results_file), flush=True)
        print("  {0}Topology{1} : {2}".format(Colors.BOLD, Colors.RESET, mermaid_file), flush=True)
        print(flush=True)
        return

    # ── Discovery mode ──
    config_path = Path(args.config) if args.config else (script_dir / "config.yaml")
    config = {}
    if config_path.exists():
        if yaml is None:
            print_err("PyYAML not installed: pip install pyyaml")
            sys.exit(1)
        with open(str(config_path), "r", encoding="utf-8") as f:
            config = yaml.safe_load(f) or {}
    elif args.config:
        print_err("config file not found: {0}".format(config_path))
        sys.exit(1)

    # Credentials
    creds_list = []  # type: List[Dict]
    if args.username and args.password:
        if len(args.username) != len(args.password):
            print_err("-u and -p count mismatch ({0} usernames vs {1} passwords)".format(
                len(args.username), len(args.password)))
            sys.exit(1)
        for u, pw in zip(args.username, args.password):
            c = {"username": u, "password": pw}
            if args.secret:
                c["secret"] = args.secret
            creds_list.append(c)
    elif "credentials" in config:
        creds_list = normalize_creds_list(config["credentials"])
        if args.secret:
            for c in creds_list:
                c["secret"] = args.secret
    else:
        print_err("no credentials: use -u/-p or config credentials")
        sys.exit(1)

    # IP list
    if args.ip_list:
        ip_file = Path(args.ip_list)
        if not ip_file.exists():
            print_err("IP list file not found: {0}".format(ip_file))
            sys.exit(1)
        seeds = load_ip_list(str(ip_file))
        if not seeds:
            print_err("IP list file is empty: {0}".format(ip_file))
            sys.exit(1)
        print_info("loaded {0} IPs from {1}".format(len(seeds), ip_file))
    elif "seed_devices" in config:
        seeds = config["seed_devices"]
    else:
        print_err("no seed IPs: use --ip-list or config seed_devices")
        sys.exit(1)

    port = args.port or config.get("ssh_port", 22)
    timeout = args.timeout or config.get("timeout", 30)
    max_depth = args.max_depth if args.max_depth is not None else config.get("max_depth", 10)

    creds_desc = ", ".join(c["username"] for c in creds_list)
    print_banner(
        "Network Auto-Discovery\n"
        "  Seeds: {0}   Max depth: {1}\n"
        "  Credentials: {2}   Port: {3}".format(len(seeds), max_depth, creds_desc, port))

    # ── 注册 SIGINT/SIGTERM 安全退出：保存已采集数据 ──
    _interrupted = [False]

    def _signal_handler(signum, frame):
        if _interrupted[0]:
            # 第二次 Ctrl+C 强制退出
            sys.exit(1)
        _interrupted[0] = True
        print_warn("\ninterrupted! saving collected data before exit ...")

    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)

    start_time = datetime.now()
    results = discover_network(seeds, creds_list, port, timeout, max_depth, output_dir)
    elapsed = datetime.now() - start_time

    if not results:
        print_warn("no devices discovered")
        sys.exit(0)

    ts_tag = datetime.now().strftime("%Y%m%d_%H%M%S")
    raw_name = args.raw or "raw_data_{0}.json".format(ts_tag)
    raw_file = output_dir / raw_name

    write_raw_data(results, str(raw_file))
    write_results(results, str(results_file))
    write_mermaid(results, str(mermaid_file))

    print_banner("DISCOVERY DONE")
    print("  {0}Devices{1}  : {2}{3}{4}".format(
        Colors.BOLD, Colors.RESET, Colors.GREEN, len(results), Colors.RESET), flush=True)
    print("  {0}Elapsed{1}  : {2}".format(Colors.BOLD, Colors.RESET, elapsed), flush=True)
    print("  {0}Raw data{1} : {2}".format(Colors.BOLD, Colors.RESET, raw_file), flush=True)
    print("  {0}Report{1}   : {2}".format(Colors.BOLD, Colors.RESET, results_file), flush=True)
    print("  {0}Topology{1} : {2}".format(Colors.BOLD, Colors.RESET, mermaid_file), flush=True)
    print(flush=True)


if __name__ == "__main__":
    main()
