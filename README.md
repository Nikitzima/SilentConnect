# SilentConnect: High-Availability Multi-Node VPN & Subscription Mesh

[![Security Audit](https://img.shields.io/badge/Security_Audit-Zero_Leaks_Verified-10b981.svg?style=flat-square)](#automated-security--zero-leak-verification)
[![Test Suite](https://img.shields.io/badge/Tests-134_Passed-10b981.svg?style=flat-square)](#automated-security--zero-leak-verification)
[![Topology](https://img.shields.io/badge/Topology-Active--Active_Mesh_%7C_Turso_libSQL-0ea5e9.svg?style=flat-square)](#architecture-overview)
[![Cloudflare](https://img.shields.io/badge/Cloudflare-DNS--Only_%E2%9A%AA-slate.svg?style=flat-square)](#ingress-and-dns-routing-architecture)
[![Python Version](https://img.shields.io/badge/Python-3.11+-3b82f6.svg?style=flat-square)](https://www.python.org/)
[![Protocols](https://img.shields.io/badge/Protocols-VLESS_%7C_Hysteria_2_%7C_AmneziaWG_%7C_OpenFlux-8b5cf6.svg?style=flat-square)](#supported-protocols--socket-matrix)
[![License](https://img.shields.io/badge/License-MIT-64748b.svg?style=flat-square)](LICENSE)

[English Portal](README.md) • [Русская версия (README_RU.md)](README_RU.md)

---

## Executive Summary

**SilentConnect** is an enterprise-grade, geo-distributed **Active-Active Mesh** multi-protocol tunneling and subscription automation platform engineered to withstand aggressive Deep Packet Inspection (DPI), state-level censorship, and datacenter-level hardware outages.

Operating on a shared-nothing distributed architecture, SilentConnect coordinates a global authoritative cluster state in **Turso Cloud (libSQL)** with local embedded NVMe replicas (`libsql_replica.py`) on each node, providing sub-0.02ms read latencies for routing and client verification. An autonomous local pull daemon (`xui_reconciler.py`) synchronizes client states every 60 seconds (or within 100ms via `SIGUSR1` wakeups) directly into 3X-UI memory via local REST API without restarting Xray Core or terminating active user sessions.

External ingress on port 443 is demultiplexed via `xray-dokodemo-door`, transparently separating stealth Reality traffic from service hostnames handled by Caddy TLS reverse proxies. The open-core repository provides the distributed state engine (`libsql_replica.py`, `store.py`), autonomous reconciler (`xui_reconciler.py`), **AmneziaWG Device Slots Hub** (`awg_manager.py`, `awg_traffic.py`, `quota.py`) with monotonic 30-day quota accounting and soft-disable guarantees, HMAC cluster bridge (`bridge.py`), and dedicated **OpenFlux Sandbox Containers** (`openflux_manager.py`) for extreme whitelisting environments.

---

## Open-Core Boundary (Public vs Private)

This repository follows an **Open-Core** model designed for security transparency and reproducible cluster engineering:

| Layer | Visibility | Included Components |
|---|---|---|
| **Distributed Core & Control Plane** | **Public (Open-Core)** | Turso libSQL NVMe replicas (`libsql_replica.py`, `store.py`), 3X-UI hot-reload reconciler with circuit breakers (`xui_reconciler.py`, `xui_api.py`, `xui_db.py`), AmneziaWG monotonic quota engine (`awg_manager.py`, `awg_reconcile.py`, `awg_traffic.py`, `quota.py`), HMAC cluster bridge (`bridge.py`), Cloudflare DNS helper (`cloudflare_dns.py`), cluster watchdog (`cluster_watchdog.py`), OpenFlux Docker sandbox manager (`openflux_manager.py`), hardening watchdog/backup templates (`scripts/fra-hardening/*`), and automated security/unit test suite (`scripts/security_audit_scanner.py`, `tests/`). |
| **Commercial & Live Prod Layer** | **Private (Excluded)** | Commercial storefront UI/branding/3D assets, Telegram shop bot copy, payment gateways (Digiseller/Platega), subscription profile generator (`subjson-service`), and live production ingress configs/runbooks. |

---

## Documentation Navigation Portal (Diátaxis Framework)

This documentation suite is organized strictly in accordance with the **Diátaxis Technical Framework**:

| Diátaxis Layer | Document | Scope & Purpose |
|---|---|---|
| **Overview & Portal** | [README.md](README.md) / [README_RU.md](README_RU.md) | High-level architectural summary, open-core boundary, quickstart guide, protocol matrix, and security baseline. |
| **Explanation** | [ARCHITECTURE.md](ARCHITECTURE.md) | Deep system design: Active-Active Mesh, Turso WAL replication, NVMe embedded replicas, reconciler lifecycle, and circuit breakers. |
| **How-To Runbook** | [DEPLOYMENT.md](DEPLOYMENT.md) | Production operations guide: step-by-step node bootstrapping, systemd templates, UFW firewall, iptables port hopping, and generic `Node-N` playbook. |
| **Technical Reference** | [AMNEZIA_SLOTS.md](AMNEZIA_SLOTS.md) | AmneziaWG slot topology, monotonic 30-day quota accounting, soft-disable guarantee, and packet obfuscation parameters (`<OBFS_PARAMS>`). |
| **Technical Reference** | [WHITELIST_SPEC.md](WHITELIST_SPEC.md) | OpenFlux v0.3.0 dedicated Docker container sandbox architecture, two-phase zero-downtime migration, and node distribution. |
| **Security Policy** | [SECURITY.md](SECURITY.md) | Coordinated vulnerability disclosure policy and Open-Core security scope. |

---

## Architecture Overview

SilentConnect implements a fully de-localized, symmetric **Active-Active Mesh** across modular nodes (`Node-1`, `Node-2`, `Node-3`, and generic `Node-N`). Every node functions as an autonomous transit peer, serving incoming VPN traffic, reading from its local embedded NVMe replica, and independently reconciling local daemon configurations directly from the Turso Cloud primary.

There are no single points of failure, no cross-node SSH bottlenecks during checkout, and no brittle cron database file synchronizations.

### System Topology Diagram

```mermaid
flowchart TD
    subgraph Clients["Clients and Ingress Layer"]
        CLI["VPN Clients\n(Streisand / Happ / Sing-box / Amnezia)"]
        WEB_CLI["Web and Telegram Users\n(Storefront / Cabinet / Payment)"]
        DNS["Cloudflare DNS-Only A-Records\n(SHOP / SUB / EDGE Domains)"]
    end

    subgraph Cluster["Active-Active Multi-Node Cluster Mesh"]
        subgraph N1["Node-1 (Core Hub and Control Plane Origin - 1 Gbps)"]
            MUX1["xray-dokodemo-door (:443 Mux)"]
            CAD1["Caddy Reverse Proxy (:4430 TLS)"]
            WEB1["Storefront API (:3090 Active - Private)"]
            BOT1["Telegram Bot Daemon (Private)"]
            SUB1["Subscription Service (:3088 - Private)"]
            VPN1["Xray Reality and Hysteria 2 and AWG (:51820)"]
            OF1["OpenFlux Dedicated Sandbox Workers"]
            REC1["xui_reconciler.py (Pull Daemon)"]
            DB1[("Local NVMe Replica (libsql)")]
        end

        subgraph N2["Node-2 (High-Throughput Transit Mesh Peer - 10 Gbps)"]
            MUX2["xray-dokodemo-door (:443 Mux)"]
            CAD2["Caddy Reverse Proxy (:4430 TLS)"]
            WEB2["Standby Bridge API (:3090 - Private)"]
            SUB2["Subscription Service (:3088 - Private)"]
            VPN2["Xray Reality and Hysteria 2 and AWG (:51820)"]
            OF2["OpenFlux Dedicated Sandbox Workers"]
            REC2["xui_reconciler.py (Pull Daemon)"]
            DB2[("Local NVMe Replica (libsql)")]
        end

        subgraph N3["Node-3 (Edge Transit Mesh Peer - 1 Gbps)"]
            MUX3["xray-dokodemo-door (:443 Mux)"]
            CAD3["Caddy Reverse Proxy (:4430 TLS)"]
            WEB3["Standby Bridge API (:3090 - Private)"]
            SUB3["Subscription Service (:3088 - Private)"]
            VPN3["Xray Reality and Hysteria 2 and AWG (:51821)"]
            REC3["xui_reconciler.py (Pull Daemon)"]
            DB3[("Local NVMe Replica (libsql)")]
        end
    end

    subgraph State["Global Authoritative State Layer"]
        TURSO[("Turso Cloud Primary (libSQL)\nAuthoritative Mesh Database")]
    end

    %% Ingress and Client Connections
    WEB_CLI -->|"HTTPS Web / Cabinet"| DNS
    DNS -->|"SHOP_DOMAIN -> Node-1 IP"| MUX1
    DNS -->|"SUB_DOMAIN -> Node-1 IP"| MUX1

    CLI -->|"EDGE_DOMAIN / Node-1 IP"| MUX1
    CLI -->|"NODE2_DOMAIN / Node-2 IP"| MUX2
    CLI -->|"NODE3_DOMAIN / Node-3 IP"| MUX3

    %% Internal Demultiplexing on Node-1
    MUX1 -->|"Reality SNI"| VPN1
    MUX1 -->|"Service SNI"| CAD1
    CAD1 --> WEB1
    CAD1 --> SUB1

    %% Internal Demultiplexing on Node-2
    MUX2 -->|"Reality SNI"| VPN2
    MUX2 -->|"Service SNI"| CAD2
    CAD2 --> WEB2
    CAD2 --> SUB2

    %% Internal Demultiplexing on Node-3
    MUX3 -->|"Reality SNI"| VPN3
    MUX3 -->|"Service SNI"| CAD3
    CAD3 --> WEB3
    CAD3 --> SUB3

    %% libSQL Embedded NVMe Synchronization
    DB1 <-->|"sync_if_stale (60s) / force_sync"| TURSO
    DB2 <-->|"sync_if_stale (60s) / force_sync"| TURSO
    DB3 <-->|"sync_if_stale (60s) / force_sync"| TURSO

    %% Autonomous Reconciler Hooks
    REC1 -.->|"pull 60s / SIGUSR1"| DB1
    REC1 -.->|"Hot RAM Reload"| VPN1

    REC2 -.->|"pull 60s / SIGUSR1"| DB2
    REC2 -.->|"Hot RAM Reload"| VPN2

    REC3 -.->|"pull 60s / SIGUSR1"| DB3
    REC3 -.->|"Hot RAM Reload"| VPN3

    BOT1 <--> DB1
```

### Autonomous Client Provisioning Sequence

```mermaid
sequenceDiagram
    autonumber
    actor User as Client / Buyer
    participant Edge as Cloudflare DNS-Only
    participant Web as Node-1 Web (:3090)
    participant Turso as Turso Cloud Primary
    participant Rec as xui_reconciler (All Nodes)
    participant Core as Local Xray Core and AWG

    User->>Edge: Checkout or Subscription Request
    Edge->>Web: Direct HTTPS to Node-1
    Web->>Turso: Atomic Transaction Commit (force_sync)
    Web->>Rec: SIGUSR1 (Instant Local Wake under 100ms)
    Rec->>Turso: Pull Updated Profiles from NVMe Replica
    Rec->>Core: 3X-UI REST API (Hot RAM Reload, No Restart)
    Rec->>Core: Atomic AWG Interface Sync (awg syncconf)
    Web-->>User: Active Subscription and Config Ready
```

---

## Modular Topology & Node Inventory

SilentConnect strictly replaces physical geographical labels with modular topological roles:

| Node Identifier | Topological Role | Uplink | Storefront Mode (`:3090`, Private) | Sub Service (`:3088`, Private) | VPN Inbounds & Ports | Mesh Responsibilities |
|---|---|---|---|---|---|---|
| **Node-1** | Core Hub & Control Plane Origin | 1 Gbps | **Active** (Web Storefront) | **Active** | Reality (TCP 443 / 9443 / 10443 / 8443), Hysteria 2 (UDP 11443), AWG (`10.8.1.0/24`, UDP 51820) | Origin for `<SHOP_DOMAIN>`, `<SUB_DOMAIN>`, `<EDGE_DOMAIN>`. Hosts OpenFlux workers and local reconciler. |
| **Node-2** | High-Throughput Transit Mesh Peer | **10 Gbps** | **Standby** (Healthz / Bridge API) | **Active** | Reality (TCP 443 / 9443 / 10443 / 8443), Hysteria 2 (UDP 11443), AWG (`10.8.3.0/24`, UDP 51820) | High-bandwidth 10 Gbps transit peer. Origin for `<NODE2_DOMAIN>`. Runs local reconciler and OpenFlux workers. |
| **Node-3** | Edge Transit Mesh Peer | 1 Gbps | **Standby** (Healthz / Bridge API) | **Active** | Reality (TCP 443 / 9443 / 10443 / 8443), Hysteria 2 (UDP 11443), AWG (`10.8.2.0/24`, UDP 51821) | Resilient edge transit peer. Origin for `<NODE3_DOMAIN>`. Runs local reconciler. OpenFlux omitted due to upstream CDN captcha rules. |
| **Node-N** | Modular Mesh Expansion Peer | 1–10 Gbps | **Standby** (Healthz / Bridge API) | **Active** | Reality, Hysteria 2, AmneziaWG (Allocated Subnet & Port) | Provisioned dynamically via [DEPLOYMENT.md](DEPLOYMENT.md) Node-N playbook. Synchronizes directly via Turso Cloud mesh. |

---

## Ingress and DNS Routing Architecture

### Cloudflare DNS-Only (⚪ Grey Cloud) Standard
All cluster DNS A-records are configured strictly in **Cloudflare DNS-Only (⚪ grey cloud)** mode:
- `<SHOP_DOMAIN>` &rarr; `<NODE1_IP>` (Web storefront and self-service cabinet)
- `<SUB_DOMAIN>` &rarr; `<NODE1_IP>` (Multi-format subscription delivery endpoint)
- `<EDGE_DOMAIN>` &rarr; `<NODE1_IP>` (Direct Node-1 VPN client ingress)
- `<NODE1_DOMAIN>` &rarr; `<NODE1_IP>` (Node-1 direct FQDN)
- `<NODE2_DOMAIN>` &rarr; `<NODE2_IP>` (Node-2 direct 10 Gbps FQDN)
- `<NODE3_DOMAIN>` &rarr; `<NODE3_IP>` (Node-3 direct edge FQDN)
- `<NODE_N_DOMAIN>` &rarr; `<NODE_N_IP>` (Modular node ingress)

> [!CAUTION]
> **Cloudflare Proxy (🟠 Orange Cloud) is Strictly Forbidden**:
> Cloudflare CDN proxying is actively blocked by TSPU within the Russian Federation, causing immediate total loss of connectivity. Furthermore, Cloudflare Proxy only supports HTTP/HTTPS traffic and **completely drops** arbitrary UDP/TCP protocols required for VPN tunnels (Hysteria 2 UDP 11443, port hopping 30000:40000, AmneziaWG UDP 51820/51821, and VLESS Reality TCP 443/9443).
> 
> *Note on Legacy Infrastructure*: Legacy intermediate gateways have been completely eliminated from the production topology in favor of direct Cloudflare DNS-Only routing.

### Port 443 Front Multiplexer (`xray-dokodemo-door`)
Each node binds a single public TCP port `443` socket using Xray's `dokodemo-door` protocol:
1. **Reality Camouflage SNI**: Packets matching approved camouflage domains are routed internally to `127.0.0.1:9443` (VLESS Reality Vision).
2. **Service & Subscription Hostnames**: Packets matching cluster domains (`<SHOP_DOMAIN>`, `<SUB_DOMAIN>`, `<EDGE_DOMAIN>`) are routed internally to `127.0.0.1:4430` (Caddy TLS reverse proxy).

### Service `:3090` Multi-Node Distribution
The web/bridge daemon runs on all nodes across the mesh:
- **Node-1 (Active Storefront)**: Serves the public web storefront for `<SHOP_DOMAIN>`, processing cart checkouts, promo codes, and automated order delivery.
- **Node-2 & Node-3 (Standby Mode)**: Run on `127.0.0.1:3090` behind local Caddy. They actively service local health checks (`GET /healthz`), HMAC-authenticated cluster bridge requests (`POST /api/bridge` via `vpn_shop/bridge.py`), and AmneziaWG slot country switching.

---

## Supported Protocols & Socket Matrix

| Protocol / Transport | Layer | Public Ingress | Internal Target | Bound Daemon | Camouflage & Security | Target Clients |
|---|---|---|---|---|---|---|
| **Front Multiplexer** | TCP | `443` | `127.0.0.1:443` | `xray-dokodemo-door` | SNI demux (Reality vs Caddy TLS) | All inbound TCP traffic |
| **Caddy Ingress** | TCP | — (internal) | `127.0.0.1:4430` | `caddy` | TLS termination, Let's Encrypt / ZeroSSL | Web browsers, Cabinet, Subscriptions |
| **VLESS Reality Vision** | TCP | `443` (via demux) | `127.0.0.1:9443` | `xray` (3X-UI) | Flow: `xtls-rprx-vision`, uTLS Chrome/Edge | Happ, Sing-Box, v2rayN, Streisand |
| **VLESS Reality gRPC** | TCP | `10443` | `0.0.0.0:10443` | `xray` (3X-UI) | Direct gRPC Reality, `serviceName: <GRPC_SERVICE>` | High-latency mobile links, LTE/5G |
| **VLESS Reality XHTTP** | TCP | `8443` | `0.0.0.0:8443` | `xray` (3X-UI) | HTTP/2 bidirectional stream (`/<XHTTP_PATH>`) | High-DPI restricted networks |
| **Hysteria 2 Core** | UDP | `11443` | `0.0.0.0:11443` | `hysteria-server` | Mandatory `gecko` obfs (`64-1400` bytes padding) | Streisand, Sing-Box, Nekobox |
| **Hysteria 2 Hopping** | UDP | `30000:40000` | Redirect `11443` | `iptables` PREROUTING | Dynamic port hopping bypassing UDP rate limits | Streisand, Sing-Box |
| **Hysteria 2 Direct** | UDP | `443` | Redirect `11443` | `iptables` PREROUTING | Transparent QUIC port 443 redirection | Streisand, Sing-Box |
| **AmneziaWG (Node-1/2)** | UDP | `51820` | `172.17.0.2:51820` | Docker `amnezia-awg2` | Header obfuscation (`<OBFS_PARAMS>`) | Amnezia VPN, WG-Tunnel |
| **AmneziaWG (Node-3)** | UDP | `51821` | `172.17.0.2:51821` | Docker `amnezia-awg2` | Custom obfuscation (`<OBFS_PARAMS>`) | Amnezia VPN, WG-Tunnel |
| **OpenFlux Dedicated** | WSS | `443` (via CDN) | Outbound Egress | Docker `openflux-worker` | Base64 frames over collaborative document stream | OpenFlux clients (Node-1 & Node-2) |
| **Subscription Service** | TCP | — (internal) | `127.0.0.1:3088` | Private subscription daemon | Dynamic multi-format subscription engine | All client subscription requests |
| **Web / Bridge API** | TCP | — (internal) | `127.0.0.1:3090` | Private storefront / bridge | Storefront, payments, and cluster RPC bridge | Web users, HMAC bridge |
| **3X-UI Admin API** | TCP | — (internal) | `127.0.0.1:<ADMIN_PORT>` | `x-ui` | Local administrative REST API (localhost only) | Autonomous `xui_reconciler.py` |

---

## Core Subsystems & Resilience Guarantees

### 1. Turso Cloud libSQL Embedded NVMe Replicas (`libsql_replica.py`)
- **Sub-0.02ms Read Latency**: Every node maintains a local SQLite database directly on NVMe disk. Read operations use thread-local read-only connections with `PRAGMA query_only = ON;`.
- **Non-Blocking Fast Path**: The `sync_if_stale()` method syncs with Turso Cloud when staleness exceeds `TURSO_SYNC_INTERVAL` (`60.0s`). Concurrency is guarded by an isolated non-blocking `_sync_lock`. Concurrent readers never block on network synchronization.
- **Atomic Cloud Commit**: Writing connections track SQL mutations (`INSERT`, `UPDATE`, `DELETE`). Upon `commit()`, changes are committed to the local replica and immediately flushed to Turso Cloud via `force_sync()`.
- **Process Isolation**: Each daemon maintains its own local replica file on disk (`vpn_shop_replica_bot.db`, `vpn_shop_replica_web.db`, `vpn_shop_replica_subjson.db`, `vpn_shop_replica_xui_reconcile.db`), completely eliminating inter-process SQLite file locks.

### 2. Autonomous 3X-UI Reconciler & Circuit Breakers (`xui_reconciler.py`)
- **Local Pull Model**: Runs as a systemd service polling the local Turso replica every 60.0 seconds.
- **Sub-100ms Instant Wake**: Listens for `signal.SIGUSR1` from local checkout hooks, triggering instantaneous reconciliation without waiting for the polling timer.
- **Zero-Downtime Hot In-Memory Updates**: Applies client mutations directly to the 3X-UI REST API (`add_client`, `update_client`, `delete_client`), hot-reloading running Xray memory without restarting processes or dropping user connections.
- **Zero-Profiles Circuit Breaker**: If Turso returns 0 profiles (due to upstream partition or empty replica state), the reconciler immediately aborts, preventing catastrophic deletion of existing users.
- **AmneziaWG Mass Deletion Circuit Breaker**: Blocks synchronization if a single run would remove more than 30% (with >3 peers) or more than 10 total peers, shielding against accidental mass revocation.

### 3. AmneziaWG Dedicated Device Slots & Soft-Disable Guarantee
- **1-Slot-Per-Device Topology**: Devices are allocated dedicated IP addresses across subnets `10.8.1.0/24` (Node-1), `10.8.3.0/24` (Node-2), and `10.8.2.0/24` (Node-3).
- **Monotonic 30-Day Quota Accounting**: `CounterStateTracker` caches kernel transfer snapshots in `/dev/shm/awg_last_counters.json`. Kernel interface restarts and 64-bit counter wraps are detected automatically, guaranteeing strictly non-negative, monotonic traffic accumulation.
- **Soft-Disable Guarantee**: When a user reaches their monthly quota (250 GB for 3 devices, 500 GB for 6 devices, 1000 GB for 9 devices), **only their AmneziaWG peer is removed from the kernel**. VLESS Reality Vision, Reality gRPC, Reality XHTTP, and Hysteria 2 remain **100% UNMETERED and FULLY FUNCTIONAL**. The customer never experiences a complete service blackout.

### 4. OpenFlux White-Lists Dedicated Sandbox Workers (`openflux_manager.py`)
- **Dedicated Container Pool**: User slots run inside isolated Docker containers (`openflux-worker-<uid>`) utilizing `php:8.2-cli-alpine` (capped at 64 MB RAM and 0.5 CPU) with read-only root mounts.
- **Two-Phase Handover**: Migrating between nodes maintains parallel worker execution for 5 minutes (`300s`), automatically rolling back if the user fails to confirm the transition.
- **Node Distribution**: Deployed on Node-1 and Node-2 with smart load balancing (`choose_least_loaded_server`). Omitted on Node-3 due to upstream CDN captcha restrictions.

### 5. HMAC Cluster Bridge & Watchdog (`bridge.py`, `cluster_watchdog.py`)
- **Replay-Protected HMAC Bridge**: Cross-node control-plane actions are authenticated using `HMAC-SHA256` over `"{timestamp}.{raw_body}"` with a 300-second clock skew window and in-memory replay cache.
- **Cluster Watchdog & Hardening**: `cluster_watchdog.py` and `scripts/fra-hardening/` monitor `amnezia-awg2` container health, coordinate leader election, and provide automated backup/recovery templates.

---

## Supported Platforms & Client Integration Matrix

| Platform | Primary Recommended Client | Alternative Clients | Integration Method |
|---|---|---|---|
| **iOS / iPadOS** | **Happ**, **sing-box MT** | Streisand, Clash Mi | 1-Click Deep Links (`happ://`, `sing-box://`, `streisand://`) |
| **Android** | **Happ**, **Sing-box** | Clash Meta, NekoBox, v2rayNG | 1-Click Import button, QR Code, APK direct link |
| **Windows** | **Happ**, **Clash Verge Rev** | Sing-box, v2rayN, AmneziaVPN | Native TUN driver and 1-click subscription import |
| **macOS** | **Happ**, **sing-box MT** | Clash Verge Rev, Streisand | Apple Silicon & Intel native client import |
| **Linux / Routers** | **Sing-box CLI**, **AmneziaWG** | Mihomo CLI, Keenetic / OpenWrt | Direct `.conf` download or JSON/YAML subscription URL |

---

## Quickstart & Operations Runbook

### Prerequisites
- **Target OS**: Debian 13 (Trixie) or Ubuntu 24.04 LTS (Linux kernel 6.12+ with BBR enabled).
- **Core Dependencies**: Python 3.11+, Docker, Xray Core, 3X-UI, Hysteria 2, Caddy v2, UFW, `iptables-persistent`.

### Working with the Open-Core Modules
```bash
# 1. Configure environment from template
cp .env.example .env

# 2. Enforce quiet logging on a node (disables Xray/UFW access logs)
python3 scripts/set_quiet_logging_mode.py

# 3. Provision OpenFlux worker pool (if deploying OpenFlux)
python3 scripts/provision_openflux_pool.py --help

# 4. Run cluster reconciler check via Python module
PYTHONPATH=vpn-shop python3 -c "from vpn_shop import config, store, xui_reconciler; print('Core modules loaded')"
```

### Cluster Health Verification Commands
```bash
# 1. Verify local API health
curl -fsS http://127.0.0.1:3090/healthz

# 2. Verify local subscription service health
curl -fsS http://127.0.0.1:3088/healthz

# 3. Inspect active listening sockets across mesh protocols
ss -tulpn | grep -E '443|4430|8443|9443|10443|11443|51820|51821|3088|3090'

# 4. Check status of autonomous reconciler daemon
systemctl status vpn-shop-xui-reconciler.service --no-pager
```

---

## Automated Security & Zero-Leak Verification

SilentConnect enforces strict zero-leak security across all code, configuration files, and documentation. No production IP addresses, API tokens, cryptographic private keys, or raw connection strings are permitted in the repository. See [SECURITY.md](SECURITY.md) and [.github/workflows/ci.yml](.github/workflows/ci.yml).

### Standardized Placeholder Specification
- Public Node IPs: `<NODE1_IP>`, `<NODE2_IP>`, `<NODE3_IP>`, `<NODE_N_IP>` (or RFC 5737 testnet IPs: `192.0.2.1`, `198.51.100.1`, `203.0.113.1`).
- Domain FQDNs: `<SHOP_DOMAIN>`, `<SUB_DOMAIN>`, `<EDGE_DOMAIN>`, `<NODE1_DOMAIN>`, `<NODE2_DOMAIN>`, `<NODE3_DOMAIN>`, `<NODE_N_DOMAIN>`.
- Cryptographic Secrets: `<REALITY_PUBLIC_KEY>`, `<TURSO_AUTH_TOKEN>`, `<TELEGRAM_BOT_TOKEN>`, `<HYSTERIA_GECKO_PASSWORD>`.

### Running Automated Pre-Commit Audits & Tests
```bash
# 1. Run strict zero-leak security audit scanner
python3 scripts/security_audit_scanner.py --target-dir . --strict

# 2. Run pre-commit leak & syntax gate across full repo
python3 scripts/git_pre_commit.py --full-repo

# 3. Execute Open-Core unit & security test suite
PYTHONPATH=vpn-shop:. pytest -v tests/
```

---

## In-Depth Documentation Index

For complete operational and protocol specifications, refer to the individual technical guides:

- **[ARCHITECTURE.md](ARCHITECTURE.md)** &mdash; Deep-dive system design, Turso Cloud libSQL replication, NVMe embedded replica concurrency, reconciler circuit breakers, and TCP 443 multiplexing.
- **[DEPLOYMENT.md](DEPLOYMENT.md)** &mdash; Production operations runbook: step-by-step node setup, systemd units, UFW and iptables port hopping, quiet logging mode, and the generic `Node-N` playbook.
- **[AMNEZIA_SLOTS.md](AMNEZIA_SLOTS.md)** &mdash; AmneziaWG device slots architecture, 30-day monotonic quota accounting engine, soft-disable guarantees, and packet obfuscation parameters.
- **[WHITELIST_SPEC.md](WHITELIST_SPEC.md)** &mdash; OpenFlux v0.3.0 dedicated Docker container sandbox specification, two-phase zero-downtime migration, and node distribution.
- **[README_RU.md](README_RU.md)** &mdash; Полная синхронизированная русскоязычная версия портала документации.

---

## License

Distributed under the MIT License. See [LICENSE](LICENSE) for details.
