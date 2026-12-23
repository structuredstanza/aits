# Network Pivoting & Tunneling Reference

## Network Segmentation Assessment
When assessing segmented enterprise environments, authorized operators validate whether lateral network boundaries, jump hosts, and firewall egress policies properly restrict cross-zone traffic.

- Inventory host network interfaces, routing tables (`ip addr`, `ip route`), and active listening sockets (`ss -tulpn`) to identify dual-homed systems.
- Always cross-check discovered internal subnets against the engagement's declared `inScope` and `outOfScope` CIDR lists before routing traffic.

## SSH Port Forwarding & Dynamic SOCKS
OpenSSH provides standard encrypted tunneling mechanisms commonly used for authorized remote administration and network validation.

- **Local Port Forwarding (`-L`):** Maps a local loopback port to a reachable remote service through an SSH jump host (`ssh -N -L 127.0.0.1:8443:10.10.20.5:443 user@jump`).
- **Remote Port Forwarding (`-R`):** Exposes a service from the client side back to a designated port on the jump host (`GatewayPorts` controls bind scope).
- **Dynamic SOCKS5 Proxy (`-D`):** Starts a local SOCKS5 listener (`ssh -N -D 127.0.0.1:1080 user@jump`) compatible with `proxychains4` for TCP inspection.

## Layer-3 & Userspace Tunneling (Ligolo-ng & Chisel)
- **Ligolo-ng:** Uses a TUN network interface (`ligolo`) on the operator workstation so native TCP/UDP/ICMP tools route transparently to authorized internal CIDRs without SOCKS wrapping.
- **Chisel:** Tunnels TCP/UDP traffic over HTTP/WebSocket when SSH is unavailable or restricted by egress proxies, supporting authenticated SOCKS5 endpoints.
- **Socat Relays:** Lightweight single-port TCP/UDP relay useful for quick service forwarding inside isolated lab segments.

## Detection & Defensive Controls
- Enforce strict egress filtering (allowlist-only outbound ports) on internal servers and DMZ hosts.
- Restrict `AllowTcpForwarding` and `PermitTunnel` in `sshd_config` to dedicated bastion hosts with MFA and session logging.
- Monitor for long-lived outbound WebSocket/HTTP connections, unexpected TUN interfaces, and anomalous internal SMB/LDAP/WinRM fan-out from non-admin workstations.
