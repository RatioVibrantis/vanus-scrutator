# Vanus Scrutator

> *«Scrutator frustra laborat»* — The inspector labors in vain.

**Vanus Scrutator** is a Windows application for deploying and managing a stealth VPN tunnel. One click turns a clean VPS into a fully obfuscated endpoint. DPI sees ordinary HTTPS traffic to YouTube or Microsoft. Nothing more.

This app is the result of vibe-coding by someone with a network background, not a programmer. Not a single line of code was written by hand — but I know how networks work. All code was created in pair with AI, all architectural decisions are mine. Fully open source. If you understand networks and privacy — welcome.

[Русская версия](README.ru.md)

---

## Philosophy and Name

**Scrutator** (Latin) — *one who inspects, examines, scrutinizes*.
**Vanus** (Latin) — *empty, futile, useless*.

The name is a verdict on Deep Packet Inspection:
any inspector examining traffic through this tunnel — *labors in vain*.

Traffic appears as a normal TLS connection to a legitimate domain (Microsoft, YouTube, Kinopoisk). Inside — a matryoshka: AmneziaWG → Xray VLESS+Reality → Internet. Each layer adds plausibility. From the outside — nothing suspicious.

---

## From the Author

WireGuard and AmneziaWG are my working tools, not a hobby. I use them to build communication channels between people and servers located far apart geographically. When someone in another city or country needs reliable, fast access to infrastructure — this is exactly the solution that works.

Beyond networking, I work with servers and server operating systems, and have built things from scratch more than once: from bare metal to running services. That gives an understanding of the whole task, not just its separate parts.

But most importantly — I could not do any of this without the tools that the community built over years and gave away openly. WireGuard, AmneziaWG, xray, tun2socks — each of them represents years of someone else's work that I use every day. That is not something to take for granted. I know it. I remember it.

And separately — Linux. I work with it every day, on every server, in every project. It is an operating system that literally changed the world — it sits behind the internet, behind clouds, behind smartphones, behind all modern infrastructure. It was built by people who simply wanted to make something good and opened it to everyone. Every time I bring up a server — Linux is underneath. It becomes so familiar that it is easy to forget how remarkable that is.

Vanus Scrutator is my attempt to bring all of this together into one convenient whole and give it back to those who need it.

---

## Architecture ("Matryoshka")

```
Browser / application
        ↓
[vanus-tun]  WinTun #2 — TUN interface (tun2socks)
        ↓
  SOCKS5 :1080
        ↓
[Xray VLESS+Reality]  — traffic looks like TLS to microsoft.com/youtube.com
        ↓
  UDP — AmneziaWG (junk obfuscation)
        ↓
[vanus]  WinTun #1 — WireGuard interface (amneziawg.exe)
        ↓
Physical network → Ubuntu VPS
        ├── Xray Reality server  (Docker, teddysun/xray)
        └── AmneziaWG endpoint → Internet
```

**Two WinTun instances** live in separate directories (`awg\wintun.dll` and `tun\wintun.dll`) and do not conflict.

---

## Features

| Feature | Description |
|---|---|
| **Deploy** | Automated AWG + Xray deployment to a clean Ubuntu VPS over SSH |
| **Connect / Disconnect** | Bring the full tunnel up or down with one button |
| **HotSwap** | Rotate Xray masquerade domain without dropping the connection (round-robin) |
| **RegenerateKeys** | New AWG + Xray keys without redeployment |
| **AutoMTU** | MTU auto-detection via binary search (ping 576–1500, −80 overhead) |
| **Multi-user** | Add/remove tunnel users, export their profile as `.vans` |
| **Export / Import** | Profile encrypted to `.vans` file (AES-256-GCM + PBKDF2 100k iterations) |
| **SysTray** | Minimize to tray, Windows autostart, auto-connect |
| **DNS leak protection** | DNS on all physical adapters is blocked (127.0.0.1) — leaks are impossible |
| **VerifyServer** | Check VPS service status |
| **dnsmasq** | DNS through AWG tunnel — queries route through VPS, installed automatically on deploy |
| **Fail2ban** | SSH brute-force protection on VPS — automatic on deploy (maxretry=5, ban 1 hour) |

---

## Requirements

### Client (Windows)
- Windows 10/11, **Administrator rights** (required)
- The following must be placed next to the `.exe`:

```
VanusScrutator.exe
awg\
    amneziawg.exe
    wintun.dll
tun\
    tun2socks.exe
    wintun.dll
xray\
    xray.exe
```

### Server
- Ubuntu **22.04** or **24.04**
- SSH access (root, password authentication)
- An open UDP port (the app picks a random port in the 40000–65000 range)
- Docker is not required — deployment installs everything automatically

---

## Quick Start

### 1. Download and Unblock

After downloading, Windows blocks `.exe` files via Zone.Identifier.
Right-click → **Properties** → **Unblock** → OK.
Or in PowerShell:
```powershell
Unblock-File .\VanusScrutator.exe
```

### 2. Configure Profile

**Settings** tab:
- `VPS Host` — your server IP
- `SSH Port` — usually 22
- `User` — root
- `SSH Password` — server password

All other parameters (AWG, Xray, MTU) come with sensible defaults.

### 3. Deploy the Server

**Deploy** tab → click **Deploy**.
The process takes 3–7 minutes. The log will show all stages:
- AWG + Xray Reality key generation
- Docker and AmneziaWG installation
- UFW configuration
- dnsmasq installation (DNS through tunnel)
- fail2ban installation (SSH brute-force protection)
- Service verification

The profile is saved automatically after a successful deploy.

### 4. Connect

**Connection** tab → **Connect**.
Status: `✓ Connected`. Traffic routes through the VPS.

---

## DNS Leak Protection

On connect, the application automatically:
1. Sets `8.8.8.8` on the `vanus-tun` interface (queries go through Xray → VPS)
2. Sets `10.8.0.1` on the `vanus` interface (dnsmasq on the server)
3. Blocks DNS on **all physical adapters** (Wi-Fi, Ethernet) → `127.0.0.1`

On disconnect, DNS on physical adapters is automatically restored via DHCP.

Verify: [dnsleaktest.com](https://dnsleaktest.com) — only VPS provider DNS servers should appear.

---

## Multi-User

The **Users** tab allows adding additional users to an already deployed server:
- Each user gets their own AWG keys and a unique IP in the subnet (10.8.0.3, .4, ...)
- Export profile → **Export** button → `.vans` file → send to the user
- The user imports `.vans` into their own application and connects

---

## Profile Encryption

**Security** tab → set a master password.
The `vanus_profiles.json` file will be encrypted with AES-256-GCM.
On next launch — password prompt before profiles load.

`.vans` export files are always encrypted regardless of the master password.

---

## HotSwap — Masquerade Domain Rotation

Xray Reality requires a "legitimate" TLS domain for masquerading.
**HotSwap** automatically rotates the domain on a schedule (default every 30 minutes) from the list in the profile, without dropping the tunnel.

Enable: **Settings** tab → **HotSwap** → set interval.

---

## Building from Source

### Requirements
- Go 1.21+
- TDM-GCC or MinGW-w64 (CGO)

```bash
# Production (no console window, stripped)
go build -ldflags="-s -w -H windowsgui" -o VanusScrutator.exe ./cmd

# With window/taskbar icon
go install fyne.io/fyne/v2/cmd/fyne@latest
fyne package --os windows --icon cmd/Icon.png --name "Vanus Scrutator" --src cmd
```

> After building — **unblock the executable** (Zone.Identifier).

---

## Acknowledgements

This project would not exist without open code that people around the world built over years. I am not a programmer — I am a systems engineer who learned an enormous amount thanks to open source. Every tool in this stack represents someone's work, sleepless nights, and a desire to make the internet a little more free. I am deeply grateful to all of them.

**[AmneziaWG / Amnezia Team](https://github.com/amnezia-vpn/amneziawg-go)**
The heart of the project. You created not just a WireGuard fork — you created a tool that actually works where ordinary WireGuard gets blocked. Header obfuscation, open source, active community — exactly what people in countries with internet censorship need. Thank you for your work and openness.

**[XTLS / Xray-core](https://github.com/XTLS/Xray-core)**
Without xray Reality this architecture would be impossible. VLESS+Reality is an elegant solution to the proxy detection problem: your server responds like a real TLS site because it is backed by a real certificate of a real site. The XTLS team pushes the boundaries of what is possible in censorship circumvention.

**[tun2socks / xjasonlyu](https://github.com/xjasonlyu/tun2socks)**
The quiet hero of this stack. tun2socks turns any SOCKS5 proxy into a virtual network interface, intercepting all OS IP traffic. Without it, integrating xray with Windows system routes would be an order of magnitude more complex.

**[WireGuard / Jason Donenfeld](https://github.com/WireGuard/wireguard-go)**
The foundation of everything. WireGuard changed what a VPN protocol should look like: minimal, fast, auditable. AmneziaWG stands on the shoulders of this giant.

**[WinTun / WireGuard](https://www.wintun.net)**
The virtual network interface driver for Windows. Fast, stable, open. Used twice — for AWG and for tun2socks.

**[Fyne](https://github.com/fyne-io/fyne)**
Go GUI framework. Made it possible to build a native Windows application without knowing C++ or wrestling with WinForms. Cross-platform, actively developed.

**[Linux / Linus Torvalds and the entire kernel community](https://kernel.org)**
Every server in this stack runs Linux. An operating system that literally changed the world — it sits behind the internet, clouds, smartphones, embedded systems — behind all modern infrastructure. Started by one person in 1991 as a personal project, it grew into the most influential open source project in history. I work with Linux every day — and every day it is a reminder that open code can change the world.

**[teddysun/xray Docker image](https://hub.docker.com/r/teddysun/xray)**
Ready-to-use xray Docker image for the server. Simple deployment and updates via `docker pull`.

---

## Manifesto

*«Scrutator frustra laborat»*
The inspector labors in vain.

I believe that access to open information is a right, not a privilege. The technologies used here were created by people who thought the same way. This project is my gratitude to them and my attempt to make their work more accessible.

I am a systems engineer, not a programmer. But I know how networks work, and I know what I want to get. AI helped me turn that understanding into code. I am fully opening the source — fork it, test it, improve it. If privacy matters to you and you understand what is happening under the hood — welcome.

Together we will make inspection futile.

---

## License

Released under the **[MIT License](LICENSE)** — take it, use it, modify it, share it.

This project is built on the shoulders of the open source community: AmneziaWG, Xray-core, tun2socks, WireGuard, Fyne, and dozens of other open projects. Closing off something that grew from open code would be dishonest.

All dependencies (AmneziaWG, xray, tun2socks, WireGuard, Fyne) have their own licenses — see the respective repositories.

Use responsibly. Comply with the laws of your country.

---

<p align="center">
<em>«Scrutator frustra laborat»</em><br>
The inspector labors in vain.
</p>
