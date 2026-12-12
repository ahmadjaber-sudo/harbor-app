# Harbor

**A personal security monitor for Windows, built for people who aren't cybersecurity professionals.**

Harbor watches your PC and your home Wi-Fi in the background and tells you, in plain
language, whether anything is wrong right now — a virus, a suspicious program, someone
scanning your network, or a basic setting (like the firewall) being off. When it finds
something, it explains what happened and offers a one-click fix. No terminal, no security
jargon, no configuration required to get started.

## What it checks

**On this PC, every ~3 seconds:**
- Active threats reported by Windows Defender
- Suspicious running programs (unsigned executables launched from Temp/Downloads, or
  processes running hidden/encoded commands)
- Outbound connections to known attack-tool ports, or from a flagged process
- Inbound connections on remote-access ports (RDP, SMB, SSH, Telnet) from outside your LAN

**On this PC, every ~20 seconds:**
- Whether the Windows Firewall or Windows Defender real-time protection is off
- Whether your router's identity has changed, or another device is impersonating your
  router (ARP spoofing)
- Whether your DNS servers changed unexpectedly
- Whether you're on an open/unsecured public Wi-Fi network

**On your Wi-Fi, every ~3 seconds (optional, needs a one-time Windows permission):**
- Port scans against this PC (e.g. `nmap`), detected via the Windows Firewall's
  dropped-connection log
- Repeated failed login attempts against this PC (brute-force attacks), detected via the
  Windows Security event log

**Every ~15 minutes:**
- Pending Windows updates
- Weak Wi-Fi encryption (WEP/open)
- New, unrecognized devices joining your home network

## How it responds

Every finding comes with a plain-language explanation and, where possible, a one-click
fix button:
- Clean an active virus with Windows Defender
- Stop a suspicious process
- Block a malicious IP address (inbound, outbound, or both) with a Windows Firewall rule
- Turn the firewall or real-time protection back on
- Open Windows Update
- Disconnect from a compromised Wi-Fi network
- Mark a new device as trusted, block it from this PC, or open your router's admin page

Fixes that change a Windows setting always show the real Windows permission (UAC) prompt
first — Harbor never silently elevates itself.

## Design goals

- **Local-first.** All detection runs on your own PC. The only thing that ever leaves it
  is an optional, short alert sentence sent to your phone (see below) — no telemetry, no
  cloud account, no data collection.
- **No background admin rights.** Harbor runs as a normal user process. It only asks for
  elevation at the moment a specific fix needs it, and for one one-time setup step that
  grants it read access to two Windows logs it needs for the scan/brute-force detection
  (see **Permissions** below).
- **Understandable by default.** Every alert is written for someone with no security
  background — what happened, why it matters, what the fix will do.

## Optional phone alerts

If you turn it on, Harbor can send a short alert (just the headline, nothing else) to your
phone when you're away from your PC, using the free, open [ntfy.sh](https://ntfy.sh)
service. You get a private, randomly generated topic name to subscribe to in the ntfy app;
nothing is linked to your identity.

## Permissions this app asks for, and why

| Permission | When | Why |
|---|---|---|
| Windows Firewall rule changes | When you click a block/fix button | To block a malicious IP or re-enable the firewall |
| Turn on firewall drop-logging + Windows logon auditing, and grant your account read access to those two logs | Once, if you enable "Detect scans and break-in attempts" | Needed to see port-scan and brute-force attempts at all — both logs are admin-only by default |
| Run in the background / start with Windows | If you enable it in Settings | So Harbor keeps watching even with its window closed |

## Status

This is an early, actively-developed personal project, not a finished commercial product.
It's a useful layer of visibility and quick response, not a replacement for antivirus
software or a full intrusion detection system. Known gaps: it can't detect Wi-Fi
deauthentication/jamming attacks or ping sweeps (`nmap -sn`), since Windows doesn't expose
that traffic without special drivers, and it has no phishing protection yet.

## Getting the installer

Go to **Actions → Build Harbor installer → Run workflow**. After it finishes (around
15 minutes), download the installer from the run's **Artifacts** section. It installs
without admin rights.

## Building it yourself

Requires Rust and the Tauri CLI (`cargo install tauri-cli --version "^2"`). From the
project folder:
```
cargo tauri dev     # run it locally
cargo tauri build   # produce the installer
```

## Built with

[Tauri](https://tauri.app) (Rust + a native WebView) for a small, fast, native app
without bundling a full browser engine, PowerShell for the actual Windows-level checks,
and a plain HTML/CSS/JS front end.
