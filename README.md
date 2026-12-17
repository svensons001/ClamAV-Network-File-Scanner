# ClamAV Network File Scanner

A small Docker Compose application for manually scanning explicitly configured local file shares and, optionally, selected remote Linux host files with ClamAV. Despite the repository name, this scans **files**, not network packets or network traffic.

## Features

- Manual scans from a small HTTP web interface protected with HTTP Basic Authentication.
- Read-only local directory mounts; symlinks are not followed.
- Optional remote host scanning through a restricted SSH forced-command helper.
- ClamAV signature database persisted in a named Docker volume.
- No automatic deletion, modification, quarantine, or scheduled scans.
- Files larger than 2 GiB are skipped by default.

## Requirements

- Docker Engine and the Docker Compose plugin.
- Two host directories to scan, mounted read-only. Configure each to a valid directory; if you need only one source, point the other at a harmless empty directory.
- For optional remote scanning: SSH access to the hosts using dedicated keys and the provided helper.

## Quick start

1. Clone this repository and create local configuration:

   ```sh
   cp .env.example .env
   ```

2. Edit `.env`. Set a unique Basic Auth username and a strong password, plus absolute paths to the two directories that should be scanned. Keep `SCANNER_BIND_ADDRESS=127.0.0.1` unless you have deliberately configured safe LAN access.

3. Start the stack:

   ```sh
   docker compose up -d --build
   docker compose ps
   ```

4. Open `http://127.0.0.1:8089` and authenticate with the values configured in `.env`. The first start may take time while ClamAV downloads signatures.

5. Start scans manually from the interface. Review skipped-file and error counts; a scan with skipped files or errors is not a complete clean bill of health.

To stop the stack, run `docker compose down`. This preserves the signature database volume. To remove that volume as well, use `docker compose down -v`.

## Optional remote Linux host scanning

Remote targets are disabled unless `PVE_A_HOST` or `PVE_B_HOST` is set. The included `remote/clamav-scan-bridge.py` helper enumerates and streams regular files only from the host root filesystem. It excludes other mounts and common virtual/system paths, plus `/var/lib/lxc` and `/var/lib/vz`. This is not a general-purpose remote shell.

Set up each remote host deliberately:

1. Install the helper at a root-owned path on that host.
2. Add a dedicated public key to the scanner account's `authorized_keys` with a forced command invoking that helper, and disable PTY, forwarding, and other SSH features. Use the supported SSH `restrict` option where available.
3. Put the matching private key in local `ssh/pve-a` and/or `ssh/pve-b`, and set permissions so only the scanner operator can read it.
4. Put the host key in `ssh/known_hosts`; strict host-key checking is enabled.
5. Configure the matching host and user values in `.env`, then recreate the web container.

Do not reuse an unrestricted administrator key. The helper reads host files and streams their content for scanning; review its scope and your authorization before enabling it. SSH keys and known-host data are intentionally ignored by Git and Docker build context.

## Configuration and security

- `.env`, `ssh/`, logs, scan results, and signature data are excluded from version control/build context. Never commit real credentials or keys.
- Local source directories are mounted read-only. Do not mount the host root or an entire filesystem unless you have reviewed the consequences.
- The web service uses Basic Authentication over plain HTTP. Keep the default loopback bind for local use. For LAN access, restrict it with firewall/VPN controls and put TLS termination in front of it; do not expose it directly to the public internet.
- ClamAV is reachable only on the Docker network; its daemon port is not published on the host.
- The web container is read-only except for a temporary filesystem used by SSH client state.
- ClamAV detections are results for the scanned file stream. This application does not remove or quarantine files.
- This is not endpoint protection or a network intrusion detection system.

## License and third-party components

The original project files in this repository are licensed under the PolyForm Noncommercial License 1.0.0; see [LICENSE](LICENSE). ClamAV, Docker images, Python, and other third-party components remain under their respective licenses. This repository does not relicense those components.

## Project

Part of [Clowy's ToolBox](https://github.com/svensons001/Clowys_ToolBox), a collection of reusable tools and deployments.
