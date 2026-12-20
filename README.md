# pvelint

[![tests](https://github.com/subnetsmith/pvelint/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/pvelint/actions/workflows/ci.yml)

Reads the Proxmox VE config in `/etc/pve` and lists firewall rules that do nothing and containers or VMs that are too open.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/demo-dark.svg">
  <img alt="Terminal: pvelint examples/risky, with its real output on the included sample: guest firewall rules that do nothing, a datacenter firewall that is off, a privileged container sharing /etc, and an open VNC screen, each with the line to write instead" src="docs/demo-light.svg">
</picture>

Every finding ends with the fix: the line to write instead, or the command to run.

## Install

```
cargo install --git https://github.com/subnetsmith/pvelint
```

No Rust? Download a ready-to-run program for Linux, Windows or macOS from [Releases](https://github.com/subnetsmith/pvelint/releases/latest).

## Use

On a Proxmox host, as root. With no folder given it reads `/etc/pve`, or the current folder if that holds a copy. It changes nothing:

```
pvelint
```

On a copy of the folder, so nothing needs installing on the host. Leave out `priv/` and the `*.key` files: they hold private keys, and pvelint does not need them.

```
rsync -a --exclude priv --exclude '*.key' root@pve1:/etc/pve/ pve-copy/
pvelint pve-copy
```

This sample is set up well:

```
$ pvelint examples/good
read examples/good: 2 guest config(s), 2 firewall file(s)

2 guest(s) checked, 0 finding(s): 0 high, 0 medium, 0 low
```

If you point it at the wrong folder it stops, so an empty result never looks like a clean one:

```
$ pvelint examples
pvelint: examples: no nodes/ folder here; point me at /etc/pve or a copy of it
```

For scripts, `--json` prints every file it read and every finding with its fix (shortened here):

```
$ pvelint --json --min high examples/risky
{"dir":"examples/risky","files":["firewall/101.fw",...],"findings":[{"severity":"high","path":"firewall/200.fw","line":0,"message":"1 rule(s) here do nothing: this guest's firewall is off","fix":"write 'enable: 1' under [OPTIONS] in this file (web UI: the guest's Firewall > Options > Firewall: Yes)"},...]}
```

`--min medium` or `--min high` hides the smaller findings. Exit code is 0 when nothing is found, 1 when something is, 2 on an error, so it fits in a script or cron job. Colour is used only on a terminal, and never when `NO_COLOR` is set.

## Why it's useful

A guest's firewall rules in Proxmox only work when three separate switches are on: the datacenter, the guest, and each network card. The web UI lets you write rules with any of them off, and the rules then do nothing. This tool checks all three at once. It also finds container settings copied from old forum posts that remove the wall between the container and the host.

## How it works

- **Firewall switches:** reads `enable` in `cluster.fw`, `enable` in each guest's `.fw` file, and `firewall=1` on each `net` line, and reports rules that a switch cancels.
- **Ignored lines:** Proxmox only accepts `name: value`. `enable: 1 # on` is thrown away with a log message and the firewall stays off, so malformed lines are reported. In a guest or host file `enable` must be 0 or 1; only `cluster.fw` takes a bigger number (a timestamp for a 60-second test).
- **Turning it on:** when the datacenter firewall goes on, Proxmox keeps the web UI (8006) and SSH (22) open to the host's own network. The fix says so, and tells you to add a VPN or other network to the `management` IP set first.
- **Containers:** one without `unprivileged: 1` (or its own ID map) is privileged, which means root inside is root on the host. The same risky setting is HIGH there and MEDIUM in an unprivileged one.
- **Shared folders:** cleans up the path first (`/srv/../etc` is `/etc`), then compares it with system folders and the Docker socket. Normal shares and devices like `/dev/dri` stay quiet.
- **VMs:** looks for `args: -vnc 0.0.0.0:77`, which opens the VM's screen to the network, with no password unless you add one.

## Limits

- It reads files, not the running firewall. `pve-firewall status` shows what is live.
- It checks that rules can work, not that they are good rules. It does not read what each rule allows.
- Snapshots and pending changes are skipped. Only the current settings count.
- It does not check users, API tokens, storage, SDN (VNet) rules or updates.
- It follows the Proxmox VE 9 docs and source. It has been tested on sample files, not on a live cluster.

Only use on systems you own or have permission to check.

## License

MIT
