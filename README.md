# pvelint

[![tests](https://github.com/subnetsmith/pvelint/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/pvelint/actions/workflows/ci.yml)

Reads the Proxmox VE config in `/etc/pve` and lists firewall rules that do nothing and containers or VMs that are too open.

```
$ pvelint examples/risky
HIGH    firewall/200.fw                    1 rule(s) here do nothing: this guest's firewall is off, it needs 'enable: 1' under [OPTIONS]
HIGH    firewall/200.fw:2                  Proxmox ignores this 'enable' line and uses the default: write 'name: value' with nothing after it, not even a # comment
HIGH    firewall/cluster.fw                the datacenter firewall is off, which cancels the firewall of guest 101 and 1 datacenter rule(s) (it needs 'enable: 1' under [OPTIONS]); allow your own access to ports 8006 and 22 before you turn it on
HIGH    nodes/pve1/lxc/101.conf:4          privileged container with nesting=1: root inside is root on the host and can see the host's /proc and /sys
HIGH    nodes/pve1/lxc/101.conf:7          shares the host's /etc with the container, which may then change it; share a folder made for this instead
HIGH    nodes/pve1/lxc/101.conf:9          net0 has no firewall=1, so this guest's firewall rules skip it
HIGH    nodes/pve1/lxc/101.conf:12         AppArmor is off for this container, which removes a main wall between it and the host
HIGH    nodes/pve1/lxc/101.conf:13         container may open every device on the host, disks included; allow only the one it needs
HIGH    nodes/pve1/qemu-server/200.conf:1  VNC screen is open to the network with no password: anyone who connects gets the keyboard and mouse; use 127.0.0.1 and an SSH tunnel
3 guest(s) checked, 9 finding(s): 9 high, 0 medium, 0 low
```

## Install

```
cargo install --git https://github.com/subnetsmith/pvelint
```

No Rust? Download a ready-to-run program for Linux, Windows or macOS from [Releases](https://github.com/subnetsmith/pvelint/releases/latest).

## Use

On a Proxmox host, as root. It reads `/etc/pve` by default and changes nothing:

```
pvelint
```

On a copy of the folder, so nothing needs installing on the host. This one is set up well:

```
$ pvelint examples/good
2 guest(s) checked, 0 finding(s): 0 high, 0 medium, 0 low
```

If you point it at the wrong folder it stops, so an empty result never looks like a clean one:

```
$ pvelint examples
pvelint: examples: no nodes/ folder here; point me at /etc/pve or a copy of it
```

`--min medium` or `--min high` hides the smaller findings. Exit code is 0 when nothing is found, 1 when something is, 2 on an error, so it fits in a script or cron job.

## Why it's useful

A guest's firewall rules in Proxmox only work when three separate switches are on: the datacenter, the guest, and each network card. The web UI lets you write rules with any of them off, and the rules then do nothing. This tool checks all three at once. It also finds container settings copied from old forum posts that remove the wall between the container and the host.

## How it works

- **Firewall switches:** reads `enable` in `cluster.fw`, `enable` in each guest's `.fw` file, and `firewall=1` on each `net` line, and reports rules that a switch cancels.
- **Ignored lines:** Proxmox only accepts `name: value`. `enable: 1 # on` is thrown away with a log message and the firewall stays off, so malformed lines are reported.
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
