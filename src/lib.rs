//! pvelint: read the config files Proxmox VE keeps in /etc/pve and report
//! firewall settings that do nothing and guests that can reach the host.
//!
//! The library takes file contents, not paths, so every check can be unit
//! tested without a Proxmox box. main.rs does the reading and printing.

use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
}

use Severity::{High, Low, Medium};

impl Severity {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "low" => Some(Low),
            "medium" => Some(Medium),
            "high" => Some(High),
            _ => None,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        // pad, not write_str, so `{:<7}` in main.rs lines the columns up.
        f.pad(match self {
            Low => "LOW",
            Medium => "MEDIUM",
            High => "HIGH",
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    /// Path under /etc/pve.
    pub path: String,
    /// 1-based; 0 means no single line is to blame.
    pub line: usize,
    pub message: String,
    /// What to write or run instead.
    pub fix: String,
}

impl Finding {
    pub fn place(&self) -> String {
        if self.line == 0 { self.path.clone() } else { format!("{}:{}", self.path, self.line) }
    }
}

/// Relative path ("nodes/pve1/lxc/101.conf") to file contents.
pub type Files = BTreeMap<String, String>;

const CLUSTER_FW: &str = "firewall/cluster.fw";

pub fn audit(files: &Files) -> Vec<Finding> {
    let mut out = Vec::new();
    let cluster = Firewall::parse(files.get(CLUSTER_FW).map_or("", String::as_str), true);
    cluster.report_ignored(CLUSTER_FW, &mut out);

    // Guests whose firewall is switched on, to say who a dead master switch affects.
    let mut guarded: Vec<&str> = Vec::new();
    for (path, text) in files {
        let parts: Vec<&str> = path.split('/').collect();
        match parts[..] {
            ["nodes", node, "host.fw"] => check_host_fw(path, node, text, cluster.on(), &mut out),
            ["nodes", _, kind @ ("lxc" | "qemu-server"), file] => {
                let Some(id) = file.strip_suffix(".conf") else { continue };
                let conf = guest_config(text);
                if kind == "lxc" {
                    check_container(path, &conf, &mut out);
                } else {
                    check_vm(path, &conf, &mut out);
                }
                let fw_path = format!("firewall/{id}.fw");
                if let Some(fw_text) = files.get(&fw_path) {
                    let fw = Firewall::parse(fw_text, false);
                    if fw.on() {
                        guarded.push(id);
                    }
                    check_guest_fw(&fw_path, &fw, path, &conf, &mut out);
                }
            }
            _ => {}
        }
    }
    check_master_switch(&cluster, &guarded, &mut out);
    out.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| (&a.path, a.line).cmp(&(&b.path, b.line))));
    out
}

fn add(out: &mut Vec<Finding>, severity: Severity, path: &str, line: usize, message: impl Into<String>, fix: impl Into<String>) {
    out.push(Finding { severity, path: path.to_string(), line, message: message.into(), fix: fix.into() });
}

// ---------------------------------------------------------------- firewall

/// The parts of a .fw file the checks need.
#[derive(Default)]
struct Firewall {
    /// Valid options only: lower-case name -> (value, line). The last one wins.
    options: BTreeMap<String, (String, usize)>,
    /// Option lines Proxmox throws away because they are malformed:
    /// (line, name, the value as the writer probably meant it).
    ignored: Vec<(usize, String, String)>,
    /// Rules that are not switched off with a leading '|'.
    rules: usize,
}

impl Firewall {
    /// `cluster` is true for cluster.fw, the only file where 'enable' may be more than 1.
    fn parse(text: &str, cluster: bool) -> Self {
        let mut fw = Firewall::default();
        let mut section = String::new();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') {
                section = line.to_ascii_lowercase();
            } else if section == "[rules]" {
                fw.rules += usize::from(!line.starts_with('|'));
            } else if section == "[options]" {
                // Proxmox needs exactly `name: value`. It logs anything else
                // and carries on with the default, so `enable: 1 # on` is off.
                let name_len = line.find(|c: char| !c.is_ascii_alphanumeric() && c != '_');
                let (name, rest) = line.split_at(name_len.unwrap_or(line.len()));
                let name = name.to_ascii_lowercase();
                let value = rest.strip_prefix(':').map(str::trim);
                match value {
                    Some(v) if valid_option(&name, v, cluster) => {
                        fw.options.insert(name, (v.to_string(), i + 1));
                    }
                    // Only report options this tool knows, so a new Proxmox
                    // version with new options does not cause false alarms.
                    _ if KNOWN.contains(&name.as_str()) => fw.ignored.push((i + 1, name, cleaned(rest))),
                    _ => {}
                }
            }
        }
        fw
    }

    fn get(&self, name: &str) -> Option<(&str, usize)> {
        self.options.get(name).map(|(v, line)| (v.as_str(), *line))
    }

    /// Only 1 is a lasting "on". In cluster.fw a bigger number is a timestamp
    /// that keeps the firewall on for 60 seconds as a test.
    fn on(&self) -> bool {
        self.get("enable").is_some_and(|(v, _)| v.parse() == Ok(1u64))
    }

    fn report_ignored(&self, path: &str, out: &mut Vec<Finding>) {
        for (line, name, value) in &self.ignored {
            let fix = match (name.as_str(), value.as_str()) {
                ("enable" | "macfilter" | "ipfilter", v) if v != "0" && v != "1" => format!("write '{name}: 1' (on) or '{name}: 0' (off), nothing else on the line"),
                (_, "") => format!("write '{name}: <value>' with nothing else on the line"),
                (_, v) => format!("write '{name}: {v}' with nothing else on the line"),
            };
            add(out, High, path, *line, format!("Proxmox ignores this '{name}' line and uses the default, so the setting is not what it says"), fix);
        }
    }
}

const KNOWN: [&str; 5] = ["enable", "policy_in", "policy_out", "macfilter", "ipfilter"];

/// What the writer of a malformed option line probably meant: the value
/// without a separator mix-up or a trailing comment ("= 1 # on" -> "1").
fn cleaned(rest: &str) -> String {
    let rest = rest.split('#').next().unwrap_or("");
    rest.trim_start_matches(|c: char| c == ':' || c == '=' || c.is_whitespace()).trim().to_string()
}

fn valid_option(name: &str, value: &str, cluster: bool) -> bool {
    match name {
        // cluster.fw allows any number (above 1 is a 60-second test timestamp);
        // guests and hosts refuse anything but 0 or 1.
        "enable" if cluster => !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()),
        "enable" | "macfilter" | "ipfilter" => value == "0" || value == "1",
        "policy_in" | "policy_out" => {
            ["ACCEPT", "DROP", "REJECT"].iter().any(|p| p.eq_ignore_ascii_case(value))
        }
        _ => true,
    }
}

fn check_master_switch(cluster: &Firewall, guarded: &[&str], out: &mut Vec<Finding>) {
    if cluster.on() {
        if let Some((v, line)) = cluster.get("policy_in") {
            if v.eq_ignore_ascii_case("ACCEPT") {
                add(out, Medium, CLUSTER_FW, line, "policy_in is ACCEPT: every port on the Proxmox hosts is open unless a rule blocks it", "write 'policy_in: DROP' and add an IN ACCEPT rule for each port you use");
            }
        }
        return;
    }
    let enable = cluster.get("enable");
    let line = enable.map_or(0, |(_, line)| line);
    let why = match enable {
        Some((v, _)) if v.parse() != Ok(0u64) => "'enable' is a timestamp, which only lasts 60 seconds",
        _ => "no 'enable: 1' under [OPTIONS]",
    };
    let mut wasted = Vec::new();
    if !guarded.is_empty() {
        wasted.push(format!("the firewall of guest {}", guarded.join(", ")));
    }
    if cluster.rules > 0 {
        wasted.push(format!("{} datacenter rule(s)", cluster.rules));
    }
    if wasted.is_empty() {
        add(out, Low, CLUSTER_FW, line, format!("the datacenter firewall is off, so Proxmox filters nothing ({why}); fine if another firewall does the job"), TURN_ON);
    } else {
        add(out, High, CLUSTER_FW, line, format!("the datacenter firewall is off, which cancels {} ({why})", wasted.join(" and ")), TURN_ON);
    }
}

/// Proxmox keeps ports 8006 and 22 open from the host's own network when the
/// firewall goes on ("management" IP set), so only other networks need a rule.
const TURN_ON: &str = "write 'enable: 1' under [OPTIONS] in /etc/pve/firewall/cluster.fw; SSH and port 8006 stay open to the host's own network, so add any VPN range to the 'management' IP set first";

fn check_host_fw(path: &str, node: &str, text: &str, cluster_on: bool, out: &mut Vec<Finding>) {
    let fw = Firewall::parse(text, false);
    fw.report_ignored(path, out);
    if let (true, Some(("0", line))) = (cluster_on, fw.get("enable")) {
        add(out, Medium, path, line, format!("the firewall is off for host {node} itself: its web UI, SSH and other ports are unfiltered"), "delete the 'enable: 0' line; the host firewall is on by default");
    }
}

fn check_guest_fw(path: &str, fw: &Firewall, conf_path: &str, conf: &[Entry], out: &mut Vec<Finding>) {
    fw.report_ignored(path, out);
    if !fw.on() {
        if fw.rules > 0 {
            add(out, High, path, 0, format!("{} rule(s) here do nothing: this guest's firewall is off", fw.rules), "write 'enable: 1' under [OPTIONS] in this file (web UI: the guest's Firewall > Options > Firewall: Yes)");
        }
        return;
    }
    // The third switch: each network card has its own flag, and it is off unless set.
    for e in conf.iter().filter(|e| is_numbered(&e.key, "net")) {
        if !props(&e.value).any(|(k, v)| k == "firewall" && truthy(v)) {
            add(out, High, conf_path, e.line, format!("{} has no firewall=1, so this guest's firewall rules skip it", e.key), format!("add ',firewall=1' to the {} line (web UI: Network > Edit > Firewall)", e.key));
        }
    }
    if let Some((v, line)) = fw.get("policy_in") {
        if v.eq_ignore_ascii_case("ACCEPT") {
            add(out, Medium, path, line, "policy_in is ACCEPT: every port is open unless a rule blocks it", "write 'policy_in: DROP' and add an IN ACCEPT rule for each port this guest serves");
        }
    }
    if let Some(("0", line)) = fw.get("macfilter") {
        add(out, Medium, path, line, "macfilter is off: this guest can send traffic with another machine's MAC address", "delete the 'macfilter: 0' line; it is on by default");
    }
}

// ------------------------------------------------------------------ guests

struct Entry {
    key: String,
    value: String,
    line: usize,
}

/// `key: value` lines of the running config. Snapshots and pending changes
/// follow in [sections] and repeat the same keys, so reading stops there.
fn guest_config(text: &str) -> Vec<Entry> {
    let mut entries = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.starts_with('[') {
            break;
        }
        if line.starts_with('#') {
            continue;
        }
        // Raw LXC settings may use `lxc.key = value` as well.
        let sep = if line.starts_with("lxc.") { &[':', '='][..] } else { &[':'][..] };
        if let Some((key, value)) = line.split_once(sep) {
            entries.push(Entry { key: key.trim().into(), value: value.trim().into(), line: i + 1 });
        }
    }
    entries
}

/// Split `virtio=...,bridge=vmbr0,firewall=1`. A part without '=' gets an empty key.
fn props(value: &str) -> impl Iterator<Item = (&str, &str)> {
    value.split(',').map(|p| p.trim().split_once('=').unwrap_or(("", p.trim())))
}

/// The words Proxmox accepts as a true boolean.
fn truthy(v: &str) -> bool {
    ["1", "on", "yes", "true"].iter().any(|t| t.eq_ignore_ascii_case(v))
}

/// "net0" is numbered "net"; "netfoo" and "net" are not.
fn is_numbered(key: &str, prefix: &str) -> bool {
    key.strip_prefix(prefix).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Proxmox cannot switch a container in place; a restore can.
const REMAKE: &str = "back it up (vzdump), then make it again unprivileged: pct restore <new id> <backup file> --unprivileged 1";

fn check_container(path: &str, conf: &[Entry], out: &mut Vec<Finding>) {
    let find = |key: &str| conf.iter().rfind(|e| e.key == key); // the last one wins
    // Proxmox treats a hand-written ID map as unprivileged too.
    let privileged = !find("unprivileged").is_some_and(|e| truthy(&e.value)) && find("lxc.idmap").is_none();
    // Root in a privileged container is root on the host, so the same slip costs more there.
    let level = if privileged { High } else { Medium };

    if privileged {
        let nesting = find("features").filter(|e| props(&e.value).any(|(k, v)| k == "nesting" && truthy(v)));
        if let Some(e) = nesting {
            add(out, High, path, e.line, "privileged container with nesting=1: root inside is root on the host and can see the host's /proc and /sys", REMAKE);
        } else {
            add(out, Medium, path, 0, "privileged container (no 'unprivileged: 1'): root inside is root on the host if it breaks out", REMAKE);
        }
    }

    for e in conf {
        match e.key.as_str() {
            "lxc.apparmor.profile" if e.value == "unconfined" => {
                add(out, level, path, e.line, "AppArmor is off for this container, which removes a main wall between it and the host", "delete this line so Proxmox uses its own AppArmor profile");
            }
            // "a" means every device, the host's disks included.
            "lxc.cgroup.devices.allow" | "lxc.cgroup2.devices.allow"
                if e.value.split_whitespace().next() == Some("a") =>
            {
                add(out, level, path, e.line, "container may open every device on the host, disks included", "allow only the device it needs, e.g. 'c 226:128 rwm' for /dev/dri/renderD128 (ls -l /dev/... shows the numbers)");
            }
            "lxc.cap.drop" if e.value.is_empty() => {
                add(out, level, path, e.line, "empty lxc.cap.drop gives back the powers LXC takes away, such as loading kernel modules", "delete this line");
            }
            "lxc.idmap" => {
                // `u 0 0 65536`: container ID, host ID, how many.
                let f: Vec<&str> = e.value.split_whitespace().collect();
                if let [kind @ ("u" | "g"), _, "0", _] = f[..] {
                    let who = if kind == "u" { "user" } else { "group" };
                    add(out, High, path, e.line, format!("ID map includes the host's root {who} (host ID 0), which undoes the point of an unprivileged container"), format!("map to host IDs from 100000 up, e.g. 'lxc.idmap: {kind} 0 100000 65536'"));
                }
            }
            key => {
                let (source, read_only) = if key == "lxc.mount.entry" {
                    // Same order as fstab: source, target, type, options.
                    let f: Vec<&str> = e.value.split_whitespace().collect();
                    (f.first().copied(), f.get(3).is_some_and(|o| o.split(',').any(|o| o == "ro")))
                } else if is_numbered(key, "mp") {
                    (
                        props(&e.value).find(|(k, _)| k.is_empty() || *k == "volume").map(|(_, v)| v),
                        props(&e.value).any(|(k, v)| k == "ro" && truthy(v)),
                    )
                } else {
                    continue;
                };
                if let Some(dir) = source.and_then(sensitive_path) {
                    if dir.ends_with("docker.sock") {
                        // Read-only does not help: you can still connect to a socket.
                        add(out, level, path, e.line, format!("shares the host's Docker socket {dir}: whoever can use it can start a container that owns the host"), "remove this share and run Docker inside its own VM or container");
                    } else {
                        let (level, how) = if read_only { (Medium, "read") } else { (level, "change") };
                        add(out, level, path, e.line, format!("shares the host's {dir} with the container, which may then {how} it"), "make a folder for this (e.g. /srv/share) and share that instead");
                    }
                }
            }
        }
    }
}

/// The cleaned-up path if sharing it hands over the host. Device files such
/// as /dev/dri are normal to share and stay quiet.
fn sensitive_path(source: &str) -> Option<String> {
    if !source.starts_with('/') {
        return None; // a storage volume like local-lvm:vm-101-disk-1
    }
    // Clean up "//etc/", "/./etc" and "/srv/../etc" so spelling does not hide the target.
    let mut parts: Vec<&str> = Vec::new();
    for p in source.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(p),
        }
    }
    let bad = match parts[..] {
        ["etc", "localtime" | "timezone"] => false, // often shared, holds no secrets
        [] | ["var" | "usr" | "dev" | "run"] | ["var", "lib"] => true,
        ["etc" | "root" | "boot" | "proc" | "sys", ..] => true,
        [.., last] => last == "docker.sock",
    };
    bad.then(|| format!("/{}", parts.join("/")))
}

const VNC_FIX: &str = "use '-vnc 127.0.0.1:<n>' and an SSH tunnel, or the console in the Proxmox web UI";

fn check_vm(path: &str, conf: &[Entry], out: &mut Vec<Finding>) {
    for e in conf.iter().filter(|e| e.key == "args") {
        let mut words = e.value.split_whitespace();
        while let Some(w) = words.next() {
            if w != "-vnc" && w != "--vnc" {
                continue;
            }
            // `0.0.0.0:77,password=on`: address, display number, options.
            let Some(v) = words.next() else { break };
            let mut opts = v.split(',');
            let (host, _) = opts.next().and_then(|a| a.rsplit_once(':')).unwrap_or(("none", ""));
            // No address at all (`-vnc :77`) means every address.
            if v.starts_with("none") || v.starts_with("unix:") || ["127.0.0.1", "localhost", "[::1]"].contains(&host) {
                continue;
            }
            let password = opts.any(|o| o == "password" || o == "password=on" || o.starts_with("password-secret="));
            if password {
                add(out, Medium, path, e.line, "VNC screen is open to the network; its password is cut to 8 characters and the picture is not encrypted", VNC_FIX);
            } else {
                add(out, High, path, e.line, "VNC screen is open to the network with no password: anyone who connects gets the keyboard and mouse", VNC_FIX);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ON: &str = "[OPTIONS]\nenable: 1\n";
    const CT: &str = "nodes/pve1/lxc/101.conf";
    const VM: &str = "nodes/pve1/qemu-server/200.conf";

    /// Run the audit and keep "SEVERITY place" of each finding.
    fn run(files: &[(&str, &str)]) -> Vec<String> {
        let files = files.iter().map(|(p, t)| (p.to_string(), t.to_string())).collect();
        audit(&files).iter().map(|f| format!("{} {}", f.severity, f.place())).collect()
    }

    /// Findings for one container, with the datacenter firewall on to keep it quiet.
    fn container(conf: &str) -> Vec<String> {
        run(&[(CLUSTER_FW, ON), (CT, conf)])
    }

    #[test]
    fn master_switch() {
        let guest = [("firewall/101.fw", ON), (CT, "unprivileged: 1\nnet0: name=eth0,firewall=1")];
        let with = |cluster| run(&[guest[0], guest[1], (CLUSTER_FW, cluster)]);
        assert!(with(ON).is_empty());
        assert_eq!(run(&guest), ["HIGH firewall/cluster.fw"]); // no cluster.fw at all
        assert_eq!(with("[OPTIONS]\nenable: 0"), ["HIGH firewall/cluster.fw:2"]);
        assert_eq!(with("[OPTIONS]\nenable: 1700000000"), ["HIGH firewall/cluster.fw:2"]);
        assert_eq!(with("[RULES]\nenable: 1").len(), 1); // wrong section
        assert_eq!(with("[OPTIONS]\nenable: 1\npolicy_in: accept"), ["MEDIUM firewall/cluster.fw:3"]);
        // Nobody relies on it: worth a mention, not an alarm.
        assert_eq!(run(&[(CT, "unprivileged: 1")]), ["LOW firewall/cluster.fw"]);
    }

    #[test]
    fn malformed_options_are_ignored_like_proxmox_does() {
        for bad in ["enable: 1 # on", "enable=1", "enable : 1", "enable: yes", "enable 1", "enable"] {
            let fw = Firewall::parse(&format!("[OPTIONS]\n{bad}"), true);
            assert!(!fw.on(), "{bad}");
            assert_eq!(fw.ignored[0].0, 2, "{bad}");
        }
        for good in ["enable: 1", "enable:1", "  ENABLE:  1  "] {
            let fw = Firewall::parse(&format!("[options]\n{good}"), true);
            assert!(fw.on() && fw.ignored.is_empty(), "{good}");
        }
        let fw = Firewall::parse("[OPTIONS]\npolicy_out: DROP # strict\nsome_new_option: x y\n", false);
        assert_eq!(fw.ignored, [(2, "policy_out".to_string(), "DROP".to_string())]);
    }

    #[test]
    fn guest_enable_is_only_0_or_1() {
        // cluster.fw takes a timestamp; a guest file refuses it, so the line is dropped.
        assert!(Firewall::parse("[OPTIONS]\nenable: 1700000000", true).ignored.is_empty());
        let fw = Firewall::parse("[OPTIONS]\nenable: 2", false);
        assert_eq!(fw.ignored[0].0, 2);
        let found = audit(&[("firewall/101.fw", "[OPTIONS]\nenable: 2"), (CT, "unprivileged: 1")].iter().map(|(p, t)| (p.to_string(), t.to_string())).collect());
        assert!(found.iter().any(|f| f.fix.contains("'enable: 1' (on)")));
    }

    #[test]
    fn every_finding_says_how_to_fix_it() {
        let risky = [
            (CLUSTER_FW, "[OPTIONS]\nenable: 1 # on\n[RULES]\nIN ACCEPT"),
            ("firewall/101.fw", "[OPTIONS]\nenable: 1\npolicy_in: ACCEPT\nmacfilter: 0"),
            ("nodes/pve1/host.fw", "[OPTIONS]\nenable: 0"),
            (CT, "features: nesting=1\nnet0: name=eth0\nmp0: /etc,mp=/x\nmp1: /run/docker.sock,mp=/y\nlxc.apparmor.profile: unconfined\nlxc.cap.drop:\nlxc.cgroup2.devices.allow: a\nlxc.idmap: u 0 0 1"),
            (VM, "args: -vnc 0.0.0.0:1"),
        ];
        let files: Files = risky.iter().map(|(p, t)| (p.to_string(), t.to_string())).collect();
        let found = audit(&files);
        assert!(found.len() >= 10);
        for f in found {
            assert!(f.fix.len() > 10, "{} has no fix", f.message);
        }
    }

    #[test]
    fn guest_switches() {
        let ct = (CT, "unprivileged: 1\nnet0: name=eth0,bridge=vmbr0\nnet1: name=eth1,firewall=1");
        let with = |fw| run(&[(CLUSTER_FW, ON), ct, ("firewall/101.fw", fw)]);
        assert_eq!(with(ON), ["HIGH nodes/pve1/lxc/101.conf:2"]); // net0 only
        assert_eq!(with("[RULES]\nIN DROP"), ["HIGH firewall/101.fw"]);
        assert!(with("[RULES]\n|IN DROP\n# note").is_empty()); // no live rules, nothing lost
        let fw = "[OPTIONS]\nenable: 1\npolicy_in: ACCEPT\nmacfilter: 0";
        assert_eq!(with(fw)[1..], ["MEDIUM firewall/101.fw:3", "MEDIUM firewall/101.fw:4"]);
    }

    #[test]
    fn host_switch() {
        let off = ("nodes/pve1/host.fw", "[OPTIONS]\nenable: 0");
        assert_eq!(run(&[(CLUSTER_FW, ON), off]), ["MEDIUM nodes/pve1/host.fw:2"]);
    }

    #[test]
    fn privileged_containers() {
        assert_eq!(container("hostname: a"), [format!("MEDIUM {CT}")]);
        assert_eq!(container("features: keyctl=1,nesting=1"), [format!("HIGH {CT}:1")]);
        assert!(container("unprivileged: 1\nfeatures: nesting=1").is_empty());
        assert!(container("lxc.idmap: u 0 100000 65536").is_empty());
        assert_eq!(container("unprivileged: 1\nlxc.idmap = u 0 0 1"), [format!("HIGH {CT}:2")]);
        // A snapshot's settings are not the running ones.
        assert!(container("unprivileged: 1\n[old]\nlxc.apparmor.profile: unconfined").is_empty());
    }

    #[test]
    fn escape_settings_cost_more_when_privileged() {
        for line in ["lxc.apparmor.profile = unconfined", "lxc.cgroup2.devices.allow: a *:* rwm", "lxc.cap.drop:"] {
            assert_eq!(container(&format!("unprivileged: 1\n{line}")), [format!("MEDIUM {CT}:2")]);
            assert_eq!(container(&format!("hostname: a\n{line}"))[0], format!("HIGH {CT}:2"));
        }
        assert!(container("unprivileged: 1\nlxc.cgroup2.devices.allow: c 226:0 rwm").is_empty());
    }

    #[test]
    fn host_folders() {
        for bad in ["/", "//etc/", "/srv/../etc/ssh", "/var", "/root/.ssh", "/run/docker.sock"] {
            assert!(sensitive_path(bad).is_some(), "{bad}");
        }
        for ok in ["/mnt/films", "/dev/dri", "/dev/sdb1", "/var/lib/data", "/etc/localtime", "/etcetera", "local:vm-1"] {
            assert!(sensitive_path(ok).is_none(), "{ok}");
        }
        let level = |line: &str| container(&format!("hostname: a\n{line}"))[0].clone();
        assert_eq!(level("mp0: /etc,mp=/x"), format!("HIGH {CT}:2"));
        assert_eq!(level("mp0: mp=/x,volume=/etc"), format!("HIGH {CT}:2"));
        assert_eq!(level("lxc.mount.entry: /etc x none bind"), format!("HIGH {CT}:2"));
        // Read-only helps for a folder but not for a socket.
        assert_eq!(container("unprivileged: 1\nmp0: /etc,mp=/x,ro=1"), [format!("MEDIUM {CT}:2")]);
        assert_eq!(level("mp0: /var/run/docker.sock,mp=/x,ro=1"), format!("HIGH {CT}:2"));
    }

    #[test]
    fn vnc() {
        let vm = |args: &str| run(&[(CLUSTER_FW, ON), (VM, &format!("args: {args}"))]);
        assert_eq!(vm("-vnc 0.0.0.0:77"), [format!("HIGH {VM}:1")]);
        assert_eq!(vm("-cpu host -vnc :77"), [format!("HIGH {VM}:1")]);
        assert_eq!(vm("-vnc 0.0.0.0:77,password=off"), [format!("HIGH {VM}:1")]);
        assert_eq!(vm("-vnc 0.0.0.0:77,password=on"), [format!("MEDIUM {VM}:1")]);
        for ok in ["-vnc 127.0.0.1:77", "-vnc unix:/run/vm.sock", "-vnc none", "-vnc", "-cpu host"] {
            assert!(vm(ok).is_empty(), "{ok}");
        }
    }

    #[test]
    fn junk_does_not_panic() {
        let junk = "é: ü\n[\n[OPTIONS]\n:\n=\n\u{0}\nenableé: 1\nmp0:\nargs: -vnc ,\nlxc.idmap: u\nnet0: ,=,";
        run(&[(CLUSTER_FW, junk), ("firewall/101.fw", junk), (CT, junk), (VM, junk), ("nodes", junk)]);
    }
}
