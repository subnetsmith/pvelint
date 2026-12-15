use pvelint::{audit, Files, Severity};
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage: pvelint [--min low|medium|high] [DIR]
  DIR is /etc/pve (the default) or a copy of it
exit codes: 0 nothing found, 1 findings at or above --min, 2 error";

/// Proxmox itself refuses files over 1 MiB in /etc/pve, so a bigger one is not a config.
const MAX_BYTES: u64 = 1024 * 1024;

fn main() -> ExitCode {
    match run(std::env::args().skip(1)) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("pvelint: {msg}");
            ExitCode::from(2)
        }
    }
}

fn run(mut args: impl Iterator<Item = String>) -> Result<ExitCode, String> {
    let mut min = Severity::Low;
    let mut dir: Option<String> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(ExitCode::SUCCESS);
            }
            "--min" => {
                let v = args.next().ok_or("--min needs a value")?;
                min = Severity::parse(&v).ok_or(format!("bad --min '{v}'\n{USAGE}"))?;
            }
            _ if a.starts_with('-') => return Err(format!("unknown option '{a}'\n{USAGE}")),
            _ if dir.is_none() => dir = Some(a),
            _ => return Err(format!("only one folder at a time\n{USAGE}")),
        }
    }
    let files = load(Path::new(dir.as_deref().unwrap_or("/etc/pve")))?;

    let findings: Vec<_> = audit(&files).into_iter().filter(|f| f.severity >= min).collect();
    let width = findings.iter().map(|f| f.place().len()).max().unwrap_or(0);
    for f in &findings {
        println!("{:<7} {:<width$}  {}", f.severity, f.place(), f.message);
    }
    let count = |s| findings.iter().filter(|f| f.severity == s).count();
    let guests = files.keys().filter(|p| p.ends_with(".conf")).count();
    println!(
        "{guests} guest(s) checked, {} finding(s): {} high, {} medium, {} low",
        findings.len(),
        count(Severity::High),
        count(Severity::Medium),
        count(Severity::Low)
    );
    Ok(if findings.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

/// Read only the files the checks use. /etc/pve also holds private keys and
/// password hashes (the priv folder), which this tool has no reason to open.
fn load(root: &Path) -> Result<Files, String> {
    let mut files = Files::new();
    let nodes = list(root, "nodes")?;
    if nodes.is_empty() {
        return Err(format!("{}: no nodes/ folder here; point me at /etc/pve or a copy of it", root.display()));
    }
    for name in list(root, "firewall")? {
        if name.ends_with(".fw") {
            read(root, format!("firewall/{name}"), &mut files)?;
        }
    }
    for node in nodes {
        read(root, format!("nodes/{node}/host.fw"), &mut files)?;
        for kind in ["lxc", "qemu-server"] {
            let dir = format!("nodes/{node}/{kind}");
            for name in list(root, &dir)? {
                if name.ends_with(".conf") {
                    read(root, format!("{dir}/{name}"), &mut files)?;
                }
            }
        }
    }
    Ok(files)
}

/// Names in a folder. A missing folder is normal (no containers, no rules yet).
fn list(root: &Path, dir: &str) -> Result<Vec<String>, String> {
    let path = root.join(dir);
    let fail = |e: std::io::Error| format!("{}: {e}", path.display());
    let entries = match fs::read_dir(&path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        other => other.map_err(fail)?,
    };
    let mut names = Vec::new();
    for entry in entries {
        names.push(entry.map_err(fail)?.file_name().to_string_lossy().into_owned());
    }
    Ok(names)
}

/// A missing file is fine (host.fw is optional). An unreadable one stops the
/// run: skipping it would make a risky setup look clean.
fn read(root: &Path, rel: String, files: &mut Files) -> Result<(), String> {
    let path = root.join(&rel);
    let fail = |e: std::io::Error| format!("{}: {e}", path.display());
    let file = match fs::File::open(&path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        other => other.map_err(fail)?,
    };
    let mut buf = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut buf).map_err(fail)?;
    if buf.len() as u64 > MAX_BYTES {
        return Err(format!("{}: over 1 MiB, not a Proxmox config", path.display()));
    }
    files.insert(rel, String::from_utf8_lossy(&buf).into_owned());
    Ok(())
}
