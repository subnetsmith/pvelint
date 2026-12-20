use pvelint::{audit, Files, Finding, Severity};
use std::fs;
use std::io::{ErrorKind, IsTerminal, Read};
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage: pvelint [--min low|medium|high] [--json] [DIR]
  DIR is /etc/pve or a copy of it; with none, pvelint tries /etc/pve, then the current folder
exit codes: 0 nothing found, 1 findings at or above --min, 2 error";

/// Where Proxmox keeps it, then the current folder for a copy taken off the host.
const LOOK_IN: [&str; 2] = ["/etc/pve", "."];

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
    let mut json = false;
    while let Some(a) = args.next() {
        match a.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(ExitCode::SUCCESS);
            }
            "--json" => json = true,
            "--min" => {
                let v = args.next().ok_or("--min needs a value")?;
                min = Severity::parse(&v).ok_or(format!("bad --min '{v}'\n{USAGE}"))?;
            }
            _ if a.starts_with('-') => return Err(format!("unknown option '{a}'\n{USAGE}")),
            _ if dir.is_none() => dir = Some(a),
            _ => return Err(format!("only one folder at a time\n{USAGE}")),
        }
    }
    let dir = match dir {
        Some(d) => d,
        None => LOOK_IN.iter().find(|d| Path::new(d).join("nodes").is_dir()).map(|d| d.to_string()).ok_or(
            "no Proxmox config in /etc/pve or the current folder.\n  \
             On a Proxmox host: run it as root.\n  \
             Anywhere else: copy the folder without its private keys (priv/ and *.key) and point pvelint at it:\n    \
             rsync -a --exclude priv --exclude '*.key' root@<host>:/etc/pve/ pve-copy/ && pvelint pve-copy",
        )?,
    };
    let files = load(Path::new(&dir))?;

    let findings: Vec<_> = audit(&files).into_iter().filter(|f| f.severity >= min).collect();
    let guests = files.keys().filter(|p| p.ends_with(".conf")).count();
    if json {
        println!("{}", to_json(&dir, &files, &findings));
    } else {
        print_text(&dir, &files, guests, &findings);
    }
    Ok(if findings.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

fn print_text(dir: &str, files: &Files, guests: usize, findings: &[Finding]) {
    // Colour only for a person at a terminal; https://no-color.org for the rest.
    let colour = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty());
    let paint = |s: Severity| {
        let code = match s {
            Severity::High => "31",
            Severity::Medium => "33",
            Severity::Low => "36",
        };
        if colour { format!("\x1b[1;{code}m{s:<7}\x1b[0m") } else { format!("{s:<7}") }
    };
    // --json lists every file by name; a person mostly needs to see it found the right folder.
    let fw = files.keys().filter(|p| p.ends_with(".fw")).count();
    println!("read {dir}: {guests} guest config(s), {fw} firewall file(s)");
    println!();
    // One heading per file keeps lines short enough for an ordinary terminal.
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by(|a, b| (&a.path, a.line).cmp(&(&b.path, b.line)));
    let mut last = "";
    for f in sorted {
        if f.path != last {
            println!("{}", f.path);
            last = &f.path;
        }
        let at = if f.line == 0 { String::new() } else { format!("line {}: ", f.line) };
        println!("  {} {at}{}", paint(f.severity), f.message);
        println!("          fix: {}", f.fix);
    }
    let count = |s| findings.iter().filter(|f| f.severity == s).count();
    if !findings.is_empty() {
        println!();
    }
    println!(
        "{guests} guest(s) checked, {} finding(s): {} high, {} medium, {} low",
        findings.len(),
        count(Severity::High),
        count(Severity::Medium),
        count(Severity::Low)
    );
}

/// Hand-written to keep the tool free of dependencies; the shape is small and fixed.
fn to_json(dir: &str, files: &Files, findings: &[Finding]) -> String {
    let list: Vec<String> = files.keys().map(|k| esc(k)).collect();
    let items: Vec<String> = findings
        .iter()
        .map(|f| {
            format!(
                "{{\"severity\":{},\"path\":{},\"line\":{},\"message\":{},\"fix\":{}}}",
                esc(&f.severity.to_string().to_lowercase()),
                esc(&f.path),
                f.line,
                esc(&f.message),
                esc(&f.fix)
            )
        })
        .collect();
    format!("{{\"dir\":{},\"files\":[{}],\"findings\":[{}]}}", esc(dir), list.join(","), items.join(","))
}

fn esc(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn json_escapes() {
        assert_eq!(super::esc("a\"b\\c\n"), r#""a\"b\\c\u000a""#);
    }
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
