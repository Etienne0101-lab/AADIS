//! AADIS edge agent (Rust, std-only): local /proc monitoring, deterministic
//! suspicious-cmdline detection, telemetry report to the Immune Core API.
//! Env: AADIS_CORE_URL (e.g. http://127.0.0.1:8787), AADIS_TOKEN (bearer),
//! AADIS_EDGE_INTERVAL_S (default 30). Containment is policy-gated centrally;
//! this agent reports, it does not kill processes on anomaly score.
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::thread;
use std::time::Duration;

fn suspicious(cmd: &str) -> Option<&'static str> {
    let c = cmd.to_lowercase();
    if (c.contains("curl") || c.contains("wget")) && (c.contains("| sh") || c.contains("| bash")) {
        return Some("INN-001 download-pipe-shell");
    }
    if c.contains("xmrig") || c.contains("minerd") {
        return Some("INN-003 cryptominer");
    }
    if c.contains("/dev/tcp/") {
        return Some("INN-002 reverse-shell-device");
    }
    None
}

fn scan_proc() -> Vec<(u32, String, &'static str)> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Ok(pid) = name.parse::<u32>() {
                if let Ok(raw) = fs::read(format!("/proc/{}/cmdline", pid)) {
                    let cmd = String::from_utf8_lossy(&raw).replace('\0', " ");
                    if let Some(rule) = suspicious(&cmd) {
                        out.push((pid, cmd.trim().to_string(), rule));
                    }
                }
            }
        }
    }
    out
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn report(core: &str, token: &str, pid: u32, cmd: &str, rule: &str) {
    // Minimal HTTP/1.1 POST; core URL expected http://host:port (TLS via proxy/mesh).
    let stripped = core.trim_start_matches("http://").trim_end_matches('/');
    let body = format!(
        "{{\"service\":\"edge-agent\",\"event\":\"innate.violation\",\"cmdline\":\"{}\",\"pid\":{},\"rule\":\"{}\"}}",
        json_escape(cmd), pid, rule
    );
    if let Ok(mut stream) = TcpStream::connect(stripped) {
        let req = format!(
            "POST /api/innate/ingest HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            stripped, token, body.len(), body
        );
        let _ = stream.write_all(req.as_bytes());
        let mut resp = String::new();
        let _ = stream.read_to_string(&mut resp);
        println!("reported pid {} ({}) -> {}", pid, rule, resp.lines().next().unwrap_or("no response"));
    } else {
        eprintln!("core unreachable at {}; finding kept local: pid {} {}", stripped, pid, rule);
    }
}

fn main() {
    let core = env::var("AADIS_CORE_URL").unwrap_or_else(|_| "http://127.0.0.1:8787".into());
    let token = env::var("AADIS_TOKEN").unwrap_or_default();
    let interval: u64 = env::var("AADIS_EDGE_INTERVAL_S").ok()
        .and_then(|v| v.parse().ok()).unwrap_or(30);
    let once = env::args().any(|a| a == "--once");
    loop {
        let findings = scan_proc();
        println!("aadis-edge scan: {} suspicious process(es)", findings.len());
        for (pid, cmd, rule) in &findings {
            report(&core, &token, *pid, cmd, rule);
        }
        if once { break; }
        thread::sleep(Duration::from_secs(interval));
    }
}
