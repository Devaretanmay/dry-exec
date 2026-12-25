//! `dry-exec` CLI:
//!   dry-exec run [--workspace <dir>] [--commit] [--force] [--rules <file>] [--ledger <file>] [--json] -- <cmd...>
//!   dry-exec verify <ledger.jsonl>
//!   dry-exec mcp-proxy [--workspace <dir>] [--rules <file>] [--ledger <file>] --allow-host-server -- <server-cmd...>

use dry_exec_core::decision::{
    Choice, DeltaSummary, Noul, ReversibilityClass, Ruleset, RulesetVerdict, evaluate,
};
use dry_exec_core::delta::ledger::hex_sha256;
use dry_exec_core::delta::{
    FsMutation, StateDelta, append_ledger, clone_directory, json_escape, verify_ledger,
};
use dry_exec_core::isolation::backend::create_exclusive_temp_dir;
use dry_exec_core::isolation::{BackendRequest, LocalOsBackend, SandboxBackend};
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self, String> {
        create_exclusive_temp_dir(label)
            .map(Self)
            .map_err(|e| e.to_string())
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn print_usage() {
    eprintln!(
        "Usage:\n  \
         dry-exec run [--workspace <dir>] [--commit] [--force] [--rules <file>] [--ledger <file>] [--json] -- <cmd...>\n  \
         dry-exec verify <ledger.jsonl>\n  \
         dry-exec mcp-proxy [--workspace <dir>] [--rules <file>] [--ledger <file>] --allow-host-server -- <server-cmd...>"
    );
}

fn load_rules(path: Option<&Path>) -> Result<Ruleset, String> {
    match path {
        Some(p) => {
            let text = std::fs::read_to_string(p)
                .map_err(|e| format!("read rules {}: {e}", p.display()))?;
            Ruleset::parse(&text)
        }
        None => Ok(Ruleset::default()),
    }
}

fn remove_existing_path(target: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                std::fs::remove_dir_all(target).map_err(|e| e.to_string())
            } else {
                std::fs::remove_file(target).map_err(|e| e.to_string())
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

fn ensure_safe_parent(ws: &Path, rel: &Path) -> Result<PathBuf, String> {
    if rel.is_absolute()
        || rel
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!("refusing path escape '{}'", rel.display()));
    }
    let mut cur = ws.to_path_buf();
    let parent = rel.parent().unwrap_or_else(|| Path::new(""));
    for comp in parent.components() {
        cur.push(comp);
        if let Ok(meta) = std::fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return Err(format!("refusing symlink traversal at '{}'", cur.display()));
        }
    }
    Ok(ws.join(rel))
}

fn apply_fs_mutations(workspace: &Path, scratch: &Path, delta: &StateDelta) -> Result<(), String> {
    let ws = std::fs::canonicalize(workspace).map_err(|e| format!("workspace: {e}"))?;
    for mutation in &delta.fs_mutations {
        let rel = mutation.path();
        let target = ensure_safe_parent(&ws, rel)?;
        let source = scratch.join(rel);
        match mutation {
            FsMutation::Deleted { .. } => remove_existing_path(&target)?,
            FsMutation::Created { .. } | FsMutation::Modified { .. } => {
                let meta = std::fs::symlink_metadata(&source).map_err(|e| e.to_string())?;
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                remove_existing_path(&target)?;
                if meta.file_type().is_symlink() {
                    let link = std::fs::read_link(&source).map_err(|e| e.to_string())?;
                    std::os::unix::fs::symlink(link, &target).map_err(|e| e.to_string())?;
                } else if meta.is_dir() {
                    std::fs::create_dir_all(&target).map_err(|e| e.to_string())?;
                } else {
                    std::fs::copy(&source, &target).map_err(|e| e.to_string())?;
                    std::fs::set_permissions(&target, meta.permissions())
                        .map_err(|e| e.to_string())?;
                }
            }
        }
    }
    Ok(())
}

struct CliOpts {
    workspace: Option<PathBuf>,
    commit: bool,
    force: bool,
    rules_path: Option<PathBuf>,
    ledger_path: Option<PathBuf>,
    json_output: bool,
    allow_host_server: bool,
    command: Vec<String>,
}

fn parse_opts(
    mut args: impl Iterator<Item = String>,
    allow_run_flags: bool,
) -> Result<CliOpts, String> {
    let mut opts = CliOpts {
        workspace: None,
        commit: false,
        force: false,
        rules_path: None,
        ledger_path: None,
        json_output: false,
        allow_host_server: false,
        command: Vec::new(),
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--workspace" => {
                opts.workspace =
                    Some(PathBuf::from(args.next().ok_or_else(|| {
                        "--workspace requires a directory path".to_string()
                    })?));
            }
            "--rules" => {
                opts.rules_path = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| "--rules requires a file path".to_string())?,
                ));
            }
            "--ledger" => {
                opts.ledger_path =
                    Some(PathBuf::from(args.next().ok_or_else(|| {
                        "--ledger requires a file path".to_string()
                    })?));
            }
            "--commit" if allow_run_flags => opts.commit = true,
            "--force" if allow_run_flags => opts.force = true,
            "--json" if allow_run_flags => opts.json_output = true,
            "--allow-host-server" if !allow_run_flags => opts.allow_host_server = true,
            "--" => {
                opts.command.extend(args);
                break;
            }
            flag if flag.starts_with('-') => {
                return Err(format!(
                    "unknown flag '{flag}' (use '--' before command flags)"
                ));
            }
            other => {
                opts.command.push(other.to_string());
                opts.command.extend(args);
                break;
            }
        }
    }
    if opts.command.is_empty() {
        return Err("missing command to execute".to_string());
    }
    if opts.commit && opts.workspace.is_none() {
        return Err("--commit requires --workspace <dir>".to_string());
    }
    Ok(opts)
}

fn cmd_run(opts: CliOpts) -> ExitCode {
    let rules = match load_rules(opts.rules_path.as_deref()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let joined_cmd = opts.command.join(" ");
    let cmd_hash = hex_sha256(&[b"cmd", joined_cmd.as_bytes()]);
    if let RulesetVerdict::Deny { rule, reason } = rules.check_command(&joined_cmd) {
        if let Some(ledger) = opts.ledger_path.as_deref() {
            let rule_hash = hex_sha256(&[b"rule", rule.as_bytes()]);
            if let Err(e) = append_ledger(
                ledger,
                "denied-pre-exec",
                &format!("cmd_sha256={cmd_hash} rule_sha256={rule_hash}"),
            ) {
                eprintln!("error: ledger append failed: {e}");
                return ExitCode::FAILURE;
            }
        }
        eprintln!("denied by ruleset ({rule}): {reason}");
        return ExitCode::FAILURE;
    }

    let scratch = match TempDir::new("scratch") {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(ws) = opts.workspace.as_deref()
        && let Err(err) = clone_directory(ws, &scratch.0)
    {
        eprintln!("error: failed to clone workspace {}: {err}", ws.display());
        return ExitCode::FAILURE;
    }

    let scratch_path = std::fs::canonicalize(&scratch.0).unwrap_or_else(|_| scratch.0.clone());
    let backend = LocalOsBackend;
    let delta = match backend.execute(&BackendRequest {
        scratch_dir: &scratch_path,
        command: &opts.command,
        proxy_url: None,
    }) {
        Ok(d) => d,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let receipt = evaluate(&DeltaSummary::from(&delta), &rules.environment);
    let findings = delta.trust_handoff_findings();
    let verdict = rules.check_delta(&delta, receipt.reversibility_class);
    let sha256 = delta.receipt_sha256();

    let mut committed = false;
    let blocked_by_gate = receipt.choice != Choice::Allowed
        || receipt.noul_trigger != Noul::AutoCommit
        || !findings.is_empty()
        || matches!(verdict, RulesetVerdict::Deny { .. });

    if opts.commit
        && (!blocked_by_gate || opts.force)
        && let Some(ws) = opts.workspace.as_deref()
    {
        if let Err(e) = apply_fs_mutations(ws, &scratch_path, &delta) {
            eprintln!("error: commit failed: {e}");
            return ExitCode::FAILURE;
        }
        committed = true;
    }

    if let Some(ledger) = opts.ledger_path.as_deref() {
        // Log only content hashes and scalar metadata; never raw command args or secrets.
        let summary = format!(
            "backend={} exit={} class={} choice={} noul={} committed={committed} cmd_sha256={cmd_hash}",
            backend.name(),
            delta.exit_code,
            receipt.reversibility_class.as_str(),
            receipt.choice.as_str(),
            receipt.noul_trigger.as_str()
        );
        if let Err(e) = append_ledger(ledger, &sha256, &summary) {
            eprintln!("error: ledger append failed: {e}");
            return ExitCode::FAILURE;
        }
    }

    if opts.json_output {
        let mut findings_json = String::new();
        for (idx, f) in findings.iter().enumerate() {
            if idx > 0 {
                findings_json.push(',');
            }
            findings_json.push_str(&format!(
                r#"{{"path":"{}","category":"{}","severity":"{}","rationale":"{}"}}"#,
                json_escape(&f.path.to_string_lossy()),
                f.category,
                f.severity,
                json_escape(f.rationale)
            ));
        }
        let rules_str = match &verdict {
            RulesetVerdict::Allow => "allow".to_string(),
            RulesetVerdict::Deny { rule, .. } => format!("deny:{rule}"),
        };
        println!(
            r#"{{"backend":"{}","exit_code":{},"total_bytes_mutated":{},"fs_mutations":{},"reversibility_class":"{}","choice":"{}","noul_trigger":"{}","rules":"{}","committed":{committed},"receipt_sha256":"{}","trust_handoff_findings":[{}],"reason":"{}"}}"#,
            backend.name(),
            delta.exit_code,
            delta.total_bytes_mutated,
            delta.fs_mutations.len(),
            receipt.reversibility_class.as_str(),
            receipt.choice.as_str(),
            receipt.noul_trigger.as_str(),
            json_escape(&rules_str),
            sha256,
            findings_json,
            json_escape(&receipt.reason)
        );
    } else {
        println!(
            "dry-exec ({}): exit={} class={} choice={} noul={} committed={committed} bytes={} sha256={}",
            backend.name(),
            delta.exit_code,
            receipt.reversibility_class.as_str(),
            receipt.choice.as_str(),
            receipt.noul_trigger.as_str(),
            delta.total_bytes_mutated,
            sha256
        );
        for m in &delta.fs_mutations {
            let kind = match m {
                FsMutation::Created { .. } => "A",
                FsMutation::Modified { .. } => "M",
                FsMutation::Deleted { .. } => "D",
            };
            println!("  {kind} {}", m.path().display());
        }
        for f in &findings {
            println!(
                "  [{} {}] {}: {}",
                f.severity.to_uppercase(),
                f.category,
                f.path.display(),
                f.rationale
            );
        }
        if let RulesetVerdict::Deny { rule, reason } = &verdict {
            println!("  [RULE DENY] {rule}: {reason}");
        }
        if opts.workspace.is_some() && !committed {
            println!("(dry-run: workspace untouched)");
        }
    }

    if (receipt.reversibility_class == ReversibilityClass::R4
        || receipt.noul_trigger != Noul::AutoCommit
        || !findings.is_empty()
        || matches!(verdict, RulesetVerdict::Deny { .. }))
        && !opts.force
    {
        return ExitCode::FAILURE;
    }
    if delta.exit_code != 0 {
        return ExitCode::from((delta.exit_code.clamp(1, 255)) as u8);
    }
    ExitCode::SUCCESS
}

/// Top-level fields extracted from a JSON-RPC message.
#[derive(Debug, Default, PartialEq, Eq)]
struct JsonRpcMeta {
    id_json: Option<String>,
    method: Option<String>,
    tool_text: Option<String>,
}

fn parse_json_rpc_meta(line: &str) -> Option<JsonRpcMeta> {
    let value: Value = serde_json::from_str(line).ok()?;
    let object = value.as_object()?;
    let mut meta = JsonRpcMeta {
        id_json: object.get("id").map(Value::to_string),
        method: object
            .get("method")
            .and_then(Value::as_str)
            .map(str::to_owned),
        tool_text: None,
    };
    if meta.method.as_deref() == Some("tools/call") {
        let params = object.get("params")?.as_object()?;
        let name = params.get("name").and_then(Value::as_str).unwrap_or("");
        let arguments = params
            .get("arguments")
            .map(Value::to_string)
            .unwrap_or_default();
        meta.tool_text = Some(format!("{name}\n{arguments}"));
    }
    Some(meta)
}

/// Stdio JSON-RPC MCP proxy mediating `tools/call` against rules and a hash-chained ledger.
fn cmd_mcp_proxy(opts: CliOpts) -> ExitCode {
    if !opts.allow_host_server {
        eprintln!(
            "error: mcp-proxy starts the MCP server on the host; pass --allow-host-server explicitly"
        );
        return ExitCode::from(2);
    }
    let rules = match load_rules(opts.rules_path.as_deref()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let mut cmd = Command::new(&opts.command[0]);
    cmd.args(&opts.command[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if let Some(ws) = opts.workspace.as_deref() {
        cmd.current_dir(ws);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: failed to spawn MCP server: {e}");
            return ExitCode::FAILURE;
        }
    };
    let (Some(mut child_in), Some(child_out)) = (child.stdin.take(), child.stdout.take()) else {
        eprintln!("error: failed to capture MCP server stdio");
        let _ = child.kill();
        let _ = child.wait();
        return ExitCode::FAILURE;
    };
    let mut out_lines = BufReader::new(child_out).lines();
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();

    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let Some(meta) = parse_json_rpc_meta(&line) else {
            eprintln!("error: invalid JSON-RPC request frame");
            return ExitCode::FAILURE;
        };
        let req_hash = hex_sha256(&[b"mcp-req", line.as_bytes()]);
        if meta.method.as_deref() == Some("tools/call") {
            let decoded_text = meta.tool_text.as_deref().unwrap_or("");
            if let RulesetVerdict::Deny { rule, reason } = rules.check_command(decoded_text) {
                if let Some(ledger) = opts.ledger_path.as_deref() {
                    let rule_hash = hex_sha256(&[b"rule", rule.as_bytes()]);
                    if let Err(e) = append_ledger(
                        ledger,
                        "mcp-denied",
                        &format!("req_sha256={req_hash} rule_sha256={rule_hash}"),
                    ) {
                        eprintln!("error: ledger append failed: {e}");
                        return ExitCode::FAILURE;
                    }
                }
                let id_frag = meta.id_json.as_deref().unwrap_or("null");
                let err_resp = format!(
                    r#"{{"jsonrpc":"2.0","id":{id_frag},"error":{{"code":-32001,"message":"dry-exec ruleset denied: {}"}}}}"#,
                    json_escape(&reason)
                );
                if writeln!(stdout, "{err_resp}").is_err() || stdout.flush().is_err() {
                    break;
                }
                continue;
            }
            if let Some(ledger) = opts.ledger_path.as_deref()
                && let Err(e) = append_ledger(
                    ledger,
                    "mcp-tools-call",
                    &format!("method=tools/call req_sha256={req_hash}"),
                )
            {
                eprintln!("error: ledger append failed: {e}");
                return ExitCode::FAILURE;
            }
        }

        if writeln!(child_in, "{line}").is_err() || child_in.flush().is_err() {
            break;
        }
        // Only requests with a top-level "id" await a matching response; pass through server notifications.
        if let Some(expected_id) = meta.id_json.as_deref() {
            for resp_res in out_lines.by_ref() {
                let Ok(resp) = resp_res else { break };
                if writeln!(stdout, "{resp}").is_err() || stdout.flush().is_err() {
                    break;
                }
                if parse_json_rpc_meta(&resp)
                    .and_then(|m| m.id_json)
                    .as_deref()
                    == Some(expected_id)
                {
                    break;
                }
            }
        }
    }
    drop(child_in);
    let _ = child.wait();
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("run") => match parse_opts(args, true) {
            Ok(opts) => cmd_run(opts),
            Err(msg) => {
                eprintln!("error: {msg}");
                print_usage();
                ExitCode::from(2)
            }
        },
        Some("verify") => match args.next() {
            Some(path) => match verify_ledger(Path::new(&path)) {
                Ok(count) => {
                    println!("ok: verified {count} hash-chained receipt(s)");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("ledger verification failed: {err}");
                    ExitCode::FAILURE
                }
            },
            None => {
                eprintln!("error: verify requires a ledger file path");
                print_usage();
                ExitCode::from(2)
            }
        },
        Some("mcp-proxy") => match parse_opts(args, false) {
            Ok(opts) => cmd_mcp_proxy(opts),
            Err(msg) => {
                eprintln!("error: {msg}");
                print_usage();
                ExitCode::from(2)
            }
        },
        _ => {
            print_usage();
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_rpc_meta_handles_escapes_whitespace_and_nesting() {
        let escaped = r#"{"jsonrpc":"2.0","id" : "a\"b","method":"tools\/call","params":{"name":"rm\u0020-rf","nested":{"id":999}}}"#;
        let meta = parse_json_rpc_meta(escaped).unwrap();
        assert_eq!(meta.id_json.as_deref(), Some(r#""a\"b""#));
        assert_eq!(meta.method.as_deref(), Some("tools/call"));
        assert!(
            meta.tool_text
                .as_deref()
                .is_some_and(|s| s.contains("rm -rf"))
        );

        let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{"id":42}}"#;
        let meta = parse_json_rpc_meta(notif).unwrap();
        assert_eq!(meta.id_json, None);
        assert_eq!(meta.method.as_deref(), Some("notifications/initialized"));
        assert!(parse_json_rpc_meta(r#"{"id": -}"#).is_none());
    }

    #[test]
    fn apply_fs_mutations_rejects_symlink_parent_traversal() {
        let base = TempDir::new("ws_test").unwrap();
        let ws = base.0.join("ws");
        let outside = base.0.join("outside");
        let scratch = base.0.join("scratch");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(scratch.join("link")).unwrap();
        std::fs::write(scratch.join("link/evil.txt"), b"pwn").unwrap();
        std::os::unix::fs::symlink(&outside, ws.join("link")).unwrap();

        let delta = StateDelta {
            fs_mutations: vec![FsMutation::Created {
                path: PathBuf::from("link/evil.txt"),
                mode: 0o644,
                size: 3,
            }],
            ..Default::default()
        };
        assert!(apply_fs_mutations(&ws, &scratch, &delta).is_err());
        assert!(!outside.join("evil.txt").exists());
    }
}
