//! Tests of the installed binary in an isolated home directory.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

use serde_json::Value;

const EXTENSION: &str = "abcdefghijklmnopabcdefghijklmnop";
const OTHER: &str = "ponmlkjihgfedcbaponmlkjihgfedcba";

struct Home {
    root: PathBuf,
    binary: PathBuf,
}

impl Home {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("oxi-c{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("home");
        // Paths are reported canonically, and the temporary directory is a symlink on macOS.
        let root = std::fs::canonicalize(root).expect("canonical home");
        Self {
            root,
            binary: PathBuf::from(env!("CARGO_BIN_EXE_oxi-browser-use")),
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(&self.binary);
        command
            .args(args)
            .env_clear()
            .env("HOME", &self.root)
            .env("OXI_BROWSER_USE_CONFIG_DIR", self.root.join("cfg"))
            .env("OXI_BROWSER_USE_STATE_DIR", self.root.join("st"))
            .env("OXI_BROWSER_USE_RUNTIME_DIR", self.root.join("run"))
            .stdin(Stdio::null());
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("run binary")
    }

    fn json(&self, args: &[&str]) -> Value {
        let output = self.run(args);
        serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
            panic!(
                "{args:?}: {err}: {}",
                String::from_utf8_lossy(&output.stderr)
            )
        })
    }

    fn daemon(&self) -> Daemon {
        self.serve(&["daemon"], &["status"])
    }

    /// Start a server and wait until `probe` succeeds.
    fn serve(&self, args: &[&str], probe: &[&str]) -> Daemon {
        let child = self
            .command(args)
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start server");
        let daemon = Daemon(child);
        for _ in 0..200 {
            if self.run(probe).status.success() {
                return daemon;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("{args:?} did not start");
    }

    /// Run with `input` on stdin, which then ends.
    fn pipe(&self, args: &[&str], input: &str) -> Output {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run binary");
        let mut stdin = child.stdin.take().expect("stdin");
        stdin.write_all(input.as_bytes()).expect("write stdin");
        drop(stdin);
        child.wait_with_output().expect("output")
    }

    /// Write a fleet whose devices are the own daemon and the same one behind a fake `ssh`.
    fn fleet(&self) -> String {
        // Runs the remote command in a local shell, as `sshd` would.
        let script = self.root.join("ssh.txt");
        std::fs::write(
            &script,
            "#!/bin/sh\nfor last; do :; done\nexec sh -c \"$last\"\n",
        )
        .expect("write ssh");
        // A child creates the executable, see `update_swaps_restarts_and_rolls_back`.
        let ssh = self.root.join("ssh");
        let installed = Command::new("install")
            .args(["-m", "700"])
            .args([&script, &ssh])
            .status();
        assert!(installed.expect("install").success());

        let config = self.root.join("cfg/config.toml");
        self.private(&config, "device = \"spoke\"\n");
        let fleet = self.root.join("fleet.toml");
        let text = format!(
            r#"
[fleet]
local_device = "hub"

[[fleet.devices]]
device_id = "spoke"
[fleet.devices.transport]
kind = "ssh_stdio"
ssh_alias = "spoke"
ssh_binary = "{ssh}"
remote_cli = "{binary}"

[[fleet.devices]]
device_id = "asleep"
sleeping = true
[fleet.devices.transport]
kind = "local_unix"
socket_path = "/nonexistent/daemon.sock"

[caller_policy]
owned_hosts = ["hub"]
"#,
            ssh = ssh.display(),
            binary = self.binary.display(),
        );
        self.private(&fleet, &text);
        fleet.to_str().expect("path").to_owned()
    }

    fn private(&self, path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("directory");
        std::fs::write(path, text).expect("write");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    fn manifest(&self, linux: &str, macos: &str) -> PathBuf {
        let base = if cfg!(target_os = "macos") {
            self.root.join("Library/Application Support").join(macos)
        } else {
            self.root.join(".config").join(linux)
        };
        base.join("NativeMessagingHosts/ai.nddev.oxi.browser_use.json")
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON")
}

#[test]
fn version_needs_no_home() {
    let output = Command::new(env!("CARGO_BIN_EXE_oxi-browser-use"))
        .arg("version")
        .env_clear()
        .output()
        .expect("run");
    let version: Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert_eq!(version["name"], "oxi-browser-use");
    assert_eq!(version["protocol_version"], 1);
}

#[test]
fn install_registers_each_browser_and_accumulates_admissions() {
    let home = Home::new("inst");
    let args = |browser, id| {
        [
            "--json",
            "install",
            "--browser",
            browser,
            "--extension-id",
            id,
        ]
    };
    assert!(home.run(&args("chrome-beta", EXTENSION)).status.success());
    assert!(home.run(&args("chromium", OTHER)).status.success());

    let beta = home.manifest("google-chrome-beta", "Google/Chrome Beta");
    let manifest = read_json(&beta);
    assert_eq!(manifest["name"], "ai.nddev.oxi.browser_use");
    assert_eq!(manifest["type"], "stdio");
    assert_eq!(
        manifest["allowed_origins"],
        serde_json::json!([format!("chrome-extension://{EXTENSION}/")])
    );
    assert!(Path::new(manifest["path"].as_str().expect("path")).is_absolute());
    assert!(home.manifest("chromium", "Chromium").exists());

    let admission = home.root.join("cfg/admission.json");
    let mode = std::fs::metadata(&admission)
        .expect("metadata")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let ids = read_json(&admission)["extension_ids"].clone();
    assert_eq!(ids, serde_json::json!([EXTENSION, OTHER]));

    let report = home.json(&["--json", "doctor"]);
    let codes: Vec<&str> = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(|finding| finding["code"].as_str())
        .collect();
    for code in [
        "admission_ready",
        "native_host_registered",
        "daemon_not_running",
    ] {
        assert!(codes.contains(&code), "{code} missing in {codes:?}");
    }

    assert!(!home.run(&args("chrome", "tooshort")).status.success());
    assert!(!home.run(&args("netscape", EXTENSION)).status.success());
}

#[test]
fn browser_style_invocation_admits_the_origin_first() {
    let home = Home::new("orig");
    let output = home.run(&[&format!("chrome-extension://{EXTENSION}/")]);
    assert!(!output.status.success());
    // Stdout belongs to the browser, so errors go to stderr only.
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("admitted"));
    assert_eq!(std::fs::read_dir(&home.root).expect("home").count(), 0);
}

#[test]
fn daemon_answers_every_query_command() {
    let home = Home::new("cmd");
    let offline = home.run(&["--json", "status"]);
    assert!(!offline.status.success());
    let error: Value = serde_json::from_slice(&offline.stdout).expect("JSON");
    assert_eq!(error["error"]["code"], "host_error");

    let _daemon = home.daemon();
    assert_eq!(home.json(&["--json", "status"])["type"], "status");
    let targets = home.json(&["--json", "targets", "list"]);
    assert_eq!(targets["targets"], serde_json::json!([]));
    let sessions = home.json(&["--json", "session", "list"]);
    assert_eq!(sessions["sessions"], serde_json::json!([]));
    let profile = ["--browser", "chrome", "--profile", "Default"];
    let digest = "0".repeat(64);
    for (command, code) in [
        (vec!["session", "new"], "browser_unavailable"),
        (
            vec!["session", "close", "abc", "--digest", &digest],
            "browser_unavailable",
        ),
        (
            vec!["session", "reclaim", "abc", "--digest", &digest],
            "browser_unavailable",
        ),
    ] {
        let args: Vec<&str> = ["--json"]
            .into_iter()
            .chain(command)
            .chain(profile)
            .collect();
        assert_eq!(home.json(&args)["error"]["code"], code, "{args:?}");
    }
    let ownership = home.json(&["--json", "session", "ownership", "abc"]);
    assert_eq!(ownership["error"]["code"], "browser_unavailable");
    let attach_missing = home.json(&[
        "--json",
        "session",
        "attach-owner-tab",
        "--origin",
        "https://app.example",
        "--purpose",
        "check",
        "--browser",
        "chrome",
        "--profile",
        "Default",
    ]);
    assert_eq!(attach_missing["error"]["code"], "browser_unavailable");
    let attach_restricted = home.json(&[
        "--json",
        "session",
        "attach-owner-tab",
        "--origin",
        "chrome://settings",
        "--purpose",
        "check",
        "--browser",
        "chrome",
        "--profile",
        "Default",
    ]);
    assert_eq!(attach_restricted["error"]["code"], "protected_domain");
    let detach_missing = home.json(&[
        "--json",
        "session",
        "detach",
        "lease-1",
        "--digest",
        &digest,
        "--browser",
        "chrome",
        "--profile",
        "Default",
    ]);
    assert_eq!(detach_missing["error"]["code"], "browser_unavailable");
    let audit_missing = home.json(&[
        "--json",
        "session",
        "audit",
        "--browser",
        "chrome",
        "--profile",
        "Default",
    ]);
    assert_eq!(audit_missing["error"]["code"], "browser_unavailable");
    let revoke: Vec<&str> = ["--json", "revoke"].into_iter().chain(profile).collect();
    assert_eq!(home.json(&revoke)["drained_sessions"], 0);
}

fn states(status: &Value) -> Vec<(&str, &str)> {
    status["targets"]
        .as_array()
        .expect("targets")
        .iter()
        .map(|target| {
            (
                target["target"]["device"].as_str().expect("device"),
                target["state"].as_str().expect("state"),
            )
        })
        .collect()
}

#[test]
fn local_flag_answers_one_request_on_stdio() {
    let home = Home::new("rpc");
    let query = "{\"type\":\"list_targets\"}\n";
    let offline = home.pipe(&["--local"], query);
    assert!(!offline.status.success());
    assert!(offline.stdout.is_empty());
    // The calling transport recognizes a stopped daemon by this text.
    let reason = String::from_utf8_lossy(&offline.stderr).to_lowercase();
    assert!(reason.contains("no such file or directory"), "{reason}");

    let _daemon = home.daemon();
    let answer = |input: &str| -> Value {
        let output = home.pipe(&["--json", "--local"], input);
        assert!(output.status.success());
        assert_eq!(
            output.stdout.iter().filter(|byte| **byte == b'\n').count(),
            1
        );
        serde_json::from_slice(&output.stdout).expect("JSON")
    };
    assert_eq!(answer(query)["targets"], serde_json::json!([]));
    // Host-local requests are not reachable from another device.
    for refused in ["{\"type\":\"list_sessions\"}\n", "nonsense\n"] {
        assert_eq!(
            answer(refused)["code"],
            "invalid_configuration",
            "{refused}"
        );
    }
    assert!(!home.pipe(&["--local"], "").status.success());
    assert_eq!(
        home.json(&["--json", "--local", "status"])["type"],
        "status"
    );
}

#[test]
fn fleet_flag_forwards_to_the_named_device() {
    let home = Home::new("flt");
    let fleet = home.fleet();
    let run = |args: &[&str]| {
        let args: Vec<&str> = ["--json", "--fleet", &fleet]
            .into_iter()
            .chain(args.iter().copied())
            .collect();
        home.json(&args)
    };
    assert_eq!(
        states(&run(&["status"])),
        [("asleep", "device_sleeping"), ("spoke", "daemon_stopped")]
    );
    let _daemon = home.daemon();
    // The daemon answers now and has no browser yet.
    assert_eq!(
        states(&run(&["targets", "list"])),
        [("asleep", "device_sleeping")]
    );
    assert_eq!(states(&run(&["status", "--device", "spoke"])), []);

    let digest = "0".repeat(64);
    let profile = ["--browser", "chrome-beta", "--profile", "p"];
    let on = |command: &[&str], device: &str| {
        let args: Vec<&str> = command
            .iter()
            .copied()
            .chain(profile)
            .chain(["--device", device])
            .collect();
        run(&args)
    };
    // `profile_not_connected` and `session_not_found` come from the daemon behind the tunnel.
    let message = |reply: &Value| reply["error"]["message"].as_str().unwrap_or("").to_owned();
    assert!(message(&on(&["session", "new"], "spoke")).contains("profile_not_connected"));
    let close = ["session", "close", "abc", "--digest", &digest];
    assert!(message(&on(&close, "spoke")).contains("session_not_found"));
    assert_eq!(on(&["revoke"], "spoke")["drained_sessions"], 0);
    assert_eq!(
        on(&["session", "new"], "asleep")["error"]["code"],
        "device_sleeping"
    );
    assert_eq!(
        on(&["revoke"], "typo")["error"]["code"],
        "invalid_configuration"
    );
    // Without `--device` the target is this machine, which this fleet does not reach.
    let new: Vec<&str> = ["session", "new"].into_iter().chain(profile).collect();
    assert!(message(&run(&new)).contains("hub"));
    // Requests outside the public contract are refused instead of reaching the wrong daemon.
    assert!(message(&run(&["session", "list"])).contains("--fleet"));
    assert!(message(&on(&["session", "new", "--cdp"], "spoke")).contains("--fleet"));
}

#[test]
fn unusable_route_flags_are_rejected() {
    let home = Home::new("flg");
    let fleet = home.fleet();
    for args in [
        vec!["--fleet", &fleet, "--local", "status"],
        vec!["--fleet", &fleet, "--socket", "/tmp/x", "status"],
        vec!["--local", "--fleet", &fleet],
        vec!["--local", "router"],
        vec!["--socket", "/tmp/x", "doctor"],
        vec!["--fleet", "/nonexistent", "status"],
        vec!["router"],
        vec![],
    ] {
        let output = home.run(&args);
        assert!(!output.status.success(), "{args:?}");
        assert!(!output.stderr.is_empty(), "{args:?}");
    }
    // The caller policy is trusted only as a private file.
    std::fs::set_permissions(&fleet, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let output = home.run(&["--fleet", &fleet, "status"]);
    assert!(String::from_utf8_lossy(&output.stderr).contains("0600"));
}

#[test]
fn router_socket_refuses_cdp_before_opening_a_session() {
    let home = Home::new("router-cdp");
    let fleet = home.fleet();
    let socket = home.root.join("hub/router.sock");
    let path = socket.to_str().expect("path");
    let _router = home.serve(
        &["router", "--fleet", &fleet, "--socket", path],
        &["status", "--socket", path],
    );
    let args = [
        "--json",
        "--socket",
        path,
        "session",
        "new",
        "--browser",
        "chrome-beta",
        "--profile",
        "p",
        "--device",
        "spoke",
        "--cdp",
    ];
    // The router would return unauthorized_caller if an open ever reached it.
    let reply = home.json(&args);
    assert!(
        reply["error"]["message"]
            .as_str()
            .is_some_and(|s| s.contains("local daemon"))
    );
    assert!(reply.get("recovery_digest").is_none());
}

#[test]
fn session_cdp_checks_the_endpoint_and_compensates_only_its_own_open() {
    use serde_json::json;
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::{UnixListener, UnixStream};

    for (name, endpoint, survivors) in [
        ("ok", "cdp_endpoint", 0),
        ("unexpected", "registered", 0),
        ("interrupted", "eof", 0),
        ("unconfirmed", "eof", 1),
        ("mismatch", "eof", 0),
    ] {
        let home = Home::new(name);
        let path = home.root.join("control.sock");
        let listener = UnixListener::bind(&path).expect("bind fixture");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let peer = std::thread::spawn(move || {
            let mut calls = Vec::new();
            let mut target = None;
            let digest = "a".repeat(64);
            for incoming in listener.incoming() {
                let mut stream = incoming.expect("connection");
                let mut line = String::new();
                if BufReader::new(&stream).read_line(&mut line).expect("line") == 0 {
                    break;
                }
                let request: Value = serde_json::from_str(&line).expect("request");
                let kind = request["type"].as_str().expect("type");
                calls.push(kind.to_owned());
                let reply = match kind {
                    "daemon_info" => json!({
                        "type":"daemon_info", "version":"test", "protocol_version":1,
                        "pid":1, "telemetry_mode":"off", "sessions":0, "binary_replaced":false
                    }),
                    "open_session" => {
                        target = Some(request["target"].clone());
                        json!({"type":"session_opened","session_id":"fixture","recovery_digest":digest})
                    }
                    "cdp_endpoint" if endpoint == "eof" => continue,
                    "cdp_endpoint" if endpoint == "registered" => json!({"type":"registered"}),
                    "cdp_endpoint" => json!({
                        "type":"cdp_endpoint","socket_path":"/fixture/cdp.sock","path":"/session/fixture"
                    }),
                    "close_session" => {
                        assert_eq!(target.as_ref(), request.get("target"));
                        assert_eq!(request["session_id"], "fixture");
                        assert!(request["recovery_digest"] == digest);
                        assert_eq!(request["keep_tabs"], false);
                        let closed_id = if name == "mismatch" {
                            "other"
                        } else {
                            "fixture"
                        };
                        json!({"type":"session_closed","session_id":closed_id,"closed_tabs":1-survivors,
                               "surviving_tabs":survivors,"preserved_tabs":0})
                    }
                    _ => panic!("unexpected request type"),
                };
                writeln!(stream, "{reply}").expect("response");
            }
            calls
        });
        let output = home.run(&[
            "--json",
            "--socket",
            path.to_str().expect("path"),
            "session",
            "new",
            "--browser",
            "chrome-beta",
            "--profile",
            "p",
            "--cdp",
        ]);
        drop(UnixStream::connect(&path).expect("stop fixture"));
        let calls = peer.join().expect("peer");
        let reply: Value = serde_json::from_slice(&output.stdout).expect("CLI JSON");
        let mut expected = vec!["daemon_info", "open_session", "cdp_endpoint"];
        if endpoint == "cdp_endpoint" {
            assert!(output.status.success());
            assert_eq!(reply["session_id"], "fixture");
            assert!(reply["cdp"].is_object());
        } else {
            expected.push("close_session");
            assert!(!output.status.success());
            assert!(reply.get("recovery_digest").is_none());
            assert!(!String::from_utf8_lossy(&output.stdout).contains(&"a".repeat(64)));
            if survivors != 0 {
                assert_eq!(reply["error"]["code"], "cleanup_unconfirmed");
            } else if name == "mismatch" {
                assert!(
                    reply["error"]["message"]
                        .as_str()
                        .is_some_and(|s| s.contains("cleanup unconfirmed"))
                );
            }
        }
        assert_eq!(calls, expected);
    }
}

#[test]
fn router_serves_the_fleet_on_a_private_socket() {
    let home = Home::new("rtr");
    let fleet = home.fleet();
    let _daemon = home.daemon();
    let socket = home.root.join("hub/router.sock");
    let path = socket.to_str().expect("path").to_owned();
    let serve = ["router", "--fleet", &fleet, "--socket", &path];
    let mut router = home.serve(&serve, &["status", "--socket", &path]);
    let mode = |path: &Path| {
        std::fs::metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
    };
    assert_eq!(mode(&socket) & 0o777, 0o600);
    assert_eq!(mode(socket.parent().expect("parent")) & 0o777, 0o700);

    let status = home.json(&["--json", "--socket", &path, "targets", "list"]);
    assert_eq!(states(&status), [("asleep", "device_sleeping")]);
    // The caller is the configured device `spoke`, which the policy does not own.
    let open = [
        "--json",
        "--socket",
        &path,
        "session",
        "new",
        "--browser",
        "chrome-beta",
        "--profile",
        "p",
        "--device",
        "spoke",
    ];
    assert_eq!(home.json(&open)["error"]["code"], "unauthorized_caller");
    // A second router must not take the socket away.
    assert!(!home.run(&serve).status.success());
    assert!(home.run(&["status", "--socket", &path]).status.success());

    let pid = router.0.id().to_string();
    assert!(
        Command::new("kill")
            .arg(&pid)
            .status()
            .expect("kill")
            .success()
    );
    assert!(router.0.wait().expect("wait").success());
    assert!(!socket.exists());
}

#[test]
fn mcp_serves_local_and_fleet_targets_on_stdio() {
    let home = Home::new("mcp");
    let fleet = home.fleet();
    let _daemon = home.daemon();
    let call = |id: u32, name: &str, arguments: Value| {
        serde_json::json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        })
    };
    let target = serde_json::json!({"device": "spoke", "browser": "chrome-beta", "profile": "p"});
    let input: String = [
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        call(2, "targets_list", serde_json::json!({})),
        call(
            3,
            "session_new",
            serde_json::json!({"target": target, "session_label": "x"}),
        ),
    ]
    .iter()
    .map(|line| format!("{line}\n"))
    .collect();
    for (args, sleeping) in [
        (vec!["mcp"], false),
        (vec!["mcp", "--fleet", fleet.as_str()], true),
    ] {
        let output = home.pipe(&args, &input);
        assert!(output.status.success(), "{args:?}");
        let replies: Vec<Value> = String::from_utf8(output.stdout)
            .expect("UTF-8")
            .lines()
            .map(|line| serde_json::from_str(line).expect("JSON"))
            .collect();
        assert_eq!(replies.len(), 3, "{replies:?}");
        assert_eq!(
            replies[0]["result"]["serverInfo"]["name"],
            "oxi-browser-use"
        );
        assert_eq!(replies[1].to_string().contains("device_sleeping"), sleeping);
        // Authorized with the default caller and answered by the daemon.
        assert!(
            replies[2].to_string().contains("profile_not_connected"),
            "{replies:?}"
        );
    }
}

#[test]
fn mcp_local_refuses_owner_tabs_and_enforces_caller_identity() {
    let home = Home::new("mcploc");
    let fleet = home.fleet();
    let _daemon = home.daemon();
    let target = serde_json::json!({"device": "spoke", "browser": "chrome-beta", "profile": "p"});
    let input: String = [
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "owner_tab_attach",
                "arguments": {
                    "target": target,
                    "allowed_origin": "https://app.example",
                    "purpose": "inspect"
                }
            }
        }),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "session_new",
                "arguments": {
                    "target": target,
                    "caller": {
                        "caller_device": "spoofed-host",
                        "agent_id": "spoof",
                        "task_id": "t-spoof",
                        "scoped_ci_task": false
                    },
                    "session_label": "spoof"
                }
            }
        }),
    ]
    .iter()
    .map(|line| format!("{line}\n"))
    .collect();

    // 1. Both `--local` and direct socket mode omit & refuse owner-tab tools and block caller spoofing.
    for args in [vec!["mcp", "--local"], vec!["mcp"]] {
        let output = home.pipe(&args, &input);
        assert!(output.status.success(), "{args:?}");
        let replies: Vec<Value> = String::from_utf8(output.stdout)
            .expect("UTF-8")
            .lines()
            .map(|line| serde_json::from_str(line).expect("JSON"))
            .collect();
        assert_eq!(replies.len(), 3, "{replies:?}");
        let tool_names: Vec<&str> = replies[0]["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(!tool_names.contains(&"owner_tab_attach"), "{tool_names:?}");
        assert!(!tool_names.contains(&"owner_tab_detach"), "{tool_names:?}");
        assert!(!tool_names.contains(&"owner_tab_audit"), "{tool_names:?}");
        assert_eq!(replies[1]["result"]["isError"], true);
        assert_eq!(
            replies[1]["result"]["structuredContent"]["refusal"]["reason"],
            "mcp_owner_tabs_disabled"
        );
        assert_eq!(replies[2]["result"]["isError"], true);
        assert_eq!(
            replies[2]["result"]["structuredContent"]["refusal"]["reason"],
            "mcp_caller_mismatch"
        );
    }

    // 2. `--fleet` exposes owner-tab tools through HubRouter (which enforces CallerPolicy)
    //    and still enforces bound caller identity against spoofing.
    let output = home.pipe(&["mcp", "--fleet", fleet.as_str()], &input);
    assert!(output.status.success());
    let replies: Vec<Value> = String::from_utf8(output.stdout)
        .expect("UTF-8")
        .lines()
        .map(|line| serde_json::from_str(line).expect("JSON"))
        .collect();
    assert_eq!(replies.len(), 3, "{replies:?}");
    let tool_names: Vec<&str> = replies[0]["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(tool_names.contains(&"owner_tab_attach"), "{tool_names:?}");
    assert_eq!(replies[1]["result"]["isError"], true);
    assert_eq!(
        replies[1]["result"]["structuredContent"]["refusal"]["reason"],
        "owner_tab_access_not_granted"
    );
    assert_eq!(replies[2]["result"]["isError"], true);
    assert_eq!(
        replies[2]["result"]["structuredContent"]["refusal"]["reason"],
        "mcp_caller_mismatch"
    );
}

/// The browser is the parent process of its native host, also behind a wrapper script.
#[cfg(target_os = "linux")]
#[test]
fn bridge_reports_the_channel_of_its_parent_browser() {
    let home = Home::new("chn");
    let _daemon = home.daemon();
    let install = [
        "install",
        "--browser",
        "chrome-beta",
        "--extension-id",
        EXTENSION,
    ];
    assert!(home.run(&install).status.success());
    let browsers = ["chrome-beta", "chrome-unstable", "chrome"];
    for (index, directory) in browsers.into_iter().enumerate() {
        let browser = home.root.join("opt/google").join(directory).join("chrome");
        std::fs::create_dir_all(browser.parent().expect("parent")).expect("directory");
        // A shell under the path of the browser starts the host and stays its parent.
        let copied = Command::new("cp").arg("/bin/sh").arg(&browser).status();
        assert!(copied.expect("cp").success());
        let hello = serde_json::json!({
            "type": "hello", "protocol_version": 1, "extension_version": "0.1.0",
            "install_id": format!("i{index}"), "browser_channel": "chrome",
            "profile_key": directory, "capabilities": [],
        })
        .to_string();
        let direct = "\"$0\" \"$1\"; exit $?";
        let wrapped = "/bin/sh -c '\"$0\" \"$1\"; exit $?' \"$0\" \"$1\"; exit $?";
        let mut child = Command::new(&browser)
            .args(["-c", if index == 0 { wrapped } else { direct }])
            .arg(&home.binary)
            .arg(format!("chrome-extension://{EXTENSION}/"))
            .envs(
                home.command(&[])
                    .get_envs()
                    .filter_map(|(key, value)| Some((key, value?))),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("start browser");
        let mut stdin = child.stdin.take().expect("stdin");
        let length = u32::try_from(hello.len()).expect("length").to_ne_bytes();
        stdin.write_all(&length).expect("length");
        stdin.write_all(hello.as_bytes()).expect("hello");
        let expected = ["chrome-beta", "chrome-dev", "chrome"][index];
        let mut found = Value::Null;
        for _ in 0..200 {
            let status = home.json(&["--json", "status"]);
            found = status["targets"]
                .as_array()
                .expect("targets")
                .iter()
                .find(|target| target["target"]["profile"] == directory)
                .map_or(Value::Null, |target| target["target"]["browser"].clone());
            if !found.is_null() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(found, expected, "{directory}");
        drop(stdin);
        child.wait().expect("wait");
    }
}

#[test]
fn update_swaps_restarts_and_rolls_back() {
    use std::os::unix::fs::MetadataExt;

    let mut home = Home::new("upd");
    let installed = home.root.join("oxi-browser-use");
    let source = std::mem::replace(&mut home.binary, installed.clone());
    // Copying in a child keeps a writable descriptor out of concurrently started processes,
    // which would make the copy fail to start with "text file busy".
    let copied = Command::new("cp").arg(&source).arg(&installed).status();
    assert!(copied.expect("cp").success());
    let inode = |path: &Path| std::fs::metadata(path).expect("metadata").ino();
    let original = inode(&installed);

    // A binary that cannot identify itself is refused and leaves everything in place.
    let broken = home.root.join("broken");
    std::fs::write(&broken, "#!/bin/sh\nexit 0\n").expect("write");
    let broken = broken.to_str().expect("path");
    assert!(!home.run(&["update", "--binary", broken]).status.success());
    assert!(!home.run(&["update", "--rollback"]).status.success());
    assert_eq!(inode(&installed), original);

    let _daemon = home.daemon();
    let updated = home.json(&[
        "--json",
        "update",
        "--binary",
        source.to_str().expect("path"),
    ]);
    assert_eq!(updated["state"], "daemon_restarting");
    assert_ne!(inode(&installed), original);
    let previous = home.root.join("oxi-browser-use.previous");
    assert_eq!(inode(&previous), original);
    // The restarted daemon keeps its process and serves again.
    let mut serving = false;
    for _ in 0..200 {
        serving = home.run(&["status"]).status.success();
        if serving {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(serving);

    let current = inode(&installed);
    assert!(home.run(&["update", "--rollback"]).status.success());
    assert_eq!(inode(&previous), current);
}
