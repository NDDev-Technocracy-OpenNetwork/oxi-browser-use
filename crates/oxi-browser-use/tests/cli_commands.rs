//! Tests of the installed binary in an isolated home directory.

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
        let child = self
            .command(&["daemon"])
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start daemon");
        let daemon = Daemon(child);
        for _ in 0..200 {
            if self.run(&["status"]).status.success() {
                return daemon;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("daemon did not start");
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
    let revoke: Vec<&str> = ["--json", "revoke"].into_iter().chain(profile).collect();
    assert_eq!(home.json(&revoke)["drained_sessions"], 0);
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
