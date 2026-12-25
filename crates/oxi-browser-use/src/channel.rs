//! Release channel of the browser that started this native host.
//!
//! An extension sees only the brand, so every Google Chrome build reports `chrome`. The parent
//! process shows which build it is.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use oxi_browser_use_contract::BrowserChannel;

use crate::install::Platform;

/// Shells that may stand between the browser and this binary in a wrapper script.
const SHELLS: [&str; 6] = ["sh", "bash", "dash", "zsh", "ksh", "busybox"];
const MAX_WRAPPERS: usize = 4;
const USER_DATA_FLAG: &[u8] = b"--user-data-dir=";

/// Process that may be the browser.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Process {
    parent: u32,
    executable: PathBuf,
    user_data_dir: Option<PathBuf>,
}

impl Process {
    /// Prefer the executable path first, falling back to `--user-data-dir` only when the
    /// executable path does not identify a channel (matching standard browser installation or
    /// channel profile directory names).
    fn channel(&self) -> Option<BrowserChannel> {
        channel_of_path(&self.executable)
            .or_else(|| self.user_data_dir.as_deref().and_then(channel_of_path))
    }

    fn is_shell(&self) -> bool {
        self.executable
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| SHELLS.contains(&name))
    }
}

/// Refine the channel an extension reported with evidence from the launching browser.
///
/// Only the generic answers `chrome` and `chromium` are refined. Without evidence the report
/// stands.
#[must_use]
pub fn resolve_channel(reported: BrowserChannel) -> BrowserChannel {
    if !is_generic(reported) {
        return reported;
    }
    launching_browser()
        .and_then(|browser| browser.channel())
        .unwrap_or(reported)
}

const fn is_generic(channel: BrowserChannel) -> bool {
    matches!(channel, BrowserChannel::Chrome | BrowserChannel::Chromium)
}

fn launching_browser() -> Option<Process> {
    let mut process = inspect(std::os::unix::process::parent_id())?;
    for _ in 0..MAX_WRAPPERS {
        if !process.is_shell() {
            break;
        }
        process = inspect(process.parent)?;
    }
    Some(process)
}

fn inspect(pid: u32) -> Option<Process> {
    match Platform::current() {
        Platform::Linux => inspect_proc(&Path::new("/proc").join(pid.to_string())),
        Platform::MacOs => inspect_ps(pid),
    }
}

fn inspect_proc(dir: &Path) -> Option<Process> {
    let stat = std::fs::read_to_string(dir.join("stat")).ok()?;
    let arguments = std::fs::read(dir.join("cmdline")).unwrap_or_default();
    Some(Process {
        parent: parent_from_stat(&stat)?,
        executable: std::fs::read_link(dir.join("exe")).ok()?,
        user_data_dir: user_data_dir(&arguments),
    })
}

/// The command name in parentheses may itself contain spaces and parentheses.
fn parent_from_stat(stat: &str) -> Option<u32> {
    let (_, fields) = stat.rsplit_once(')')?;
    fields.split_whitespace().nth(1)?.parse().ok()
}

fn user_data_dir(arguments: &[u8]) -> Option<PathBuf> {
    arguments
        .split(|byte| *byte == 0)
        .find_map(|argument| argument.strip_prefix(USER_DATA_FLAG))
        .map(|dir| PathBuf::from(OsStr::from_bytes(dir)))
}

/// macOS has no `/proc`; `comm` is the full path of the executable there.
fn inspect_ps(pid: u32) -> Option<Process> {
    let output = Command::new("/bin/ps")
        .args(["-ww", "-o", "ppid=,comm=", "-p", &pid.to_string()])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    parse_ps(std::str::from_utf8(&output.stdout).ok()?)
}

fn parse_ps(line: &str) -> Option<Process> {
    let (parent, executable) = line.trim().split_once(char::is_whitespace)?;
    Some(Process {
        parent: parent.parse().ok()?,
        executable: PathBuf::from(executable.trim_start()),
        user_data_dir: None,
    })
}

/// Recognize an installation or profile directory. The innermost known name decides.
fn channel_of_path(path: &Path) -> Option<BrowserChannel> {
    let names: Vec<String> = path
        .iter()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .collect();
    (0..names.len()).rev().find_map(|index| {
        let name = names[index].as_str();
        let vendor = index.checked_sub(1).map(|parent| names[parent].as_str());
        channel_of_name(name.strip_suffix(".app").unwrap_or(name), vendor)
    })
}

fn channel_of_name(name: &str, vendor: Option<&str>) -> Option<BrowserChannel> {
    // `/opt/google/chrome-beta` and `~/Library/Application Support/Google/Chrome Beta`.
    if vendor == Some("google") {
        match name {
            "chrome" => return Some(BrowserChannel::Chrome),
            "chrome-beta" | "chrome beta" => return Some(BrowserChannel::ChromeBeta),
            "chrome-unstable" | "chrome dev" => return Some(BrowserChannel::ChromeDev),
            "chrome-canary" | "chrome canary" => return Some(BrowserChannel::ChromeCanary),
            "chrome for testing" => return Some(BrowserChannel::ChromeForTesting),
            _ => {}
        }
    }
    match name {
        "google-chrome" | "google chrome" => Some(BrowserChannel::Chrome),
        "google-chrome-beta" | "google chrome beta" => Some(BrowserChannel::ChromeBeta),
        "google-chrome-unstable" | "google chrome dev" => Some(BrowserChannel::ChromeDev),
        "google-chrome-canary" | "google chrome canary" => Some(BrowserChannel::ChromeCanary),
        // The last three are the directories of the official Chrome for Testing archives.
        "google-chrome-for-testing"
        | "google chrome for testing"
        | "chrome-linux64"
        | "chrome-mac-arm64"
        | "chrome-mac-x64" => Some(BrowserChannel::ChromeForTesting),
        "chromium" | "chromium-browser" => Some(BrowserChannel::Chromium),
        "msedge" | "microsoft-edge" | "microsoft edge" => Some(BrowserChannel::Edge),
        "brave.com" | "bravesoftware" | "brave-browser" | "brave browser" => {
            Some(BrowserChannel::Brave)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installations_and_profiles_name_their_channel() {
        for (path, expected) in [
            (
                "/opt/google/chrome-beta/chrome",
                Some(BrowserChannel::ChromeBeta),
            ),
            // A package upgrade replaces the binary of a running browser.
            (
                "/opt/google/chrome-beta/chrome (deleted)",
                Some(BrowserChannel::ChromeBeta),
            ),
            ("/opt/google/chrome/chrome", Some(BrowserChannel::Chrome)),
            (
                "/opt/google/chrome-unstable/chrome",
                Some(BrowserChannel::ChromeDev),
            ),
            (
                "/opt/google/chrome-canary/chrome",
                Some(BrowserChannel::ChromeCanary),
            ),
            ("/usr/lib/chromium/chromium", Some(BrowserChannel::Chromium)),
            (
                "/snap/chromium/1/usr/lib/chromium-browser/chrome",
                Some(BrowserChannel::Chromium),
            ),
            ("/opt/microsoft/msedge/msedge", Some(BrowserChannel::Edge)),
            ("/opt/brave.com/brave/brave", Some(BrowserChannel::Brave)),
            (
                "/cache/chromium-1260/chrome-linux64/chrome",
                Some(BrowserChannel::ChromeForTesting),
            ),
            (
                "/Applications/Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta",
                Some(BrowserChannel::ChromeBeta),
            ),
            (
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                Some(BrowserChannel::Chrome),
            ),
            (
                "/Users/u/Library/Application Support/Google/Chrome Beta",
                Some(BrowserChannel::ChromeBeta),
            ),
            (
                "/home/u/.config/google-chrome-beta",
                Some(BrowserChannel::ChromeBeta),
            ),
            // The innermost name wins over directories around the installation.
            (
                "/home/chromium/opt/google/chrome-beta/chrome",
                Some(BrowserChannel::ChromeBeta),
            ),
            ("/usr/bin/cargo", None),
            ("/srv/chrome-beta-notes/chrome", None),
        ] {
            assert_eq!(channel_of_path(Path::new(path)), expected, "{path}");
        }
    }

    #[test]
    fn executable_outranks_the_profile_directory() {
        let process = |executable: &str| Process {
            parent: 1,
            executable: executable.into(),
            user_data_dir: Some("/home/u/.config/google-chrome-beta".into()),
        };
        assert_eq!(
            process("/opt/google/chrome/chrome").channel(),
            Some(BrowserChannel::Chrome)
        );
        assert_eq!(
            process("/srv/build/out/chrome").channel(),
            Some(BrowserChannel::ChromeBeta)
        );
    }

    #[test]
    fn specific_reports_are_not_refined() {
        for channel in crate::install::ALL_CHANNELS {
            if !is_generic(channel) {
                assert_eq!(resolve_channel(channel), channel);
            }
        }
    }

    #[test]
    fn process_listings_are_parsed() {
        assert_eq!(parent_from_stat("42 (odd ) name) S 7 42 42 0 -1"), Some(7));
        assert_eq!(parent_from_stat("garbage"), None);
        assert_eq!(
            user_data_dir(b"chrome\0--user-data-dir=/tmp/p q\0--headless\0"),
            Some("/tmp/p q".into())
        );
        assert_eq!(user_data_dir(b"chrome\0"), None);
        let parsed = parse_ps("  501 /Applications/Google Chrome Beta.app/Contents/MacOS/x\n");
        assert_eq!(parsed.as_ref().map(|process| process.parent), Some(501));
        assert_eq!(
            parsed.and_then(|process| process.channel()),
            Some(BrowserChannel::ChromeBeta)
        );
    }

    #[test]
    fn own_parent_is_visible() {
        let parent = inspect(std::os::unix::process::parent_id()).expect("parent process");
        assert!(parent.executable.file_name().is_some());
    }
}
