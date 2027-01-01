//! What the app and its `--mcp` helper share: the private line between them,
//! the log of what agents did, and the prompt that connects an agent.

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// One question from the helper. Hanging up cancels it.
#[derive(Serialize, Deserialize)]
pub struct Request {
    pub code: String,
    pub agent: String,
    /// Empty when the agent only introduces itself.
    #[serde(default)]
    pub tool: String,
    #[serde(default)]
    pub args: Value,
}

/// The line's name. Each data folder has its own, like the app itself.
pub fn pipe_name(folder: &Path) -> String {
    format!(r"\\.\pipe\D-VNC-agents-{}", &digest(&folder.to_string_lossy().to_lowercase())[..24])
}

pub fn digest(text: &str) -> String {
    Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// A new connection code: 128 random bits.
pub fn new_code() -> String {
    let mut bytes = [0u8; 16];
    let status = unsafe {
        windows::Win32::Security::Cryptography::BCryptGenRandom(
            None,
            &mut bytes,
            windows::Win32::Security::Cryptography::BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    assert!(status.is_ok(), "Windows has no random numbers to give");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Makes text from an agent safe to show: nothing invisible, nothing that
/// turns the reading direction around.
pub fn plain(text: &str, most: usize) -> String {
    let odd = |c: char| {
        (c.is_control() && c != '\n')
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{ad}' | '\u{e0000}'..='\u{e007f}')
    };
    let mut out: String = text
        .chars()
        .filter(|c| *c != '\r')
        .take(most)
        .map(|c| {
            if c == '\t' {
                ' '
            } else if odd(c) {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect();
    if text.chars().filter(|c| *c != '\r').count() > most {
        out.push('…');
    }
    out
}

/// "claude-code" -> "Claude Code"
pub fn agent_name(given: &str) -> String {
    let words = plain(&given.replace(['-', '_', '\n'], " "), 40);
    let name = words
        .split_whitespace()
        .map(|w| {
            let mut c = w.chars();
            c.next().map(|f| f.to_uppercase().chain(c).collect::<String>()).unwrap_or_default()
        })
        .collect::<Vec<_>>()
        .join(" ");
    if name.is_empty() { "An agent".into() } else { name }
}

/// What to paste to an agent so that it connects itself.
pub fn prompt(exe: &Path, code: &str) -> String {
    let exe = exe.display().to_string();
    let config = json!({ "mcpServers": { "d-vnc": { "command": exe, "args": ["--mcp", code] } } });
    format!(
        "Please connect yourself to my Raspberry Pis through D-VNC, an app on this Windows PC. D-VNC has a local MCP \
         server (stdio). Add it to your own MCP settings for my user account, so it works in every project.\n\n\
         If you are Claude Code, run this:\n\
         claude mcp add --scope user d-vnc -- \"{exe}\" --mcp {code}\n\n\
         If you are another agent, add this to your MCP settings in the format you use:\n{}\n\n\
         Then connect to it. Tell me if I need to restart you or open a new chat first. D-VNC will show me a question \
         when you connect, and I will confirm it there. After that, call list_pis and tell me which Pis you can reach.\n\n\
         The code above is only for you. Don't share it or save it anywhere else.",
        serde_json::to_string_pretty(&config).unwrap_or_default()
    )
}

// ------------------------------------------------------------------- log

/// One thing an agent did, or tried to.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Deed {
    pub at: DateTime<Local>,
    pub agent: String,
    pub pi: String,
    pub what: String,
    pub result: String,
}

const KEEP: usize = 1000;

fn log_file(folder: &Path) -> PathBuf {
    folder.join("agent-log.jsonl")
}

pub fn log(folder: &Path, deed: &Deed) -> Result<()> {
    let mut line = serde_json::to_string(deed)?;
    line.push('\n');
    let mut file = std::fs::OpenOptions::new().create(true).append(true).open(log_file(folder))?;
    file.write_all(line.as_bytes()).context("Could not write to the agent log")
}

/// The newest entries first. A log that has grown long is shortened.
pub fn read_log(folder: &Path, most: usize) -> Vec<Deed> {
    let text = std::fs::read_to_string(log_file(folder)).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() > KEEP * 2 {
        let kept = lines[lines.len() - KEEP..].join("\n") + "\n";
        crate::store::write_atomic(&log_file(folder), kept.as_bytes()).ok();
    }
    lines.iter().rev().filter_map(|l| serde_json::from_str(l).ok()).take(most).collect()
}

pub fn clear_log(folder: &Path) -> Result<()> {
    match std::fs::remove_file(log_file(folder)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).context("Could not clear the log"),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_text() {
        assert_eq!(agent_name("claude-code"), "Claude Code");
        assert_eq!(agent_name(" \n"), "An agent");
        assert_eq!(plain("a\u{202e}b\x1b[2Jc\nd", 99), "a\u{fffd}b\u{fffd}[2Jc\nd");
        assert_eq!(plain("abcdef", 3), "abc…");
        assert!(new_code().len() == 32 && new_code() != new_code());
        let p = prompt(Path::new(r"C:\Some Folder\D-VNC.exe"), "abc");
        assert!(p.contains(r#""C:\Some Folder\D-VNC.exe" --mcp abc"#) && p.contains(r#""C:\\Some Folder\\D-VNC.exe""#));
    }

    #[test]
    fn keeps_a_log() {
        let folder = std::env::temp_dir().join(format!("dvnc-log-{}", new_code()));
        std::fs::create_dir_all(&folder).unwrap();
        let deed = |n: usize| Deed {
            at: Local::now(),
            agent: "A".into(),
            pi: "P".into(),
            what: format!("line\n{n}"),
            result: "Done".into(),
        };
        for n in 0..3 {
            log(&folder, &deed(n)).unwrap();
        }
        let seen = read_log(&folder, 2);
        assert!(seen.len() == 2 && seen[0].what == "line\n2");
        clear_log(&folder).unwrap();
        clear_log(&folder).unwrap();
        assert!(read_log(&folder, 9).is_empty());
        std::fs::remove_dir_all(folder).unwrap();
    }
}
