//! Windows-only checks for credential paths written with backslashes.
#![cfg(windows)]

use icy_canon::is_sensitive_path;

#[test]
fn credential_files_are_recognised_in_every_spelling() {
    for path in [
        r"C:\Users\dev\.ssh\id_rsa",
        r"C:\Users\dev\.ssh\config",
        r"C:/Users/dev\.aws/config",
        r"\\?\C:\Users\dev\project\.env",
        r"C:\Users\dev\project\.env::$DATA",
        r"C:\Users\dev\project\.env. ",
        r"C:id_rsa",
        r"C:\Windows\System32\config\SAM",
        r"C:\Users\dev\AppData\Roaming\GitHub CLI\hosts.yml",
    ] {
        assert!(is_sensitive_path(path), "{path}");
    }
    for path in [r"C:\Users\dev\project\main.rs", "C:", "a€", ""] {
        assert!(!is_sensitive_path(path), "{path}");
    }
}
