//! Windows-only regression tests for the handle-relative confinement in `win_fs`.
#![cfg(windows)]

use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use icy_canon::{CanonError, ConfinedFileExecutor, FsConfinement};
use tempfile::TempDir;

/// Creates a junction, which needs no special privilege.
fn junction(link: &Path, target: &Path) -> bool {
    Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .is_ok_and(|out| out.status.success())
        // Wine reports success without creating anything.
        && std::fs::symlink_metadata(link).is_ok_and(|m| m.file_type().is_symlink())
}

fn workspace() -> (TempDir, std::path::PathBuf, std::path::PathBuf) {
    let base = TempDir::new().expect("temp base");
    let root = base.path().join("Work Space");
    let outside = base.path().join("outside");
    std::fs::create_dir_all(root.join("Sub")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(root.join("Sub").join("Notes.txt"), b"inside").unwrap();
    std::fs::write(outside.join("secret.txt"), b"outside").unwrap();
    (base, root, outside)
}

#[test]
fn every_spelling_of_a_file_has_one_canonical_path() {
    let (_base, root, _) = workspace();
    let fs = FsConfinement::new([&root]).unwrap();
    let expected = format!("{}/Sub/Notes.txt", fs.roots()[0].canonical_str());
    assert!(!expected.contains('\\'));

    let abs = root.join("Sub").join("Notes.txt");
    let abs = abs.to_str().unwrap();
    for spelling in [
        "Sub/Notes.txt".to_owned(),
        "sub\\NOTES.TXT".to_owned(),
        ".\\Sub/notes.txt".to_owned(),
        abs.to_owned(),
        abs.to_lowercase(),
        abs.replace('\\', "/"),
        expected.clone(),
    ] {
        let resolved = fs
            .resolve_path(&spelling)
            .unwrap_or_else(|e| panic!("{spelling}: {e}"));
        assert_eq!(resolved.canonical, expected, "{spelling}");
    }
}

#[test]
fn names_that_win32_rewrites_are_refused() {
    let (_base, root, outside) = workspace();
    let fs = FsConfinement::new([&root]).unwrap();
    let exec = ConfinedFileExecutor::new(&fs);
    let outside = outside.join("secret.txt");
    let verbatim = format!(r"\\?\{}", root.join("Sub").join("Notes.txt").display());
    let slash_traversal = format!("{}/../outside/secret.txt", root.display());
    let back_traversal = format!(r"{}\..\outside\secret.txt", root.display());
    for attack in [
        "Sub/Notes.txt.",
        "Sub/Notes.txt ",
        "Sub/Notes.txt:hidden",
        "Sub/Notes.txt::$DATA",
        "Sub:$I30:$INDEX_ALLOCATION/Notes.txt",
        "CON",
        "nul.txt",
        "Sub/com1",
        "Sub/LPT9.log",
        "COM\u{b9}",
        "aux .txt",
        "what?.txt",
        r"..\outside\secret.txt",
        r"Sub\..\..\outside\secret.txt",
        r"\Windows\win.ini",
        "/Windows/win.ini",
        "C:Notes.txt",
        r"\\localhost\C$\Windows\win.ini",
        r"\\.\PhysicalDrive0",
        r"\\?\GLOBALROOT\Device",
        r"C:\Windows\win.ini",
        &verbatim,
        &slash_traversal,
        &back_traversal,
        outside.to_str().unwrap(),
    ] {
        assert!(fs.resolve_path(attack).is_err(), "resolve {attack:?}");
        assert!(exec.read_confined_bytes(attack).is_err(), "read {attack:?}");
        assert!(
            exec.write_confined_bytes_atomic(attack, b"x").is_err(),
            "write {attack:?}"
        );
    }
    assert_eq!(std::fs::read(outside).unwrap(), b"outside");
    assert_eq!(
        std::fs::read(root.join("Sub").join("Notes.txt")).unwrap(),
        b"inside"
    );
}

#[test]
fn junctions_are_never_followed() {
    let (_base, root, outside) = workspace();
    if !junction(&root.join("escape"), &outside) {
        assert!(
            std::env::var_os("CI").is_none(),
            "CI must be able to create junctions"
        );
        eprintln!("skipped: this system cannot create junctions");
        return;
    }
    assert!(junction(&root.join("inner"), &root.join("Sub")));
    let fs = FsConfinement::new([&root]).unwrap();
    let exec = ConfinedFileExecutor::new(&fs);
    for path in [
        "escape",
        "escape/secret.txt",
        "escape/new.txt",
        "inner/Notes.txt",
    ] {
        let err = fs.resolve_path(path).unwrap_err();
        assert!(
            matches!(err, CanonError::SymlinkNotAllowed { .. }),
            "{path}: {err:?}"
        );
        assert!(exec.read_confined_bytes(path).is_err(), "{path}");
        assert!(
            exec.write_confined_bytes_atomic(path, b"pwned").is_err(),
            "{path}"
        );
    }
    assert_eq!(
        std::fs::read(outside.join("secret.txt")).unwrap(),
        b"outside"
    );
    assert!(!outside.join("new.txt").exists());
}

#[test]
fn swapping_a_directory_for_a_junction_never_escapes() {
    let (_base, root, outside) = workspace();
    let slot = root.join("race");
    if !junction(&slot, &outside) {
        assert!(
            std::env::var_os("CI").is_none(),
            "CI must be able to create junctions"
        );
        eprintln!("skipped: this system cannot create junctions");
        return;
    }
    // Two prepared directories trade places, which is much faster than creating links.
    let link = root.join("race_link");
    std::fs::rename(&slot, &link).unwrap();
    let real = root.join("race_real");
    std::fs::create_dir(&real).unwrap();
    std::fs::write(real.join("secret.txt"), b"inside").unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let racer = {
        let (stop, slot) = (Arc::clone(&stop), slot.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                for dir in [&real, &link] {
                    if std::fs::rename(dir, &slot).is_ok() {
                        while std::fs::rename(&slot, dir).is_err() && !stop.load(Ordering::Relaxed)
                        {
                        }
                    }
                }
            }
        })
    };

    let fs = FsConfinement::new([&root]).unwrap();
    let exec = ConfinedFileExecutor::new(&fs);
    for _ in 0..2000 {
        if let Ok((_, bytes)) = exec.read_confined_bytes("race/secret.txt") {
            assert_eq!(bytes, b"inside");
        }
        let _ = exec.write_confined_bytes_atomic("race/planted.txt", b"x");
    }
    stop.store(true, Ordering::Relaxed);
    racer.join().unwrap();
    assert!(!outside.join("planted.txt").exists());
}
