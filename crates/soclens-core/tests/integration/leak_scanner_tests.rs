use soclens_core::leak_scanner::{scan_diff_range, scan_repository, ScanMode};
use std::path::Path;
use std::process::Command;

fn run_git(root: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hookspath=/dev/null",
        ])
        .args(args)
        .current_dir(root)
        .status()
        .expect("invoke git");
    assert!(status.success(), "git {args:?} failed");
}

fn init_temp_repo() -> tempfile::TempDir {
    let dir = tempfile::TempDir::new().unwrap();
    let root = dir.path();
    run_git(root, &["init", "-q"]);
    run_git(root, &["config", "user.name", "Test User"]);
    run_git(root, &["config", "user.email", "test@example.com"]);
    std::fs::write(root.join(".gitignore"), "docs/api_specs/\n").unwrap();
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::write(root.join("docs/placeholder.txt"), "safe content\n").unwrap();
    run_git(root, &["add", ".gitignore", "docs/placeholder.txt"]);
    run_git(root, &["commit", "-q", "-m", "init"]);
    dir
}

#[test]
fn blocks_force_staged_api_spec_while_allowing_ignored_on_disk() {
    let dir = init_temp_repo();
    let root = dir.path();

    std::fs::create_dir_all(root.join("docs/api_specs")).unwrap();
    let spec_path = root.join("docs/api_specs/vendor_spec.json");
    std::fs::write(&spec_path, r#"{"openapi":"3.0.0"}"#).unwrap();

    // Ignored on disk: tracked scan passes cleanly and leaves file untouched.
    let clean = scan_repository(root, ScanMode::Tracked).unwrap();
    assert!(clean.is_empty(), "unexpected findings: {clean:?}");
    assert!(spec_path.is_file());

    // Force-staged: both staged and tracked scans must fail closed.
    run_git(root, &["add", "-f", "docs/api_specs/vendor_spec.json"]);

    let staged = scan_repository(root, ScanMode::Staged).unwrap();
    assert!(
        staged
            .iter()
            .any(|f| f.rule == "forbidden_sensitive_file"
                && f.path == "docs/api_specs/vendor_spec.json"),
        "expected staged forbidden_sensitive_file finding, got: {staged:?}"
    );

    let tracked = scan_repository(root, ScanMode::Tracked).unwrap();
    assert!(
        tracked
            .iter()
            .any(|f| f.rule == "forbidden_sensitive_file"
                && f.path == "docs/api_specs/vendor_spec.json"),
        "expected tracked forbidden_sensitive_file finding, got: {tracked:?}"
    );
}

#[test]
fn scan_diff_range_blocks_added_renamed_and_add_then_deleted_api_specs() {
    let dir = init_temp_repo();
    let root = dir.path();

    // 1. Direct commit of force-added api_specs file caught by scan_diff_range.
    std::fs::create_dir_all(root.join("docs/api_specs")).unwrap();
    std::fs::write(
        root.join("docs/api_specs/vendor_spec.json"),
        r#"{"openapi":"3.0.0"}"#,
    )
    .unwrap();
    run_git(root, &["add", "-f", "docs/api_specs/vendor_spec.json"]);
    run_git(root, &["commit", "-q", "-m", "add spec"]);

    let added = scan_diff_range(root, "HEAD~1..HEAD").unwrap();
    assert!(
        added
            .iter()
            .any(|f| f.rule == "forbidden_sensitive_file"
                && f.path == "docs/api_specs/vendor_spec.json"),
        "expected diff range finding for added spec, got: {added:?}"
    );

    // 2. Delete in next commit: multi-commit range must STILL catch the add-then-delete.
    run_git(root, &["rm", "-q", "docs/api_specs/vendor_spec.json"]);
    run_git(root, &["commit", "-q", "-m", "delete spec"]);

    let add_then_del = scan_diff_range(root, "HEAD~2..HEAD").unwrap();
    assert!(
        add_then_del
            .iter()
            .any(|f| f.rule == "forbidden_sensitive_file"
                && f.path == "docs/api_specs/vendor_spec.json"),
        "expected multi-commit diff range finding for add-then-delete, got: {add_then_del:?}"
    );

    // 3. Rename (`git mv`) into docs/api_specs/ must also be caught.
    std::fs::create_dir_all(root.join("docs/api_specs")).unwrap();
    run_git(
        root,
        &[
            "mv",
            "-f",
            "docs/placeholder.txt",
            "docs/api_specs/moved.json",
        ],
    );
    run_git(root, &["commit", "-q", "-m", "rename into api_specs"]);

    let renamed = scan_diff_range(root, "HEAD~1..HEAD").unwrap();
    assert!(
        renamed
            .iter()
            .any(|f| f.rule == "forbidden_sensitive_file" && f.path == "docs/api_specs/moved.json"),
        "expected diff range finding for rename into api_specs, got: {renamed:?}"
    );
}

#[cfg(unix)]
#[test]
fn blocks_symlinks_and_type_changes_targeting_forbidden_paths() {
    use std::os::unix::fs::symlink;

    let dir = init_temp_repo();
    let root = dir.path();

    // 0. Safe intra-repo symlink to non-forbidden file produces zero findings.
    symlink("placeholder.txt", root.join("docs/safe_link.txt")).unwrap();
    run_git(root, &["add", "docs/safe_link.txt"]);
    let safe_staged = scan_repository(root, ScanMode::Staged).unwrap();
    assert!(
        safe_staged.is_empty(),
        "unexpected findings: {safe_staged:?}"
    );
    run_git(root, &["commit", "-q", "-m", "add safe symlink"]);

    // 1. Directory symlink pointing to docs/api_specs (even without git add -f)
    symlink("api_specs", root.join("docs/specs_link")).unwrap();
    run_git(root, &["add", "docs/specs_link"]);

    let staged_dir_link = scan_repository(root, ScanMode::Staged).unwrap();
    assert!(
        staged_dir_link
            .iter()
            .any(|f| f.rule == "forbidden_sensitive_file" && f.path == "docs/specs_link"),
        "expected staged finding for directory symlink, got: {staged_dir_link:?}"
    );

    let tracked_dir_link = scan_repository(root, ScanMode::Tracked).unwrap();
    assert!(
        tracked_dir_link
            .iter()
            .any(|f| f.rule == "forbidden_sensitive_file" && f.path == "docs/specs_link"),
        "expected tracked finding for directory symlink, got: {tracked_dir_link:?}"
    );

    // 2. Dangling file symlink pointing into docs/api_specs/ + commit diff range
    symlink(
        "api_specs/vendor_spec.json",
        root.join("docs/spec_ref.json"),
    )
    .unwrap();
    run_git(root, &["add", "docs/spec_ref.json"]);
    run_git(root, &["commit", "-q", "-m", "add symlinks"]);

    let diff_symlinks = scan_diff_range(root, "HEAD~1..HEAD").unwrap();
    assert!(
        diff_symlinks
            .iter()
            .any(|f| f.rule == "forbidden_sensitive_file" && f.path == "docs/specs_link"),
        "expected diff finding for directory symlink, got: {diff_symlinks:?}"
    );
    assert!(
        diff_symlinks
            .iter()
            .any(|f| f.rule == "forbidden_sensitive_file" && f.path == "docs/spec_ref.json"),
        "expected diff finding for file symlink, got: {diff_symlinks:?}"
    );

    // 3. Type change (T): replace tracked regular file with symlink to docs/api_specs/
    std::fs::remove_file(root.join("docs/placeholder.txt")).unwrap();
    symlink(
        "api_specs/vendor_spec.json",
        root.join("docs/placeholder.txt"),
    )
    .unwrap();
    run_git(root, &["add", "docs/placeholder.txt"]);

    let staged_typechange = scan_repository(root, ScanMode::Staged).unwrap();
    assert!(
        staged_typechange
            .iter()
            .any(|f| f.rule == "forbidden_sensitive_file" && f.path == "docs/placeholder.txt"),
        "expected staged finding for type-change symlink, got: {staged_typechange:?}"
    );

    run_git(root, &["commit", "-q", "-m", "type change to symlink"]);
    let diff_typechange = scan_diff_range(root, "HEAD~1..HEAD").unwrap();
    assert!(
        diff_typechange
            .iter()
            .any(|f| f.rule == "forbidden_sensitive_file" && f.path == "docs/placeholder.txt"),
        "expected diff finding for type-change symlink, got: {diff_typechange:?}"
    );
}

#[cfg(unix)]
#[test]
fn scan_diff_range_blocks_r100_symlink_rename_add_delete_plusplus_and_chained_symlinks() {
    use std::os::unix::fs::symlink;

    let dir = init_temp_repo();
    let root = dir.path();

    // 1. 100%-similarity symlink rename (`git mv`) from safe location into `docs/`.
    std::fs::create_dir_all(root.join("other")).unwrap();
    symlink("api_specs/vendor_spec.json", root.join("other/link.json")).unwrap();
    run_git(root, &["add", "other/link.json"]);
    run_git(
        root,
        &["commit", "-q", "-m", "add safe symlink under other"],
    );

    run_git(root, &["mv", "other/link.json", "docs/link.json"]);
    run_git(root, &["commit", "-q", "-m", "rename symlink into docs"]);

    let r100 = scan_diff_range(root, "HEAD~1..HEAD").unwrap();
    assert!(
        r100.iter()
            .any(|f| f.rule == "forbidden_sensitive_file" && f.path == "docs/link.json"),
        "expected R100 symlink rename finding, got: {r100:?}"
    );

    // 2. Multi-commit symlink add-then-delete across HEAD~2..HEAD.
    symlink(
        "api_specs/ephemeral.json",
        root.join("docs/ephemeral_ref.json"),
    )
    .unwrap();
    run_git(root, &["add", "docs/ephemeral_ref.json"]);
    run_git(root, &["commit", "-q", "-m", "add forbidden symlink"]);

    run_git(root, &["rm", "-q", "docs/ephemeral_ref.json"]);
    run_git(root, &["commit", "-q", "-m", "remove forbidden symlink"]);

    let add_del_sym = scan_diff_range(root, "HEAD~2..HEAD").unwrap();
    assert!(
        add_del_sym
            .iter()
            .any(|f| f.rule == "forbidden_sensitive_file" && f.path == "docs/ephemeral_ref.json"),
        "expected multi-commit symlink add-then-delete finding, got: {add_del_sym:?}"
    );

    // 3. `++`-prefixed symlink target and `++`-prefixed leaked key in hunk.
    symlink(
        "++/../api_specs/vendor_spec.json",
        root.join("docs/sneaky_link"),
    )
    .unwrap();
    let fake_key = ["++", "sk-proj-", "abcdefghijklmnopqrstuvwxyz1234"].concat();
    std::fs::write(root.join("docs/plusplus.txt"), format!("{fake_key}\n")).unwrap();
    run_git(root, &["add", "docs/sneaky_link", "docs/plusplus.txt"]);
    run_git(
        root,
        &["commit", "-q", "-m", "add plusplus symlink and secret"],
    );

    let plusplus = scan_diff_range(root, "HEAD~1..HEAD").unwrap();
    assert!(
        plusplus
            .iter()
            .any(|f| f.rule == "forbidden_sensitive_file" && f.path == "docs/sneaky_link"),
        "expected finding for ++-prefixed symlink target, got: {plusplus:?}"
    );
    assert!(
        plusplus
            .iter()
            .any(|f| f.path == "docs/plusplus.txt" && f.rule != "forbidden_sensitive_file"),
        "expected secret finding for ++-prefixed hunk line, got: {plusplus:?}"
    );

    // 4. 2-hop chained symlink (`alias_dir -> docs`, `chained_ref.json -> alias_dir/api_specs/vendor_spec.json`).
    symlink("docs", root.join("alias_dir")).unwrap();
    symlink(
        "alias_dir/api_specs/vendor_spec.json",
        root.join("chained_ref.json"),
    )
    .unwrap();
    run_git(root, &["add", "alias_dir", "chained_ref.json"]);

    let staged_chained = scan_repository(root, ScanMode::Staged).unwrap();
    assert!(
        staged_chained
            .iter()
            .any(|f| f.rule == "forbidden_sensitive_file" && f.path == "chained_ref.json"),
        "expected staged finding for 2-hop chained symlink, got: {staged_chained:?}"
    );

    run_git(root, &["commit", "-q", "-m", "add 2-hop chained symlink"]);
    let diff_chained = scan_diff_range(root, "HEAD~1..HEAD").unwrap();
    assert!(
        diff_chained
            .iter()
            .any(|f| f.rule == "forbidden_sensitive_file" && f.path == "chained_ref.json"),
        "expected diff finding for 2-hop chained symlink, got: {diff_chained:?}"
    );
}

#[test]
fn staged_scan_reads_index_blob_not_worktree_and_checks_exact_scanner_paths() {
    let dir = tempfile::TempDir::new().unwrap();
    let root = dir.path();

    run_git(root, &["init", "-q"]);
    run_git(root, &["config", "user.email", "ci@example.com"]);
    run_git(root, &["config", "user.name", "CI"]);

    let fake_key = ["sk-proj-", "abcdefghijklmnopqrstuvwxyz1234"].concat();
    std::fs::write(
        root.join("staged_secret.rs"),
        format!("const K: &str = \"{fake_key}\";\n"),
    )
    .unwrap();
    run_git(root, &["add", "staged_secret.rs"]);

    // Overwrite working tree with clean content without re-staging.
    std::fs::write(
        root.join("staged_secret.rs"),
        "const K: &str = \"clean\";\n",
    )
    .unwrap();

    let staged = scan_repository(root, ScanMode::Staged).unwrap();
    assert!(
        staged.iter().any(|f| f.path == "staged_secret.rs"),
        "expected staged scan to read index blob, not clean worktree; got: {staged:?}"
    );

    // Suffix-spoofed scanner path must NOT bypass secret scanning.
    let mut spoofed = Vec::new();
    soclens_core::leak_scanner::scan_text_content(
        "crates/evil/src/leak_scanner.rs",
        &fake_key,
        &[],
        &mut spoofed,
    );
    assert!(
        !spoofed.is_empty(),
        "suffix-spoofed leak_scanner.rs path must be scanned"
    );

    // Forbidden filenames: vault.enc.json (*.enc.json) and db_backend.json.
    std::fs::write(root.join("vault.enc.json"), "{}").unwrap();
    std::fs::write(root.join("db_backend.json"), "{}").unwrap();
    run_git(root, &["add", "vault.enc.json", "db_backend.json"]);
    let staged_forbidden = scan_repository(root, ScanMode::Staged).unwrap();
    assert!(
        staged_forbidden
            .iter()
            .any(|f| f.rule == "forbidden_sensitive_file" && f.path == "vault.enc.json"),
        "expected vault.enc.json to be forbidden, got: {staged_forbidden:?}"
    );
    assert!(
        staged_forbidden
            .iter()
            .any(|f| f.rule == "forbidden_sensitive_file" && f.path == "db_backend.json"),
        "expected db_backend.json to be forbidden, got: {staged_forbidden:?}"
    );
}
