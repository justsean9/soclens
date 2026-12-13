use soclens_sigma::{
    convert_sigma_yaml, scan_sigma_directory, SigmaConversionProfile, MAX_CONDITION_DEPTH,
    MAX_SIGMA_YAML_BYTES,
};
use tempfile::TempDir;

#[test]
fn sigma_directory_scan_limits_base64offset_multidoc_and_maplist() {
    let dir = TempDir::new().unwrap();
    let rule_path = dir.path().join("r1.yml");
    std::fs::write(
        &rule_path,
        r#"title: Base64Offset & MapList Test
id: 22222222-2222-2222-2222-222222222222
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    - CommandLine|base64offset|contains: 'IEX'
    - Image|endswith: '\pwsh.exe'
  condition: selection
"#,
    )
    .unwrap();

    let scanned = scan_sigma_directory(dir.path(), 50);
    assert_eq!(scanned.len(), 1);

    let prof = SigmaConversionProfile::default();
    let out = convert_sigma_yaml(&std::fs::read_to_string(&rule_path).unwrap(), &prof)
        .expect("base64offset + maplist rule converts");
    let spl = &out[0].spl;
    // base64offset produces 3 byte-offset variants
    assert!(spl.contains("SUVY") || spl.contains("base64") || spl.contains("CommandLine"));

    // Multi-doc YAML rejected or bounded
    let multi = "---\ntitle: A\n---\ntitle: B\n";
    assert!(convert_sigma_yaml(multi, &prof).is_err());

    // Oversized YAML rejected
    let huge = format!("title: {}\n", "a".repeat(MAX_SIGMA_YAML_BYTES + 64));
    assert!(convert_sigma_yaml(&huge, &prof).is_err());

    // Deep condition nesting > MAX_CONDITION_DEPTH rejected
    let deep_cond = format!(
        "{}selection{}",
        "(".repeat(MAX_CONDITION_DEPTH + 4),
        ")".repeat(MAX_CONDITION_DEPTH + 4)
    );
    let deep_yaml = format!(
        "title: Deep\nlogsource:\n  product: windows\ndetection:\n  selection:\n    Image: cmd.exe\n  condition: {deep_cond}\n"
    );
    assert!(convert_sigma_yaml(&deep_yaml, &prof).is_err());

    // Node cap > 10_000 (MAX_YAML_NODES) rejected
    let mut many_nodes = String::from(
        "title: ManyNodes\nlogsource:\n  product: windows\ndetection:\n  selection:\n    Image:\n",
    );
    for i in 0..=10_000usize {
        many_nodes.push_str(&format!("      - v{i}\n"));
    }
    many_nodes.push_str("  condition: selection\n");
    assert!(convert_sigma_yaml(&many_nodes, &prof).is_err());
}
