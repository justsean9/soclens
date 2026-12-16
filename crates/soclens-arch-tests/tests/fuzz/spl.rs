use proptest::prelude::*;
use soclens_connectors::splunk::{
    validate_readonly_spl, validate_spl_time_bound, validate_splunk_app, MAX_SPL_QUERY_BYTES,
};

#[test]
fn spl_guard_blocks_all_adversarial_bypasses_and_allows_readonly() {
    let blocked_commands = [
        "sendalert",
        "map",
        "savedsearch",
        "loadjob",
        "rest",
        "runshellscript",
        "outputtext",
        "tscollect",
        "meventcollect",
        "stash",
        "summaryindex",
        "dbxoutput",
        "dbxquery",
        "sichart",
        "sistats",
        "sirare",
        "sitimechart",
        "sitop",
        "collect",
        "outputlookup",
        "outputcsv",
        "delete",
        "sendemail",
        "script",
        "run",
        "crawl",
        "dump",
        "mcollect",
    ];

    for cmd in blocked_commands {
        let upper = cmd.to_ascii_uppercase();
        let variants = [
            format!("index=main | {cmd} arg=1"),
            format!("| {cmd} arg=1"),
            format!("index=main | {upper} arg=1"),
            format!("{cmd} arg=1"),
            format!("index=main | ```harmless comment``` {cmd} arg=1"),
            format!("index=main [ | {cmd} arg=1 ] | head 5"),
        ];
        for q in variants {
            assert!(
                validate_readonly_spl(&q).is_err(),
                "SPL guard MUST block '{q}'"
            );
        }
    }

    let extra_bypasses = [
        "index=main | `````` delete",
        "index=main | ```unclosed comment",
        "```only a comment```",
        "index=main [ search index=x [ search index=y | rest /services/server/info ] ]",
        "index=main [ search index=x | fields host ] [ | outputlookup out.csv ]",
        "index=main [ search index=x",
        "index=main ] | stats count",
        "index=main `non_allowlisted_macro` | head 5",
        "index=main `custom_exec(arg1)` | stats count",
        "index=main [ `evil_sub_macro` ]",
        "index=main `unclosed_macro",
        "index=main msg=\"escaped backslash \\\\\" | delete",
        "index=main msg=\"unterminated string | stats count",
        "index=main \x00 | stats count",
        "index=main earliest=0 | head 5",
        "index=main earliest=\"0\" | head 5",
        "index=main earliest=all | head 5",
        "index=main earliest=alltime | head 5",
        "index=main latest=0 | head 5",
        "index=main earliest=-366d | head 5",
        "index=main earliest=-2y | head 5",
        "index=main earliest=-53w | head 5",
        // Backtick/quote parser differential and macro metacharacter bypasses
        "index=main `drop_dm_object_name(\")` | delete `drop_dm_object_name(\")`",
        "index=main `notable(\")` | outputlookup out.csv `notable(\")`",
        "index=main `drop_dm_object_name(')` | delete",
        "index=main `summariesonly(|)` | stats count",
        "index=main `drop_dm_object_name(a[b])` | head 5",
        // Small-epoch, zero-padded, absolute old timestamp, and spaced time-bound bypasses
        "index=main earliest=1 | head 5",
        "index=main earliest=00 | head 5",
        "index=main earliest=1970-01-01T00:00:00 | head 5",
        "index=main earliest=2020-01-01T00:00:00Z | head 5",
        "index=main earliest = 0 | head 5",
        "index=main earliest = -999d | head 5",
        "index=main latest = 0 | head 5",
    ];
    for q in extra_bypasses {
        assert!(
            validate_readonly_spl(q).is_err(),
            "SPL guard MUST reject bypass '{q}'"
        );
    }

    let deep_sub = format!(
        "index=main {}search a=1{}",
        "[ ".repeat(10),
        " ]".repeat(10)
    );
    assert!(validate_readonly_spl(&deep_sub).is_err());
    let oversized = format!("index=main {}", "a".repeat(MAX_SPL_QUERY_BYTES + 1));
    assert!(validate_readonly_spl(&oversized).is_err());

    for bad_time in [
        "0",
        "00",
        "000",
        "1",
        "1970-01-01T00:00:00",
        "2020-01-01T00:00:00Z",
        "all",
        "alltime",
        "-366d",
        "-2y",
        "-10000h",
        "-53w",
        "",
        "-24h;drop",
    ] {
        assert!(
            validate_spl_time_bound(bad_time, "earliest").is_err(),
            "Expected time bound '{bad_time}' to be rejected"
        );
    }
    for bad_app in [
        "../admin", "a/b", r"a\b", "app?x=1", "app#frag", "", ".", "..",
    ] {
        assert!(validate_splunk_app(bad_app).is_err());
    }

    for (case, cmd) in blocked_commands.iter().enumerate() {
        let poisoned = format!("index=main | head 1 | ```fuzz{case}``` {cmd} x=1");
        assert!(
            validate_readonly_spl(&poisoned).is_err(),
            "Fuzz case {case} must block '{poisoned}'"
        );
    }

    let valid_queries = [
        "index=main earliest=-24h latest=now | stats count by host",
        "| tstats `summariesonly` count from datamodel=Endpoint.Processes where Processes.process=\"*whoami*\" by Processes.dest",
        "`notable` | head 25",
        "index=main [ search index=auth status=fail | fields user ] | stats count by user",
        "index=main msg=\"literal | delete | outputlookup\" | table _time host msg",
        "index=main msg=\"escaped quote \\\" | delete\" | head 10",
        "| makeresults count=5 | eval msg=\"ok\" | table _time msg",
    ];
    for q in valid_queries {
        assert!(
            validate_readonly_spl(q).is_ok(),
            "Valid read-only SPL must pass: {q}"
        );
    }
    assert!(validate_spl_time_bound("-24h", "earliest").is_ok());
    assert!(validate_spl_time_bound("-30d@d", "earliest").is_ok());
    assert!(validate_splunk_app("SplunkEnterpriseSecuritySuite").is_ok());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn proptest_spl_guard_blocks_piped_write_commands_after_comments(
        prefix in "[a-zA-Z0-9_= ]{1,32}",
        comment in "[a-zA-Z0-9 _-]{0,24}",
        cmd_idx in 0usize..28,
    ) {
        let blocked = [
            "sendalert", "map", "savedsearch", "loadjob", "rest", "runshellscript",
            "outputtext", "tscollect", "meventcollect", "stash", "summaryindex",
            "dbxoutput", "dbxquery", "sichart", "sistats", "sirare", "sitimechart",
            "sitop", "collect", "outputlookup", "outputcsv", "delete", "sendemail",
            "script", "run", "crawl", "dump", "mcollect",
        ];
        let cmd = blocked[cmd_idx % blocked.len()];
        let query = format!("index=main {prefix} | ```{comment}``` {cmd} arg=1");
        prop_assert!(
            validate_readonly_spl(&query).is_err(),
            "Blocked command '{cmd}' must fail closed: {query}"
        );
    }

    #[test]
    fn proptest_spl_guard_arbitrary_utf8_never_panics_and_enforces_byte_bound(
        raw in "\\PC{0,256}",
        oversized_extra in 1usize..64,
    ) {
        let res = validate_readonly_spl(&raw);
        if raw.trim().is_empty() || raw.contains('\0') {
            prop_assert!(res.is_err());
        }
        let too_big = format!("index=main {}", "a".repeat(MAX_SPL_QUERY_BYTES + oversized_extra));
        prop_assert!(validate_readonly_spl(&too_big).is_err());
    }
}
