use soclens_guards::{
    validate_readonly_spl, validate_spl_time_bound, validate_splunk_app, GuardError,
    MAX_SPL_QUERY_BYTES,
};

fn assert_spl_blocked(query: &str) {
    let res = validate_readonly_spl(query);
    assert!(
        matches!(res, Err(GuardError::QueryBlocked(_))),
        "expected GuardError::QueryBlocked for SPL: {query:?}, got: {res:?}"
    );
}

#[test]
fn blocks_all_mutating_and_exfil_commands_in_piped_leading_and_stage0_positions() {
    let dangerous_cmds = [
        ("outputlookup", "outputlookup exfil.csv"),
        ("outputcsv", "outputcsv exfil.csv"),
        ("collect", "collect index=summary"),
        ("sendemail", "sendemail to=soc@example.com"),
        ("sendalert", "sendalert webhook"),
        ("script", "script python evil.py"),
        ("run", "run evil_script"),
        ("runshellscript", "runshellscript evil.sh"),
        ("delete", "delete"),
        ("rest", "rest /services/authentication/users"),
        ("dbxoutput", "dbxoutput output=prod_db"),
        (
            "dbxquery",
            "dbxquery connection=prod query=\"DROP TABLE users\"",
        ),
        ("map", "map search=\"| delete\""),
        ("savedsearch", "savedsearch admin_escalation"),
        ("loadjob", "loadjob 1234567890.1"),
        ("dump", "dump basefilename=exfil"),
        ("crawl", "crawl"),
        ("mcollect", "mcollect index=metrics"),
        ("meventcollect", "meventcollect index=summary"),
        ("outputtext", "outputtext"),
        ("tscollect", "tscollect namespace=exfil"),
        ("stash", "stash"),
        ("summaryindex", "summaryindex index=summary"),
        ("sichart", "sichart count by host"),
        ("sistats", "sistats count"),
        ("sirare", "sirare host"),
        ("sitimechart", "sitimechart count"),
        ("sitop", "sitop host"),
    ];

    for (_cmd, invocation) in dangerous_cmds {
        // Piped after a normal search
        assert_spl_blocked(&format!("index=main | {invocation}"));
        // Leading pipe generating command
        assert_spl_blocked(&format!("| {invocation}"));
        // Stage 0 without leading pipe
        assert_spl_blocked(invocation);
        // Chained after legitimate read-only stats
        assert_spl_blocked(&format!("index=main | stats count by host | {invocation}"));
    }

    // Non-allowlisted arbitrary or custom commands fail closed
    for unknown in [
        "index=main | exec cmd=id",
        "index=main | shell whoami",
        "index=main | curl https://example.com",
        "index=main | custom_exfil_cmd",
        "| unknown_gen_cmd",
    ] {
        assert_spl_blocked(unknown);
    }
}

#[test]
fn blocks_subsearch_and_nested_subsearch_bypass_vectors() {
    let subsearch_vectors = [
        "index=main [| rest /services/server/info ]",
        "index=main [ | outputlookup exfil.csv ]",
        "index=main [ search index=auth | delete ]",
        "index=main [ sendemail to=attacker@example.com ]",
        "index=main | join host [| dbxoutput output=prod ]",
        "index=main | append [ search index=sec | outputcsv dump.csv ]",
        "index=main | appendcols [| script python exfil.py ]",
        "index=main | multisearch [ search index=a ] [ search index=b | collect index=c ]",
        // Deeply nested subsearches carrying mutating commands
        "index=main [ search index=a [ search index=b [| delete ] ] ]",
        "index=main [ search index=a [| rest /services/admin/users ] ]",
        // Empty or unbalanced subsearch brackets
        "index=main []",
        "index=main [   ]",
        "index=main [ search index=a",
        "index=main search index=a ]",
        "index=main [ search index=a | stats count ]]",
    ];

    for q in subsearch_vectors {
        assert_spl_blocked(q);
    }

    // Exceeding MAX_SUBSEARCH_DEPTH (8) fails closed
    let mut deep = "index=main".to_string();
    for _ in 0..10 {
        deep = format!("index=main [ search {deep} ]");
    }
    assert_spl_blocked(&deep);
}

#[test]
fn blocks_mixed_casing_whitespace_newline_and_pipe_obfuscation() {
    let obfuscated = [
        "index=main | OUTPUTLOOKUP evil.csv",
        "index=main | OuTpUtCsV dump.csv",
        "index=main | DeLeTe",
        "index=main | SeNdEmAiL to=a@example.com",
        "index=main | ReSt /services/server/info",
        "index=main | DbXoUtPuT output=prod",
        "index=main |\n\toutputlookup evil.csv",
        "index=main |\r\n  DELETE",
        "|\n\t  rest /services/authentication/users",
        "  \n\t  DELETE  ",
        "index=main || stats count",
        "index=main |   | stats count",
        "| | stats count",
        "index=main | stats count |",
        "index=main | stats count |   ",
        // Unclosed double quote or escaped quote attempting to hide a pipe
        "index=main msg=\"unterminated | delete",
        "index=main msg=\"escaped \\\" | delete",
        // Single quotes do not suppress pipe splitting (fails closed)
        "index=main 'foo | delete'",
    ];

    for q in obfuscated {
        assert_spl_blocked(q);
    }
}

#[test]
fn blocks_comment_tricks_and_macro_expansion_bypasses() {
    let comment_and_macro_vectors = [
        // Triple-backtick comments before/splitting commands
        "index=main | ```harmless``` delete",
        "index=main | ```comment``` outputlookup exfil.csv",
        "index=main | out```comment```putlookup exfil.csv",
        "index=main ```comment``` | ```another``` sendemail to=a@example.com",
        "index=main | ```unclosed comment",
        "```only a comment```",
        "   ```c1```  ```c2```  ",
        // Comment hiding a pipe leaves empty stage
        "index=main | ```comment``` | stats count",
        // Non-allowlisted macros (outside and inside quotes)
        "index=main `evil_macro`",
        "index=main `admin_delete(all)`",
        "index=main msg=\"`evil_macro`\" | head 5",
        "index=main | `notable`",
        // Macro syntax and character injection attempts
        "index=main ``",
        "index=main `   `",
        "index=main `notable",
        "index=main `drop_dm_object_name(\") ` | delete `drop_dm_object_name(\") `",
        "index=main `notable(| delete)`",
        "index=main `notable([| rest /services])`",
        "index=main `notable($token$)`",
        "index=main `notable(;delete)`",
        "index=main `notable(\\x)`",
        "index=main `notable({a})`",
        "index=main `drop_dm_object_name((Processes))`",
        "index=main `drop_dm_object_name(Processes`",
        "index=main `drop_dm_object_name)Processes`",
    ];

    for q in comment_and_macro_vectors {
        assert_spl_blocked(q);
    }
}

#[test]
fn blocks_control_invisible_unicode_oversized_and_time_or_app_bypasses() {
    // Empty, whitespace, control, invisible/BiDi Unicode, oversized
    assert_spl_blocked("");
    assert_spl_blocked("   \n\t  ");
    assert_spl_blocked("index=main\0 | stats count");
    assert_spl_blocked("index=main\x07 | stats count");
    assert_spl_blocked("index=main | \u{200B}stats count");
    assert_spl_blocked("index=main | \u{202E}stats count");
    assert_spl_blocked("\u{FEFF}index=main | stats count");
    assert_spl_blocked(&format!("index=main {}", "a".repeat(MAX_SPL_QUERY_BYTES)));

    // Inline unbounded time modifiers (including inside subsearches and quotes)
    let bad_inline_times = [
        "index=main earliest=0 | head 5",
        "index=main earliest=00 | head 5",
        "index=main earliest=-0 | head 5",
        "index=main earliest=+0 | head 5",
        "index=main earliest=0.0 | head 5",
        "index=main earliest=all | head 5",
        "index=main earliest=alltime | head 5",
        "index=main earliest=rt | head 5",
        "index=main earliest=\"0\" | head 5",
        "index=main earliest='0' | head 5",
        "index=main earliest=1 | head 5",
        "index=main earliest=1970-01-01T00:00:00 | head 5",
        "index=main earliest=2020-01-01 | head 5",
        "index=main earliest=-366d | head 5",
        "index=main earliest=-999d | head 5",
        "index=main earliest=-2y | head 5",
        "index=main earliest=-53w | head 5",
        "index=main earliest=-12mon | head 5",
        "index=main earliest=-5q | head 5",
        "index=main latest=+500d | head 5",
        "index=main [ search index=auth earliest=0 | fields user ] | head 5",
    ];
    for q in bad_inline_times {
        assert_spl_blocked(q);
    }

    // Direct time-bound validator edge cases
    for bad in [
        "",
        "0",
        "all",
        "rt",
        "@invalid",
        "-7d@badunit",
        "-24h;delete",
        "-24h\n|delete",
        &"a".repeat(65),
    ] {
        assert!(
            matches!(
                validate_spl_time_bound(bad, "earliest"),
                Err(GuardError::QueryBlocked(_))
            ),
            "expected invalid time bound: {bad:?}"
        );
    }

    // Splunk app namespace path traversal and injection
    for bad_app in [
        "",
        "   ",
        ".",
        "..",
        "../admin",
        "app/../../etc",
        "search?output_mode=json",
        "search#frag",
        "search%2fadmin",
        "search app",
        "search\0",
        &"a".repeat(129),
    ] {
        assert!(
            matches!(
                validate_splunk_app(bad_app),
                Err(GuardError::QueryBlocked(_))
            ),
            "expected invalid Splunk app: {bad_app:?}"
        );
    }
}

#[test]
fn allows_legitimate_readonly_soc_spl_queries_and_valid_bounds() {
    let valid_queries = [
        "index=main sourcetype=syslog | stats count by host | sort - count | head 20",
        "index=security earliest=-24h latest=now | timechart span=1h count by action",
        "| tstats `summariesonly` count from datamodel=Endpoint.Processes where Processes.process=\"*powershell*\" by Processes.dest, Processes.user",
        "`notable` | where urgency=\"high\" OR urgency=\"critical\" | table _time, rule_name, src, dest, user",
        "index=auth [ search index=threat_intel | fields src_ip | dedup src_ip ] | stats dc(user) as users values(action) by src_ip",
        "index=proxy | rex field=url \"https?://(?<domain>[^/]+)\" | lookup threat_domains domain OUTPUT category | where isnotnull(category)",
        "index=firewall msg=\"blocked | delete | outputlookup [| rest]\" | stats count by src_ip",
        "| metadata type=hosts index=main | eval lag=now()-recentTime | where lag > 3600",
        "| inputlookup asset_inventory.csv | where priority=\"critical\" | head 50",
        "index=cloud ```filter noisy health checks``` action!=healthcheck | spath path=userIdentity.arn output=arn | top limit=10 arn",
    ];
    for q in valid_queries {
        let normalized = validate_readonly_spl(q)
            .unwrap_or_else(|e| panic!("expected legitimate SPL to pass: {q:?} -> {e}"));
        assert!(!normalized.is_empty());
    }

    for good_bound in ["-15m", "-24h", "-7d@d", "-30d", "@d", "@w0", "now"] {
        assert!(validate_spl_time_bound(good_bound, "earliest").is_ok());
    }
    for good_app in ["search", "SplunkEnterpriseSecuritySuite", "soc_app-v2.1"] {
        assert!(validate_splunk_app(good_app).is_ok());
    }
}

#[test]
fn blocks_quote_differential_adjacent_time_and_subsearch_command_bypasses() {
    let valid = [
        "index=main | eval 'host name'=host | where 'host name'=\"x\" | foreach * [ eval x=1 ] | stats count",
        "index=main it's failing | stats count",
    ];
    for q in valid {
        assert!(validate_readonly_spl(q).is_ok(), "expected ok: {q}");
    }

    let bypasses = [
        "index=main (index=auth)earliest=0 | head 5",
        "index=main [search index=auth]earliest=0 | head 5",
        "index=main \"x\"earliest=0 | head 5",
        "index=main 'x'earliest=0 | head 5",
        "index=main latest=\"now\"earliest=0 | head 5",
        "index=main latest='now'earliest=0 | head 5",
        "index=main earliest=\"-15m\"latest=0 | head 5",
        "index=main `notable`earliest=0 | head 5",
        "index=main earliest=[ | makeresults | eval x=0 | return $x ]",
        "index=main | where 'a\"b'=1 | delete | where 'c\"d'=1",
        "index=main 'a\"b\" | delete | search \"c' 'd\"'",
        "index=main 'a\"' b=\"foo | delete | search \" bar='\"'",
        "index=main 'foo | delete | head 1'",
        "index=main [ 'a\"b\" | delete | search \"c' 'd\"' ]",
        "index=main | where 'a\"'=1 AND msg=\"foo | delete | eval x='\"'\"",
        "index=main | eval 'a | delete'=1",
        "index=main \\\" | delete | eval 'a\"b'=1",
        "index=main \\\\\" | delete | eval y=\"",
        "index=main 'a\\' | delete | eval 'b'=1",
        "index=main | foreach * [ custom_mutating_cmd ]",
        "index=main \u{200B}earliest=0",
    ];
    for q in bypasses {
        assert_spl_blocked(q);
    }
}

#[test]
fn allows_readonly_expandtoken_notable_queries() {
    let canonical =
        "`notable` | fields - comment | expandtoken rule_title,rule_description | head 50";
    let normalized = validate_readonly_spl(canonical)
        .unwrap_or_else(|e| panic!("expected canonical expandtoken query to pass: {e}"));
    assert_eq!(normalized, format!("search {canonical}"));

    let valid_variants = [
        "`notable` | fields - comment | expandtoken rule_title, rule_description | head 50",
        "`notable` | fields - comment | expandtoken rule_title | table _time, rule_title, rule_description",
        "`notable` | fields - comment | expandtoken | head 25",
        "`notable` | fields - comment | EXPANDTOKEN rule_title,rule_description | head 50",
        "`notable` | ```drop comment before expandtoken``` fields - comment | expandtoken rule_title,rule_description | head 50",
        "index=notable [ search index=assets | fields dest ] | fields - comment | expandtoken rule_title,rule_description | head 50",
        "`notable` | fields - comment | expandtoken rule_title | join dest [ search index=assets | fields dest, owner ]",
    ];
    for q in valid_variants {
        let out = validate_readonly_spl(q)
            .unwrap_or_else(|e| panic!("expected read-only expandtoken SPL to pass: {q:?} -> {e}"));
        assert!(!out.is_empty());
    }
}

#[test]
fn blocks_expandtoken_piped_writes_macro_subsearch_and_nul_injections() {
    let bypasses = [
        // Piped write/exfil commands combined with expandtoken
        "`notable` | fields - comment | expandtoken rule_title | outputlookup foo.csv",
        "`notable` | fields - comment | expandtoken rule_title | delete",
        "`notable` | fields - comment | expandtoken rule_title | collect index=summary",
        "`notable` | fields - comment | expandtoken rule_title | sendemail to=soc@example.com",
        "`notable` | fields - comment | expandtoken rule_title | outputcsv dump.csv",
        "`notable` | fields - comment | expandtoken rule_title | sendalert webhook",
        "`notable` | fields - comment | expandtoken rule_title | rest /services/authentication/users",
        "`notable` | fields - comment | expandtoken rule_title | script python evil.py",
        "`notable` | fields - comment | expandtoken rule_title | map search=\"| delete\"",
        "| expandtoken rule_title | outputlookup foo.csv",
        "| expandtoken rule_title | delete",
        "`notable` | fields - comment | EXPANDTOKEN rule_title | DELETE",
        "`notable` | fields - comment | expandtoken rule_title | ```harmless``` outputlookup foo.csv",
        "`notable` | expand```comment```token rule_title",
        "`notable` | expandtoken ```unclosed comment",
        // Macro injection inside expandtoken arguments (non-allowlisted, metacharacter, and allowlisted)
        "`notable` | fields - comment | expandtoken `evil_macro`",
        "`notable` | fields - comment | expandtoken rule_title,`admin_delete(all)`",
        "`notable` | fields - comment | expandtoken \"rule_title `evil_macro`\"",
        "`notable` | fields - comment | expandtoken `notable(| delete)`",
        "`notable` | fields - comment | expandtoken `notable($rule_title$)`",
        "`notable` | fields - comment | expandtoken `drop_dm_object_name(\")` | delete `drop_dm_object_name(\")`",
        "`notable` | fields - comment | expandtoken `notable`",
        "`notable` | fields - comment | expandtoken `summariesonly`",
        "`notable` | fields - comment | expandtoken `drop_dm_object_name(Processes)`",
        // Subsearch injection inside expandtoken arguments (mutating, read-only, and malformed)
        "`notable` | fields - comment | expandtoken [| delete]",
        "`notable` | fields - comment | expandtoken [| rest /services/server/info]",
        "`notable` | fields - comment | expandtoken [ search index=main | outputlookup foo.csv ]",
        "`notable` | fields - comment | expandtoken rule_title [ sendemail to=soc@example.com ]",
        "`notable` | fields - comment | expandtoken [ search index=a [| delete] ]",
        "`notable` | fields - comment | expandtoken [ search index=main | fields rule_title ]",
        "`notable` | fields - comment | expandtoken [| makeresults | eval x=\"rule_title | delete\" | return $x]",
        "`notable` | fields - comment | [ search index=main ] expandtoken rule_title",
        "`notable` | fields - comment | expandtoken []",
        "`notable` | fields - comment | expandtoken [ search index=main",
        // Quote/escape smuggling and unbounded inline time modifiers on expandtoken
        "`notable` | fields - comment | expandtoken 'rule_title | delete'",
        "`notable` | fields - comment | expandtoken \"rule_title | delete",
        "`notable` | fields - comment | expandtoken \\\" | delete",
        "`notable` | fields - comment | expandtoken earliest=0 rule_title",
        // NUL bytes (\0, per SPLK046861) and invisible/BiDi Unicode around expandtoken
        "`notable` | fields - comment | expandtoken rule_title\0,rule_description | head 50",
        "`notable` | fields - comment | expandtoken rule_title,rule_description | head 50\0",
        "\0`notable` | fields - comment | expandtoken rule_title | head 50",
        "`notable` | fields - comment | expandtoken \"rule_title\0\" | head 50",
        "`notable` | ```\0``` expandtoken rule_title | head 50",
        "`notable` | fields - comment | \u{200B}expandtoken rule_title | head 50",
        "`notable` | fields - comment | \u{202E}expandtoken rule_title | head 50",
    ];
    for q in bypasses {
        assert_spl_blocked(q);
    }
}
