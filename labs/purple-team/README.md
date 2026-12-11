# SOCLens Purple-Team Replay & AI Triage Benchmark (`#47`)

Non-destructive, offline-verifiable synthetic attack-telemetry corpus and AI triage regression benchmark.

- **Strict Isolation:** Every scenario uses RFC 2606 domains (`.example`, `.test`) and RFC 5737 TEST-NET IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), and all replay emitters enforce `lab="purple-team"` stream/index isolation labels.
- **Validate all scenarios:**
  ```bash
  for f in labs/purple-team/scenarios/*.yaml; do cargo run -p soclens-cli -- replay validate "$f"; done
  ```
- **Run offline AI triage regression benchmark:**
  ```bash
  cargo run -p soclens-cli -- replay benchmark --scenarios-dir labs/purple-team/scenarios --mock --baseline labs/purple-team/baseline.json
  ```
