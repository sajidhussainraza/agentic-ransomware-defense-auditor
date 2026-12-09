# Demo capture

The README outputs are real, captured from the shipped samples:

```bash
python3 agentic_ransomware_defense_auditor.py examples/sample-hardened.json
python3 agentic_ransomware_defense_auditor.py examples/sample-mixed.json
python3 agentic_ransomware_defense_auditor.py examples/sample-exposed.json
```

Full text, JSON and CSV outputs for all three samples are committed in
`examples/` as `sample-<name>-output.txt`, `.json` and `.csv`, and a
test fails if a recorded output ever drifts from a fresh run.
