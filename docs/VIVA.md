# Viva Q&A cheat-sheet

**Why Isolation Forest?** Insider attacks are rare and unlabelled in practice. IF is unsupervised, fast, needs no distribution assumption and isolates outliers in few splits - a natural fit for "behaviour that differs from everything else".
**Why also rules?** Hybrid detection: rules catch known tradecraft immediately and give MITRE mapping and analyst trust; ML catches combinations nobody wrote a rule for. Each covers the other's blind spot.
**How do you avoid flagging night owls?** Baselines are per user (hours, devices, volume), so a user who always works at night isn't off-hours for *themselves*; `z_files/z_bytes` are relative to own history. The simulator includes 10 % night-shift students for this reason.
**How is the model evaluated?** The generator labels every attack event. Feature windows are split 70/30; the IF trains on 70 % (without labels), and precision/recall/F1/AUC/confusion matrix are computed on the held-out 30 %. A threshold sweep is shown. Caveat: synthetic data → optimistic; slow-and-low drift is the hardest scenario.
**How does the risk score work?** `50·anomaly + min(35, 0.8·rules) + 10·peer·anomaly`, with half-life 6 h decay (see ARCHITECTURE.md). Components are exposed in the API.
**How is it explainable?** Per-alert feature contributions (ablation + deviation), rule hits, and templated English reasons with the user's own baseline numbers.
**How do you stop attackers poisoning the baseline?** Incremental baseline updates only come from windows scored < 30; "known" devices/IPs/countries require ≥ 3 distinct days; training statistics trim the top 5 % of windows.
**Alert fatigue?** De-duplication per user, severity thresholds, cool-down, editable rules.
**Is the audit log really immutable?** Tamper-*evident*: each entry hashes the previous; verification detects any edit/deletion in the middle. A DBA could rewrite the whole chain - real deployments anchor the head hash externally.
**Security controls?** bcrypt, JWT access/refresh, server-side RBAC on every route, Pydantic validation, auth rate limiting, CORS allow-list, secrets via env, collectors require `--consent` and watch one directory.
**Privacy?** Pseudonymisation toggle, retention purge (keeps alert evidence), minimal event content (no file contents ever collected).
**What's simulated vs real?** Windows (4624/4625), file watcher and Linux auth collectors read real OS events. The population and attacks are simulated but travel through the identical ingest API/pipeline.
**Limitations?** See README → Limitations and false positives.
