# Demo script (5 minutes)

**Setup:** `make run` (or `docker compose up`), open the console, sign in as `analyst / Analyst@123`.

1. **Baseline.** Overview → *Top risky users* is quiet. Open *User Analytics → rahul.cse*: heatmap shows 9-to-4 weekday activity learned from 14 days of history.
2. **Start the story.** Overview → **▶ Run Rahul demo** (≈ 20 s; or `make demo` from a terminal).
   * 09:12 normal morning - risk ~0.
   * 23:40 login from `KALI-LAPTOP-4821` (new device, new IP, off-hours) - risk ≈ 16.
   * 23:42-23:48 five bursts, 43 restricted files - risk 58 → 76 → 87 → 90 → 95; alert opens as *Medium*, escalates *High* → *Critical*.
   * 23:52 1.2 GB archive downloaded.
3. **Real-time.** A Critical toast slides in (enable *Alert sound*), the Rahul node pulses red in the 3D network, the live feed shows every event.
4. **Investigate.** Click *Investigate* → read *Why is this suspicious?* (rule hits + "Accessed 46 distinct files … baseline 1"), the contribution chart, the score breakdown, and the evidence timeline.
5. **Respond.** *Assign to me* → *Investigating* → *Confirmed*, add a note, export **PDF** and **CSV**.
6. **Audit.** Audit Trail shows login, demo_started, alert_update ×n, alert_note, report_export with the hash-chain "intact" badge.
7. **Extras.** *Simulate attack ▾* runs any of the 6 scenarios; Settings → ML model shows precision / recall / F1 / confusion matrix and lets an admin retrain; Settings → Alert rules lets you edit thresholds live; the *Pseudonymise* toggle masks identities.

Re-running the demo resets Rahul (earlier demo events and alerts are archived) so it is repeatable without touching the DB.
