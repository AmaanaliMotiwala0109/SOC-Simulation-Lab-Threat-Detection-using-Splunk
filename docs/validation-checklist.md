# Validation and evidence checklist

This checklist separates what is directly demonstrated by the committed screenshots from additional validation that has not been evidenced here.

## Demonstrated in committed screenshots

- [x] Windows Security Event ID 4625 events are searchable in Splunk.
- [x] Failed-logon search results are visible in Splunk.
- [x] Search aggregates events by source IP.
- [x] Search reports targeted users, distinct-user count, first-seen and last-seen times.
- [x] Search applies a threshold of `count >= 5`.
- [x] Two saved alerts are shown as enabled.
- [x] One saved alert is configured to run hourly at 15 minutes past the hour.
- [x] Alert trigger condition is “Number of Results is greater than 0”.
- [x] Evidence screenshots are stored in `assets/screenshots/`.

## Not established by the current evidence — validate before claiming

- [ ] Splunk installation/version and receiving configuration recorded.
- [ ] Universal Forwarder connectivity and exact endpoint configuration documented.
- [ ] Full Windows audit policy and event collection configuration documented.
- [ ] Alert has fired during a controlled test and a triggered event is visible.
- [ ] Alert notification delivery tested (email/webhook, if configured).
- [ ] False-positive baseline measured and threshold tuned.
- [ ] Linux SSH authentication ingestion and detection tested.
- [ ] Firewall telemetry and port-scan detection tested.
- [ ] Sysmon Event ID 1 ingestion and suspicious PowerShell detection tested.
- [ ] A real lab investigation report completed from a captured alert.

## Evidence log

| Date shown in capture | Evidence | Result / note |
|---|---|---|
| 19–20 Nov 2026 | Windows 4625 searches | 10 and 20 matching events shown in separate searches |
| 20 Nov 2026 | Saved alert list | Two alerts shown as enabled |
| 20 Nov 2026 | `schedule failed login` details | Hourly schedule at :15; no fired events shown at capture time |

Do not tick an item merely because a configuration example or draft SPL file exists. Record only tests actually performed.
