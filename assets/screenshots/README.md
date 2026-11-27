# Evidence screenshots

These five JPEG files are genuine Splunk UI captures supplied for this project. They document the Windows failed-logon detection workflow.

| File | What it demonstrates |
|---|---|
| `01-windows-4625-events.jpg` | Windows Security Event ID 4625 search results and event context |
| `02-failed-logon-threshold-search.jpg` | Statistics search with a `count >= 5` threshold; 10 matching events shown |
| `03-source-ip-user-aggregation.jpg` | Focused 15-minute aggregation; 20 matching events and two distinct users shown |
| `04-saved-alerts-enabled.jpg` | Two enabled saved alerts in Splunk |
| `05-scheduled-alert-details.jpg` | Hourly schedule, trigger condition, and Triggered Alerts action |

**Privacy:** the source IP is redacted in the two screenshots where it appears. Review all evidence again before publishing if your lab contains any identifying hostnames, usernames, or addresses.

**Evidence limitation:** the alert detail capture explicitly says there were no fired events for that alert at capture time. It proves configuration, not a delivered notification or confirmed alert firing. The captures do not validate the optional Linux, port-scan, or PowerShell detections.
