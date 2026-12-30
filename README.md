# Windows Security Monitoring Lab (Splunk)

A home SOC lab: I installed Splunk Enterprise on my own Windows laptop, pulled in its Security, System, and Application event logs, wrote detections in SPL, tested them with safe simulated activity, and built a monitoring dashboard.

**Built:** December 2026  
**Tools:** Splunk Enterprise 10.9.0.3 (free trial), Splunk Dashboard Studio, SPL, Windows Event Logs, Windows 11

![Windows Security Monitoring dashboard](screenshots/dashboard.png)

---

## What I built

| Piece | What it does |
|---|---|
| **Log ingestion** | Splunk's Local Event Log input collects Windows Security, System, and Application logs into `index=main`. The first baseline search returned **35,758 events**, including history from before Splunk was installed. |
| **Failed logon detection** | Finds Event ID **4625** and separates the account that made the attempt from the account it targeted. |
| **Brute-force alert** | Flags **3 or more failed logons against one account within 5 minutes**. Saved as an hourly scheduled alert (Medium severity, added to Triggered Alerts). |
| **Dashboard** | Five panels in Dashboard Studio, driven by one global time picker (default: last 30 days). |
| **Account-change detection** | Covers user created / enabled / added to Administrators / removed / deleted (4720, 4722, 4732, 4733, 4726). Written but not yet validated (see [Limitations](#limitations)). |

All searches are in [`detections/searches.spl`](detections/searches.spl). The dashboard source is in [`dashboard/windows_security_monitoring_dashboard.json`](dashboard/windows_security_monitoring_dashboard.json).

---

## Testing the detections

### Failed logons (4625)
I simulated failed logins without touching a real account:

```
runas /user:labtest cmd
```

`labtest` doesn't exist, so each attempt fails with *"The user name or password is incorrect."* I ran it three times, and Splunk recorded all three within seconds:

- **Logon Type:** 2 (interactive)
- **Failure reason:** Unknown user name or bad password
- **Account_Name:** two values per event, the account making the attempt and the target (`labtest`)

**A real finding:** the same search also turned up one failed logon to my own account on **Dec 21, 9:41 PM**, from before Splunk was installed. It was Logon Type 2 (someone at the keyboard), a single attempt, and I identified it as my own mistyped password. In a workplace this is the step where you'd confirm the activity with the user.

### Brute-force threshold
```
index=main source="WinEventLog:Security" EventCode=4625
| eval target=mvindex(Account_Name,1)
| bin _time span=5m
| stats count as failures by _time, target
| where failures>=3
```

**Result:** exactly one detection, `labtest` with 3 failures in the 7:55 PM window on Dec 23. My single real typo on Dec 21 did **not** trigger it. That's the point of a threshold: one mistake is normal, and a burst against one account is the pattern worth flagging.

---

## Dashboard panels

| Panel | Type | Why this format |
|---|---|---|
| Failed Logins per Day | Column chart | Spikes over time stand out at a glance |
| Brute-Force Detections | Table | An analyst needs the exact time and account |
| Logins by Type | Bar chart | Compares logon categories side by side |
| Startups and Shutdowns | Column chart | Shows boot and shutdown patterns over time |
| Top 10 Event Codes | Table | Exact codes and counts matter more than shape |

The rule I followed: a **chart** when you're looking for a pattern, a **table** when you need exact details.

---

## Findings (30 days: Nov 30 to Dec 30, 2026)

**Failed logons:** 4 in total. One was a real typo (Dec 21) and three were my simulated attempts (Dec 23). There were no other failures, so it's a clean baseline.

**Logins by type:** about 1,250 **Service** logons against about 100 **Interactive**. Service logons are Windows services authenticating in the background all day. Only the interactive ones are a person at the keyboard, so those are the ones worth watching.

**Startups and shutdowns:** only a handful, in mid-December, and **no unexpected shutdowns (6008)**. The low count is most likely Windows Fast Startup, which makes a normal "shut down" behave more like hibernation, so a full boot isn't always logged.

**Top 10 event codes:**

| Source | Event ID | Count | What it is |
|---|---|---|---|
| Security | 5379 | 43,935 | Credential Manager credentials were read (apps reading saved logins; constant background noise) |
| System | 4311 | 1,366 | Not identified yet (see note below) |
| Security | 4624 | 1,346 | Successful logon |
| Security | 4672 | 1,302 | Special privileges assigned to a new logon (pairs with 4624 for privileged and service accounts) |
| Security | 4798 | 899 | A user's local group membership was enumerated |
| Application | 1001 | 881 | Usually Windows Error Reporting (app crashes and hangs) |
| Application | 4 | 744 | Not identified yet (see note below) |
| Application | 1 | 555 | Not identified yet (see note below) |
| System | 7003 | 436 | Service Control Manager: a service depends on one that isn't installed |
| Security | 4799 | 387 | A security-enabled local group membership was enumerated |

**Why some rows are "not identified yet":** System and Application event IDs are only unique **per provider**. Event 1 from one application means something completely different from Event 1 from another, so the ID alone doesn't tell you what happened. The next version of this panel adds the provider name (`SourceName`) to fix that. Security log IDs like 4624 or 4625 are standardized, which is why those are safe to read directly.

**Worth watching:** 4798 and 4799 (group membership lookups) are normal on a home laptop, but attackers use the same lookups when scouting a machine after getting in. On a work network, a spike in these from an unusual process would be worth investigating.

---

## What I learned

- **Learn normal before hunting abnormal.** Most of the volume is harmless background activity (5379, service logons). Detections only work once you know what the baseline looks like.
- **Read every field, not just the event ID.** 4625 carries two account names, a logon type, and a failure reason. Telling the attacker's account from the target account is the difference between a useful alert and a confusing one.
- **Thresholds reduce noise.** A single failed login is a typo. Three in five minutes against one account is a pattern.
- **Event IDs need context.** Outside the Security log, an ID means nothing without its provider.

---

## Limitations

- **Account-change detection isn't validated yet.** Creating a local test account (`net user labtest * /add`) returned "Access is denied" on this laptop, even though I have admin rights, so I couldn't generate the events to test it. The search is written and ready to test on a machine or VM where account creation is allowed.
- **Single machine.** This lab monitors one laptop, not a network.
- **Trial license.** Scheduled alerts only run during the 60-day Splunk Enterprise trial. After that, Splunk Free keeps ingesting and searching but drops alerting.

## Next steps

- [ ] Validate the account-change detection in a Windows VM
- [ ] Add a new-service detection (Event ID 7045), a common persistence technique
- [ ] Add `SourceName` to the Top 10 panel so System and Application events can be identified
- [ ] Install Sysmon for process-level visibility
- [ ] Map each detection to MITRE ATT&CK techniques

---

## Repo contents

```
windows-security-monitoring-lab/
├── README.md
├── dashboard/
│   └── windows_security_monitoring_dashboard.json   # Dashboard Studio source
├── data/
│   └── failed_logins_per_day.csv                    # Exported panel data (daily counts only)
├── detections/
│   └── searches.spl                                 # Every search used in the lab
└── screenshots/
    └── dashboard.png
```

**Privacy:** no raw event logs are published. The repo contains only searches, dashboard code, aggregated counts, and screenshots with personal usernames and machine details left out.
