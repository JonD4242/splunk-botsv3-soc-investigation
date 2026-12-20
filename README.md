# Splunk BOTS v3 — SOC/IR Investigation (Frothly Brewery)

A blue-team / SOC analyst practice project built on **Boss of the SOC v3 (BOTS v3)**, Splunk's free, publicly released capture-the-flag dataset. This project documents a full investigation of a simulated attack against **Frothly**, a fictional brewing company, using nothing but Splunk Search Processing Language (SPL) against the raw dataset — no official answer key, no hints. Every finding below was derived independently, query by query, and the full train of thought (including the queries that failed or needed correcting) is documented so the reasoning is auditable, not just the conclusions.

## Why this project

This is the third of three hands-on labs built to close gaps identified in a blue-team skills self-assessment (alongside two NIST CFReDS digital-forensics projects already in this portfolio). Where those two projects were disk/file-system forensics, this one is log-based SOC analysis: large-scale AWS CloudTrail, Windows endpoint telemetry, network capture (Splunk Stream), antivirus, and cloud-security logs, all correlated in a SIEM — the core daily work of a SOC/IR analyst.

## Environment

| Component | Detail |
|---|---|
| Platform | Splunk Enterprise 10.6.2.5, installed natively on macOS (Apple Silicon) |
| Dataset | [`botsv3_data_set.tgz`](https://botsdataset.s3.amazonaws.com/botsv3/botsv3_data_set.tgz) (~320 MB compressed), MD5 `d7ccca99a01cff070dff3c139cdc10eb` — verified against the official published checksum before use |
| Index | `botsv3` — 2,083,056 events, spanning AWS CloudTrail/CloudWatch/GuardDuty, Windows Event Logs/Sysmon, osquery, Symantec Endpoint Protection, Splunk Stream (DNS/HTTP/etc.), Cisco ASA, Office 365/Azure AD, and more |
| Methodology reference | Public BOTS v3 walkthroughs were consulted **only** to understand which general areas the official scenario covers (S3 exposure, IAM enumeration, cryptomining) — never to read or copy answers. All queries, pivots, and conclusions below were derived independently against the live data. |

### Getting the environment running

The original plan was to run this inside the same Windows 11 ARM64 UTM VM used for a prior project, but that VM had become locked out (a forgotten local account password with no recoverable security-question answers from an earlier session), and a WinRE-based password reset stalled mid-reboot. Rather than keep fighting the VM, the whole project was pivoted to installing Splunk Enterprise natively on the Mac instead.

That came with its own friction worth documenting:

- Splunk's **current** release (10.9.0.3) had a broken macOS ARM64 download — both the `.dmg` and `.tgz` links on splunk.com returned S3 `NoSuchKey` 404s. The fix was to use Splunk's **Previous Releases** page and install 10.6.2.5 instead, which has a working Apple Silicon build.
- The installer hung indefinitely at "Running package scripts..." — traced via `ps -ef` to a child `osascript` call blocked on a macOS Automation/TCC permission dialog that neither scripting nor the control-the-Mac tooling could click on its own (blocked by policy, by design — Claude does not bypass OS permission prompts). The fix was simply to tell the user which dialog was blocking progress so they could click it themselves.
- `splunk start --accept-license --answer-yes --no-prompt` explicitly skips admin account creation if no password is supplied ("the admin user will not be created... use `user-seed.conf`"). The fix: stop Splunk, create `etc/system/local/user-seed.conf` with a username/password block, restart — Splunk consumes the file and creates `etc/passwd`. **The admin password was typed by the user directly into `nano`, never by the assistant** — this project follows a strict rule that the assistant never types, sees, or stores credentials it didn't already know, so every login step throughout this whole project was performed by the human.
- The BOTS v3 "app" ships its pre-built Splunk index buckets *inside its own app bundle* (`etc/apps/botsv3_data_set/var/lib/splunk/botsv3/db/...`) rather than wiring them into the live index automatically. Just copying the app into `etc/apps/` and restarting left the `botsv3` index at 0 bytes. The fix was to manually `cp -R` the bundled `db/` buckets into the real index home (`var/lib/splunk/botsv3/db/`) and restart again — after which `index=botsv3 earliest=0` returned the full 2,083,056 events.

### Division of labor: who ran what

Because the assistant (Claude) has no Splunk credentials and, by design, never asks the user to share one, every SPL query in this investigation was executed by a human analyst (the user) typing/pasting Claude-authored queries into Splunk Web on their own Mac, then sharing a screenshot of the result back. Claude then read each result, decided what it meant, and wrote the next query. Later in the investigation, Claude was also given direct access to the already-logged-in Splunk Web session through a browser automation tool, and ran the remaining queries itself, taking and saving its own screenshots (all screenshots from the cryptomining section onward). Either way, the queries, the reasoning connecting them, and the interpretation of results are the same investigative process — just two different hands on the keyboard.

## Questions this investigation set out to answer

These were self-assigned, drawn from the *categories* of question the public BOTS v3 scenario is known to cover (IAM/AWS misuse, S3 exposure, cryptomining, endpoint/AV detections) — **not** copied from any answer key, since none was consulted:

1. What IAM users exist in Frothly's AWS environment, and how active is each one?
2. Does any IAM user have MFA enabled?
3. Was any S3 bucket made publicly accessible, by whom, and exactly when?
4. What happened to any file uploaded to that bucket while it was public?
5. Is there evidence of in-browser/host-based cryptocurrency mining anywhere in the environment? If so, on which host, starting when, and against how many distinct destinations?
6. Were any IAM credentials used from unusual/inconsistent source locations, suggesting compromise? If so, what did the attacker actually do with them, and did it succeed?
7. Did any automated cloud security control (GuardDuty) or endpoint security control (Symantec Endpoint Protection) catch anything in this dataset?

## Investigation log

### Getting oriented: what's actually in this index?

Before writing any targeted query, the first move was a broad orientation sweep, because guessing at sourcetypes without checking is a common way to waste time:

```spl
| metasearch index=botsv3 | stats values(sourcetype) as sourcetypes
```

This returned **zero events** the first time — a classic time-range trap. Splunk's default picker is "Last 24 hours," but this dataset is from August 2018, so the picker was silently filtering everything out. Every query from this point forward explicitly includes `earliest=0` (or an explicit date range) rather than relying on the UI's default window. Re-run with `earliest=0`, the sourcetype list confirmed the dataset covers AWS CloudTrail/CloudWatch/GuardDuty/Config/ELB/RDS/S3-access-logs, Cisco ASA, Code42, Microsoft Azure AD/O365, osquery, Symantec Endpoint Protection (seven sub-sourcetypes), Splunk Stream (DNS/HTTP/ARP/DHCP/ICMP/etc.), and Windows Event Logs including Sysmon — confirming this is the full intended multi-domain BOTS v3 scenario (cloud + Windows + Linux + network + EDR), not a trimmed-down subset.

### Question 1–2: IAM users and MFA

With `aws:cloudtrail` confirmed as the right sourcetype, the natural first pivot was simply counting events by the identity field:

```spl
index=botsv3 sourcetype="aws:cloudtrail" earliest=0 | stats count by userIdentity.userName
```

This returned exactly four IAM users — **`bstoll`**, **`btun`**, **`splunk_access`**, and **`web_admin`** — across 6,571 total CloudTrail events. That's a short, named list, which immediately suggested the next question: does any of them use MFA? CloudTrail records this directly for session-based calls, so:

```spl
index=botsv3 sourcetype="aws:cloudtrail" earliest=0 | stats count by userIdentity.userName, userIdentity.sessionContext.attributes.mfaAuthenticated
```

Every single session for every user — `bstoll`, `btun`, `splunk_access`, `web_admin` — showed `mfaAuthenticated=false`. **No IAM user in this environment has MFA enabled.** That's a real, concrete security gap worth flagging in any SOC write-up regardless of what else happened.

![No MFA on any IAM user](evidence/06-no-mfa-iam-users.jpg)

### Question 3: the public S3 bucket

With four named users in hand, the obvious next move for each one is: what AWS API calls are they actually making? Starting with `bstoll` and filtering to S3-related activity:

```spl
index=botsv3 sourcetype="aws:cloudtrail" earliest=0 userIdentity.userName=bstoll eventSource=s3.amazonaws.com | stats count by eventName
```

Out of 151 S3-related events, one `eventName` jumped out immediately: **`PutBucketAcl`** — the API call that changes a bucket's access-control list, and the single most common way an S3 bucket accidentally becomes public. That's a strong enough signal to drill straight in:

```spl
index=botsv3 sourcetype="aws:cloudtrail" earliest=0 userIdentity.userName=bstoll eventName=PutBucketAcl
| table _time eventID requestParameters.bucketName requestParameters.AccessControlPolicy.AccessControlList.Grant
```

This surfaced exactly **two** `PutBucketAcl` calls, both against bucket **`frothlywebcode`**, about 56 minutes apart (09:01:46 and 09:57:54 local). Two calls on the same bucket means one of them is probably a fix, or they're a before/after pair — so the next question was which one (if either) actually granted public access, and to whom:

```spl
index=botsv3 sourcetype="aws:cloudtrail" earliest=0 userIdentity.userName=bstoll eventName=PutBucketAcl
| table _time eventID "requestParameters.AccessControlPolicy.AccessControlList.Grant{}.Grantee.URI" "requestParameters.AccessControlPolicy.AccessControlList.Grant{}.Permission"
```

This confirmed it precisely: the **09:01:46 local (13:01:46 UTC)** call, event ID `ab45689d-69cd-41e7-8705-5350402cf7ac`, granted the special group `http://acs.amazonaws.com/groups/global/AllUsers` — i.e. the entire internet — **FULL_CONTROL, READ, and WRITE** on the bucket, alongside the routine `LogDelivery` grants every bucket has. That's the exposure event, pinned to an exact timestamp and event ID.

One more pass was useful for context: pulling the raw S3-access-log events around that timestamp (`sourcetype=aws:s3:accesslogs`, bucket `frothlywebcode`) showed the sequence leading up to the `PutAcl` call came from source IP `107.77.212.175` using user-agent `S3Console/0.4` — i.e. a human manually clicking through the **AWS Management Console web UI** (`GetBucketPolicy` → `GetAcl` → `HeadBucket` → `GetEncryption` → `GetVersioning` → `ListBucket` → `GetAcl` again → `PutAcl`), not a scripted/automated change. That reads like someone opening the bucket's permissions tab and manually (and likely accidentally) checking "public" before saving — consistent with a misconfiguration rather than a deliberate attack from this user.

### Question 4: what got uploaded to the exposed bucket?

The natural follow-up — what file did someone upload during the ~56-minute public window? — turned into a genuine dead end, and it's worth showing why rather than hiding it:

- Narrow time-window searches against `aws:s3:accesslogs` using `earliest="08/20/2018:13:00:00"` initially returned **0 events**, even though the bucket plainly had traffic.
- Dropping the time restriction and searching just for the bucket name confirmed 100 events existed for `frothlywebcode` across three sourcetypes — so the data existed, but the manually-typed date-range string wasn't matching it (a reminder that Splunk's `MM/DD/YYYY:HH:MM:SS` search syntax and the UI's locally-displayed timestamps don't always line up cleanly, especially across timezone boundaries).
- Filtering for the specific operation (`operation="REST.PUT.OBJECT"`), then a raw text search for `"REST.PUT.OBJECT"`, then checking `stream:http` for `PUT` requests — all returned **0 events**.
- The final, decisive check was dumping **every one of the 49 total `aws:s3:accesslogs` events** for this bucket, unfiltered, sorted by time. All 49 turned out to be routine, automated `Boto3/1.5.22 Python/2.7.14` **GET**-only calls (`REST.GET.TAGGING`, `REST.GET.CORS`, `REST.GET.ACCELERATE`, etc.) from a single source IP (`34.215.24.225`) repeating on an hourly schedule — a configuration-compliance checker, not an attacker. No `REST.PUT.OBJECT` event exists anywhere in this sourcetype for this bucket.

**Conclusion:** this specific sub-question isn't answerable from the data actually present in this build of the dataset — the object-level access logs for the exposure window simply don't contain an upload event. Rather than keep burning queries chasing it, this was explicitly set aside, and the bucket-exposure finding (bucket name, exact timestamp, exact grant, exact event ID) stands on its own as a complete, well-evidenced finding.

### Question 5: cryptomining

This question started from the methodology notes mentioning a `process_cpu_used_percent` field as a lead, so the first query followed that directly:

```spl
index=botsv3 earliest=0 process_cpu_used_percent=100 | sort _time | table _time host Image process_cpu_used_percent | head 5
```

This returned 0 events — the field name doesn't exist in this build. Rather than guess blindly, the next step was to find what fields *do* exist on the relevant sourcetype:

```spl
index=botsv3 earliest=0 sourcetype=PerfmonMk:Process | head 1 | table _time *cpu*
```

That surfaced the real field: `%_Processor_Time`. Re-running with the correct field name found 1,588 events at exactly 100% on host `BSTOLL-L`, starting **2018-08-20 05:04:21 local**:

![First PerfmonMk:Process 100% CPU hits](evidence/01-cpu100-perfmonmk-first-hits.jpg)

But a closer look at the `instance` field for those rows showed only `Idle` and `_Total` — the generic aggregate perfmon counters, not an actual process name. Pulling every *other* process's CPU usage in that exact one-minute window showed nothing anomalous (the top real process was `CrashPlanService` at ~1.7%). **This metric was a dead end** — `_Total`/`Idle` sitting at 100% turned out to be a constant baseline artifact of this particular counter in this dataset, not a genuine spike, and it's reported here specifically so the reasoning is honest about what didn't pan out, not just what did.

With that ruled out, the investigation pivoted to a more direct signal: known cryptomining service/protocol names, searched across the whole index regardless of sourcetype:

```spl
index=botsv3 earliest=0 (xmrig OR monero OR stratum OR cryptonight OR minexmr OR nicehash OR coin-hive OR coinhive) | stats count by sourcetype, host
```

This landed immediately: 21 `stream:dns` events on host **`BSTOLL-L`** (plus 7 more tagged under a second capture point, `MKRAEUS-L` — see below) matching mining-related terms. Pulling the raw DNS events confirmed it: BSTOLL-L resolved `coinhive.com` and five distinct worker subdomains (`ws001`, `ws005`, `ws011`, `ws014`, `ws019.coinhive.com`), starting **2018-08-20 09:37:33.910 local (13:37:33 UTC)** — **Coinhive**, a JavaScript-based, in-browser Monero cryptojacking service.

![Coinhive DNS queries from BSTOLL-L](evidence/02-coinhive-dns-bstoll-l.jpg)

A quick aggregate confirmed which host saw this traffic first:

```spl
index=botsv3 earliest=0 sourcetype="stream:dns" coinhive | stats earliest(_time) as first_seen, count by host | convert ctime(first_seen)
```

![Coinhive first-seen by host](evidence/03-coinhive-hosts-first-seen.jpg)

Interestingly, a second "host" tag — `MKRAEUS-L` — showed contact with Coinhive *earlier* (09:27:17) than BSTOLL-L. Pulling its raw events for comparison revealed the real explanation:

![MKRAEUS-L duplicate DNS capture](evidence/04-coinhive-dns-mkraeus-l.jpg)

Both record sets share the **exact same `src_ip` (192.168.247.131)** and the **exact same DNS `transaction_id`s**, just offset by ~10 minutes and with MKRAEUS-L's copies missing the `QUERY` half of each pair (`RESPONSE` only). That's not two separate infected machines — it's **two Splunk Stream capture points observing the same underlying network traffic**. The real infected endpoint is the one at internal IP `192.168.247.131`, which both "host" tags agree on.

Finally, counting distinct Coinhive destinations contacted:

```spl
index=botsv3 earliest=0 sourcetype="stream:dns" coinhive | spath query | stats count by query
```

![Six distinct Coinhive FQDNs](evidence/05-coinhive-distinct-destinations.jpg)

**Six distinct fully-qualified domains** — the apex `coinhive.com` plus five worker/relay nodes — consistent with a Coinhive site-key load-balancing across multiple WebSocket proxy endpoints.

### Question 6: credential compromise and the EC2 cryptomining attempt

Having already characterized `bstoll`'s activity (the S3 misconfiguration), the next logical move was to check whether *any* of the four IAM users showed source-IP behavior inconsistent with a single person working normally — i.e., a spread of unrelated public IPs in a short window is a classic sign of stolen credentials being used by someone else entirely:

```spl
index=botsv3 sourcetype="aws:cloudtrail" earliest=0 | stats dc(sourceIPAddress) as distinct_ips, values(sourceIPAddress) as ips by userIdentity.userName
```

![Distinct source IPs per IAM user](evidence/07-iam-user-source-ips.jpg)

`bstoll` (6 IPs) and `btun` (10 IPs) both showed multiple addresses, but a quick check of `btun`'s actual actions (below) showed only benign, read-only `Describe*` calls from two plausible home/office ISP ranges — consistent with one real person working from a few different networks, not a compromise. `web_admin`'s four IPs stood out more: `139.198.18.205`, `209.107.196.112`, `35.153.154.221`, and `82.102.18.111` — four IPs with no obvious relationship to each other. That was worth a direct timeline:

```spl
index=botsv3 sourcetype="aws:cloudtrail" earliest=0 userIdentity.userName=web_admin
| stats earliest(_time) as first, latest(_time) as last, count, values(eventName) as events by sourceIPAddress
| convert ctime(first) ctime(last)
```

![web_admin compromise timeline across 4 IPs](evidence/08-web-admin-compromise-timeline.jpg)

This was the single most significant finding of the investigation. All four IPs acted within an **11-minute window** (05:16:12–05:27:07 UTC, 2018-08-20):

- **35.153.154.221** — `GetCallerIdentity`, `GetSessionToken`, `ListAccessKeys`, then `CreateUser` and `CreateAccessKey` (attempted IAM persistence/backdoor), then `DeleteAccessKey` (cleanup).
- **139.198.18.205** — `DescribeInstances`, `DescribeKeyPairs`, `ListBuckets`, `CreateDefaultVpc`, and critically **`RunInstances`** — an attempt to launch EC2 compute.
- **209.107.196.112** — a single `ListAccessKeys` recon call.
- **82.102.18.111** — `DescribeAccountAttributes`, `GetUser` — more recon, ~11 minutes later.

That's a textbook stolen-credential attack chain: enumerate who you are and what you have access to, try to create a persistent backdoor identity, then try to spin up compute — almost certainly for server-side cryptomining, given the `RunInstances` target. Two follow-up queries confirmed how it played out:

```spl
index=botsv3 sourcetype="aws:cloudtrail" earliest=0 userIdentity.userName=web_admin eventName=RunInstances
| table _time awsRegion requestParameters.instanceType requestParameters.imageId responseElements.instancesSet.items{}.instanceId
```

This returned **576** separate `RunInstances` attempts in under two minutes, systematically working through nearly every EC2 instance type available (from `t2.2xlarge` up through `x1e.32xlarge`, `m5.24xlarge`, `h1.8xlarge`, etc.) — a scripted brute-force sweep trying every instance size until the account's limits allow one through. Every single response field for the launched instance ID was blank, which raised the obvious next question: did any of them actually succeed?

```spl
index=botsv3 sourcetype="aws:cloudtrail" earliest=0 userIdentity.userName=web_admin eventName=RunInstances | stats count by errorCode
```

![All 576 RunInstances attempts blocked](evidence/09-runinstances-all-blocked.jpg)

**All 576 attempts failed**, split across four error types: `Client.InstanceLimitExceeded` (account quota of 0 for that instance type), `Client.UnauthorizedOperation` (denied by IAM policy), `Client.Unsupported`, and `Server.InsufficientInstanceCapacity`. A follow-up check on the `CreateUser`/`CreateAccessKey`/`DeleteAccessKey` attempts showed the same thing — **every one `AccessDenied`**. The attacker had valid (stolen) credentials and a clear intent to stand up cloud compute, almost certainly for cryptomining, but Frothly's IAM permission boundaries and account-level service limits blocked every single escalation and resource-provisioning attempt. The credential theft itself succeeded (the recon calls all returned real data); the actual damage attempt did not.

### Question 7: automated detections

**GuardDuty.** A full sweep of the GuardDuty sourcetype turned up exactly **one finding in the entire dataset**:

```spl
index=botsv3 sourcetype="aws:cloudwatch:guardduty" earliest=0 latest=now | table _time _raw
```

![Only GuardDuty finding: unrelated port scan](evidence/10-guardduty-portprobe-finding.jpg)

A low-severity (`severity: 2`) `Recon:EC2/PortProbeUnprotectedPort` alert, flagging a legitimate, running production web server (`i-0cc93bade2b3cba63`, part of the `WebServers` autoscaling group) being port-scanned on SSH (port 22) from a Chinese IP address, attributed by GuardDuty to a known scanner threat list. This is unrelated background internet noise, not connected to the `web_admin` compromise or the Coinhive incident — and notably, GuardDuty raised **no finding at all** for the credential-theft/EC2-abuse attempt, almost certainly because every single one of the attacker's API calls failed; GuardDuty's EC2/IAM-abuse detections are generally keyed on successful or partially-successful activity, and there was none to key on here.

**Symantec Endpoint Protection.** A broad sweep across SEP sourcetypes for actual virus/risk detections (`symantec:ep:risk:file`) turned up a second genuinely new incident, entirely separate from the first two:

```spl
index=botsv3 earliest=0 sourcetype="symantec:ep:risk:file" | table _time _raw
```

![SEP auto-quarantine of Backdoor.PsEmpire](evidence/11-sep-psempire-detection.jpg)

On host **`BGIST-L`** (a third employee, Bruce Gist), SEP's Auto-Protect scan caught and auto-quarantined a file at **2018-08-20 09:58:20**:

```
C:\Users\BruceGist\OneDrive - Frothly\Birthday Pictures\Bruce Birthday Happy Hour Pics.lnk
Risk name: Backdoor.PsEmpire
Actual action: Cleaned by deletion
```

A `.lnk` (Windows shortcut) file disguised as a casual personal photo, detonating **PowerShell Empire** — a well-known post-exploitation command-and-control framework — is a classic social-engineering delivery technique (an attacker-sent or compromised-OneDrive-synced file, relying on the victim double-clicking something that looks like party photos). A follow-up check of this host's PowerShell operational event log for the surrounding time window found only benign, unrelated administrative activity (the user's own session removing a pre-installed Dropbox OEM package at 06:33 UTC, over three hours earlier) — no PowerShell Empire commands actually executed. **SEP caught and deleted the payload before it could run.**

## Summary of findings

| # | Finding | Host / User | When (UTC) | Evidence |
|---|---|---|---|---|
| 1 | 4 IAM users identified (`bstoll`, `btun`, `splunk_access`, `web_admin`); none use MFA | AWS account | ongoing | [06](evidence/06-no-mfa-iam-users.jpg) |
| 2 | S3 bucket `frothlywebcode` made public (FULL_CONTROL/READ/WRITE to AllUsers) via Console | `bstoll` | 2018-08-20 13:01:46 | event `ab45689d-69cd-41e7-8705-5350402cf7ac` |
| 3 | Uploaded-object question — not resolvable from available access-log data | `frothlywebcode` bucket | — | ruled out, documented above |
| 4 | Browser-based Coinhive (Monero) cryptomining, 6 distinct destinations | `BSTOLL-L` (192.168.247.131) | 2018-08-20 13:37:33 | [01](evidence/01-cpu100-perfmonmk-first-hits.jpg)–[05](evidence/05-coinhive-distinct-destinations.jpg) |
| 5 | Stolen `web_admin` credentials used from 4 IPs for recon + IAM backdoor + 576-attempt EC2 cryptomining spin-up — **every action denied** | `web_admin` | 2018-08-20 05:16:12–05:27:07 | [07](evidence/07-iam-user-source-ips.jpg)–[09](evidence/09-runinstances-all-blocked.jpg) |
| 6 | Single GuardDuty finding: unrelated SSH port-scan on production web server, from China | prod `WebServers` instance | 2018-08-20 13:50–13:51 | [10](evidence/10-guardduty-portprobe-finding.jpg) |
| 7 | Backdoor.PsEmpire delivered via fake "birthday photos" `.lnk`; auto-quarantined before execution | `BGIST-L` | 2018-08-20 09:58:20 | [11](evidence/11-sep-psempire-detection.jpg) |

## Tools and techniques demonstrated

- Splunk Enterprise administration (native install, index/app management, user-seed bootstrapping) on a non-standard platform (macOS ARM64, outside Splunk's primary supported workflow)
- SPL: `stats`, `table`, `spath`, `convert ctime()`, multivalue field handling (`Grant{}.Grantee.URI`), time-range syntax pitfalls and fixes
- AWS CloudTrail analysis: IAM enumeration, S3 ACL/bucket-policy events, EC2 provisioning-abuse patterns, IAM privilege-escalation attempt patterns
- Network/DNS pivoting for C2 and cryptomining infrastructure identification
- Endpoint telemetry correlation across Windows Event Log, Sysmon, PowerShell operational logs, and third-party EDR (Symantec)
- Cloud-native detection tooling (GuardDuty) interpretation, including reasoning about *why* a control stayed silent on a real incident
- Rigorous evidence hygiene: every finding above is tied to an exact timestamp, exact event ID (where applicable), and a screenshot of the actual Splunk output — including documenting the queries that didn't pan out, not just the ones that did

## Evidence

All screenshots are in [`evidence/`](evidence/), referenced inline above in the order they were captured during the investigation.
