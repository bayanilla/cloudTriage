# CloudTriage

CloudTriage collects evidence about a possibly compromised cloud server so you
can work out what happened. Today it supports **AWS EC2 instances**. Azure and
GCP are planned and will plug into the same tool and produce the same kind of
output.

It runs on **your own computer** (the investigator's workstation), using the
AWS APIs. It never logs in to the suspect server, never runs anything on it and
never changes it. It is the cloud companion to the host collectors in this
suite, [powershellForensicsScript](https://github.com/bayanilla/powershellForensicsScript)
(Windows) and [bashForensicsScript](https://github.com/bayanilla/bashForensicsScript)
(Linux), and follows the same conventions: a folder named after the target and
the UTC time, a `Manifest.json` with SHA-256 hashes of every file, a
`Summary.html` report, and an archive by default.

**In one run it:**

1. **Preserves the disks, if you ask it to** (`--snapshots`): takes EBS
   snapshots of every volume attached to the instance, before anything else, so
   the evidence survives even if the instance is later terminated. Snapshots
   are off by default; without them the run changes nothing in the account.
2. **Snapshots the scene**: instance details, user data, network interfaces,
   security groups, subnet and VPC, IAM role and its policies, the serial
   console output and a console screenshot, and Auto Scaling membership.
3. **Checks which log sources exist** (CloudTrail trails, VPC flow logs,
   Route 53 DNS query logs, GuardDuty) and reports every **gap**, so you know
   what you can and cannot see.
4. **Pulls logs for a time window** (for example the last 7 or 30 days):
   CloudTrail events for the instance and its role in every region, an
   account-wide watch list of risky events, VPC flow logs for the instance's
   network interfaces, GuardDuty findings and the IAM credential report.
5. **Looks for vulnerable systems**: Amazon Inspector CVEs for the instance and
   for other instances in the region, SSM patch compliance and installed
   software, Security Hub findings and the age of the instance's image.
6. **Builds a suspicious activity timeline** from the logs and GuardDuty, plus
   **leads** and a list of **recommended actions** for the people who own the
   environment.
7. **Writes an LLM-ready brief** that summarises everything and indexes the raw
   files, and optionally a **redacted copy** of the evidence for sharing.
8. **Hashes, archives and (optionally) uploads** everything to an evidence S3
   bucket with Object Lock.

**It does not:** take disk snapshots unless you pass `--snapshots`, isolate the instance, detach roles, stop or terminate
anything, capture memory, or read files inside the instance. Containment is the
local defender's decision; CloudTriage gives them a list of suggested actions
with ready-to-review commands instead.

---

## Contents

- [Before you start](#before-you-start)
- [Install](#install)
- [Set up AWS access](#set-up-aws-access)
- [Find the instance ID and region](#find-the-instance-id-and-region)
- [Your first run](#your-first-run)
- [All options](#all-options)
- [What happens during a run](#what-happens-during-a-run)
- [Reading the results](#reading-the-results)
- [The suspicious activity timeline](#the-suspicious-activity-timeline)
- [Log source gaps](#log-source-gaps)
- [Vulnerable systems](#vulnerable-systems)
- [Recommended actions](#recommended-actions)
- [Analysing the results with an LLM](#analysing-the-results-with-an-llm)
- [Evidence bucket and chain of custody](#evidence-bucket-and-chain-of-custody)
- [Safety: what CloudTriage changes in AWS](#safety-what-cloudtriage-changes-in-aws)
- [Time, cost and limits](#time-cost-and-limits)
- [Troubleshooting](#troubleshooting)
- [Glossary](#glossary)
- [For developers](#for-developers)

---

## Before you start

Check each of these before an incident, not during one:

- [ ] **You are authorised** to investigate this AWS account. Get it in writing.
- [ ] **Python 3.9 or later** is installed on your workstation (see below).
- [ ] **You can sign in to the AWS account** with a role that has the
      permissions in [`policies/collector-policy.json`](policies/collector-policy.json)
      plus the AWS managed policy `SecurityAudit`. See
      [Set up AWS access](#set-up-aws-access).
- [ ] **You know the instance ID and region** of the suspect server.
- [ ] **You have somewhere safe to keep evidence**: an encrypted local folder
      with enough free space (a few hundred MB is typical; flow logs can make it
      much larger), and ideally an S3 bucket with Object Lock.

The suspect instance itself needs nothing installed and is not touched.

---

## Install

You need Python 3.9+ and one Python package, `boto3` (the official AWS SDK).

**1. Install Python** if `python3 --version` (macOS/Linux) or `py --version`
(Windows) does not print 3.9 or later:

- Windows: install from [python.org](https://www.python.org/downloads/) and tick
  "Add python.exe to PATH".
- macOS: `brew install python` or the python.org installer.
- Linux: `sudo apt install python3 python3-venv` (Debian/Ubuntu) or
  `sudo dnf install python3` (RHEL/Amazon Linux).

**2. Get CloudTriage**, either `git clone https://github.com/bayanilla/cloudTriage.git`
or download the ZIP from GitHub and unzip it. Then open a terminal in that folder.

**3. Create a virtual environment and install boto3.** This keeps the tool's
packages separate from the rest of your system.

macOS / Linux:

```bash
cd cloudTriage
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m cloudtriage --version
```

Windows (PowerShell):

```powershell
cd cloudTriage
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m cloudtriage --version
```

Each time you open a new terminal, activate the environment again
(`source .venv/bin/activate` or `.\.venv\Scripts\Activate.ps1`) before running
CloudTriage. You can also `pip install .` to get a `cloudtriage` command; the
examples below use `python -m cloudtriage`, which always works.

The AWS CLI is **not** required to run CloudTriage. It is handy for setting up
access and for the commands in the recommended actions.

---

## Set up AWS access

CloudTriage uses the same credentials as the AWS CLI. Best practice is a
dedicated **collector role** in the account being investigated, that you
assume from your own identity with MFA.

### 1. Create the collector role (once per account, ideally before an incident)

Someone with IAM admin rights in the target account does this:

1. Open [`policies/collector-policy.json`](policies/collector-policy.json).
   Replace `REPLACE-WITH-EVIDENCE-BUCKET` with your evidence bucket name (or
   delete that statement if you will not upload), and
   `REPLACE-WITH-FLOW-LOG-BUCKET` with the bucket your VPC flow logs go to (or
   delete that statement if flow logs go to CloudWatch Logs).
2. Open [`policies/trust-policy-example.json`](policies/trust-policy-example.json)
   and replace `REPLACE-WITH-INVESTIGATOR-ACCOUNT-ID` with the account the
   investigators sign in to (it can be the same account).
3. In the IAM console: **Roles > Create role > Custom trust policy**, paste the
   trust policy, attach the AWS managed policy **SecurityAudit**, then add an
   inline policy with the contents of `collector-policy.json`. Name the role
   `CloudTriageCollector`.

Or with the AWS CLI:

```bash
aws iam create-role --role-name CloudTriageCollector \
  --assume-role-policy-document file://policies/trust-policy-example.json
aws iam attach-role-policy --role-name CloudTriageCollector \
  --policy-arn arn:aws:iam::aws:policy/SecurityAudit
aws iam put-role-policy --role-name CloudTriageCollector --policy-name CloudTriage \
  --policy-document file://policies/collector-policy.json
```

The role can read almost everything but can only **create** snapshots (used only
with `--snapshots`), generate
the credential report and write to the evidence bucket. It is explicitly
denied deleting evidence or snapshots.

### 2. Add a profile on your workstation

Add this to `~/.aws/config` (Windows: `%USERPROFILE%\.aws\config`), with your
own account ID and MFA device:

```ini
[profile ir-collector]
role_arn = arn:aws:iam::<target-account-id>:role/CloudTriageCollector
source_profile = default
mfa_serial = arn:aws:iam::<your-account-id>:mfa/<your-user>
region = us-east-1
```

`source_profile` is the profile holding your own credentials. If your
organisation uses IAM Identity Center (SSO), use `aws configure sso` to create
a profile for a permission set with the same permissions instead.

### 3. Test it

```bash
python -m cloudtriage aws check --aws-profile ir-collector -i i-0123456789abcdef0 -r us-east-1
```

If this prints a list of log source gaps, access works. If it says
`AccessDenied` or `ExpiredToken`, see [Troubleshooting](#troubleshooting).

---

## Find the instance ID and region

- **From a GuardDuty finding:** the finding's *Resource* section shows the
  instance ID (`i-...`) and the finding's region.
- **From the EC2 console:** the region is in the top-right menu; the
  *Instances* list shows the instance ID. Search by name, private IP or public
  IP.
- **From an IP address** with the AWS CLI:
  `aws ec2 describe-instances --region <region> --filters Name=private-ip-address,Values=10.0.1.5`
  (or `Name=ip-address` for a public IP).

The instance ID always starts with `i-`.

---

## Your first run

### Step 1: check what logs exist (optional, safe, fast)

```bash
python -m cloudtriage aws check --aws-profile ir-collector -i i-0123456789abcdef0 -r us-east-1
```

`check` only reads. It creates no snapshots and writes no files. It lists what
is missing (for example "No logging trail", "No active flow log") and how to
fix it. Exit code 0 means no high-severity gaps; 2 means there are gaps or a
check failed.

### Step 2: collect

Create an evidence folder first, then run:

```bash
mkdir -p ~/evidence
python -m cloudtriage aws collect --aws-profile ir-collector \
  -i i-0123456789abcdef0 -r us-east-1 \
  --days 7 -o ~/evidence --case-id IR-2026-014 --examiner "A. Analyst" --snapshots
```

On Windows use `-o C:\evidence` and put the whole command on one line (or end
lines with a backtick `` ` `` instead of `\`).

- `--days 7` collects the last 7 days. Use `--days 30` for a wider look. Older
  than 90 days is not possible from CloudTrail Event history (see
  [gaps](#log-source-gaps)).
- `--snapshots` preserves the instance's disks as EBS snapshots. It is
  **off by default**: leave it out if the owners have already taken
  snapshots, or if you are not allowed to create anything in the account.
  Without it, the report lists "Snapshot the instance's EBS volumes" as a
  recommended action with the command to do it, and records that the disks
  were not preserved.
- `--case-id` and `--examiner` are recorded in the manifest and on the
  snapshots' tags. They are not used in the folder name.

The run prints its progress, then something like:

```
Evidence directory: /home/analyst/evidence/i-0123456789abcdef0-20261220T141500Z
Manifest SHA-256: 3f1c...
Hash list SHA-256: 9a2b...
Archive file: /home/analyst/evidence/i-0123456789abcdef0-20261220T141500Z.tar.gz
Archive SHA-256: 77d0...
Complete - 31 sources, 0 with errors, 1 high log gaps, 6 high timeline entries, 11 recommendations. See Summary.html.
```

**Write the three SHA-256 values in your case notes.** They prove later that
the evidence was not changed.

### Step 3: read the report

Open `Summary.html` from the evidence folder in a browser. Start at **At a
glance**, then **Recommended actions** and the **Suspicious activity
timeline**. See [Reading the results](#reading-the-results).

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Everything was collected. Missing log sources are reported as gaps and do not count as errors. |
| 2 | Partial: some sources failed or were denied. Everything else was kept. Check the Sources table in Summary.html. |
| 1 | Fatal: bad arguments, the instance was not found, no access, or the folder or archive could not be written. |

---

## All options

`python -m cloudtriage aws collect` options:

| Option | What it does |
| --- | --- |
| `-i`, `--instance-id` | The instance to investigate (required). |
| `-r`, `--region` | The instance's region, for example `us-east-1` (required). |
| `-o`, `--output` | Existing local folder for the evidence (required). |
| `--aws-profile` | AWS CLI profile to use (default: the normal credential chain). |
| `--days N` | Time window: the last N days. |
| `--start`, `--end` | Instead of `--days`: start and end as `72h`, `14d`, `now` or a UTC time like `2026-12-01T00:00:00Z`. Default: the last 7 days. |
| `--regions` | Comma-separated regions to search. Default: every region enabled in the account. |
| `--case-id`, `--examiner` | Labels for the manifest and snapshot tags. |
| `--snapshots` | Create EBS snapshots of every attached volume. **Off by default.** |
| `--snapshot-lock-days N` | With `--snapshots`: lock the new snapshots for N days (governance mode) so they cannot be deleted. |
| `--wait-snapshots` | With `--snapshots`: wait up to 2 hours until the snapshots are complete. |
| `--no-account-scan` | Look up only the instance and its role in CloudTrail, not the account-wide watch list. Faster, but the timeline will miss account-level events. |
| `--no-credential-report` | Skip the IAM credential report. |
| `--no-vulnerabilities` | Skip Inspector, SSM, Security Hub and AMI checks. |
| `--max-events N` | Stop each CloudTrail lookup after N events (default 20,000). |
| `--max-flow-records N` | Stop CloudWatch flow logs after N records per interface (default 1,000,000). |
| `--max-flow-bytes N` | Stop S3 flow log downloads after N bytes per flow log (default 5 GiB). |
| `--no-archive` | Leave the folder only; do not create the `.tar.gz`. |
| `--redact` | Also create a redacted copy for sharing. See [LLM analysis](#analysing-the-results-with-an-llm). |
| `--evidence-bucket` | Upload the archive and manifest to this S3 bucket. |
| `--evidence-prefix` | Folder (key prefix) inside the bucket, for example `cases/IR-2026-014`. |
| `--retain-days N` | Object Lock retention for the uploaded files (needs a bucket with Object Lock). |
| `--retention-mode` | `GOVERNANCE` (default; admins with a special permission can remove it) or `COMPLIANCE` (nobody can delete until it expires, not even root). |

`python -m cloudtriage aws check` takes `-i`, `-r`, `--aws-profile`, `--days`,
`--start`, `--end`, `--regions` and `--json`.

---

## What happens during a run

In this order, because the most fragile evidence goes first:

1. **Preflight.** Confirms who you are signed in as, finds the instance and
   checks the evidence bucket. Nothing is written if this fails.
2. **Snapshots** (only with `--snapshots`) of every attached EBS volume, in
   one crash-consistent set, tagged `CloudTriage:Run`, `CloudTriage:Instance`
   and `CloudTriage:Case`. Snapshots continue in the background after the tool
   finishes unless you use `--wait-snapshots`.
3. **Scene.** Current configuration of the instance and everything around it.
4. **Log sources.** Which trails, flow logs, DNS logs and GuardDuty detectors
   exist, in every region, and the gaps.
5. **CloudTrail** Event history in every region (in parallel): every call made
   with the instance's role credentials, every event that names the instance,
   its role, security groups or volumes, and the account-wide watch list.
6. **Flow logs** for the instance's network interfaces in the window.
7. **GuardDuty findings** for the instance and its role.
8. **IAM credential report** (every user, their keys and MFA).
9. **Vulnerabilities** (Inspector, SSM, Security Hub, AMI).
10. **Analysis**: timeline, leads, recommendations, LLM brief.
11. **Finalise**: hashes, manifest, archive, optional redacted copy and upload.

A typical run takes 2 to 10 minutes. Most of the time is CloudTrail, which AWS
limits to two requests per second per region.

---

## Reading the results

The output folder is named after the instance and the UTC start time, for
example `i-0123456789abcdef0-20261220T141500Z`. If two runs start in the same
second, the second gets `-2`. A `.tar.gz` with the same name is created next to
it.

| File or folder | What it holds |
| --- | --- |
| `Summary.html` | **Start here.** The human report: at a glance, recommended actions, suspicious timeline, leads, log gaps, snapshots, vulnerable systems, and every source with its status. |
| `LLM-Brief.md` | The same summary in compact Markdown for an LLM or for pasting into a ticket, with an index of every raw file. |
| `Recommendations.md` | Action items for the local defender, with commands to review. |
| `SuspiciousTimeline.csv` | Every timeline entry (opens in Excel). |
| `Manifest.json` | Everything about the run: who, when, what, the result of every source, every gap, lead and recommendation, every AWS change the tool made, and the SHA-256 of every file. |
| `SHA256SUMS` | Hash of every file, in the standard format (`sha256sum -c SHA256SUMS` checks them). |
| `preserve/` | The snapshot IDs created (only with `--snapshots`). |
| `scene/` | The instance and its surroundings at collection time. `user-data.bin` is the startup script; attackers sometimes change it, and it can contain secrets. |
| `logsources/` | Trail, flow log, DNS logging and GuardDuty settings. |
| `cloudtrail/` | Raw CloudTrail events per region and lookup, plus `timeline.csv` with all events merged and de-duplicated. |
| `flowlogs/` | Network flow records for the instance's interfaces. |
| `guardduty/` | GuardDuty findings per region. |
| `iam/credential-report.csv` | All IAM users with password, MFA and access key status. |
| `vulnerabilities/` | Inspector, SSM, Security Hub and AMI data. |
| `leads/` | Supporting data for the leads. |

**An `INCOMPLETE` file** in the folder, or a missing `Manifest.json`, means the
run did not finish. Files ending in `.partial` are unfinished archives.

Each source in the Sources table has a status:

| Status | Meaning |
| --- | --- |
| Complete | Collected. |
| Empty | Ran fine and found nothing (this is also evidence). |
| Unavailable | Does not exist for this target, for example no instance profile or SSM not installed. Not an error. |
| Partial | Some data was collected; see the note. |
| Denied | The role lacks permission. Fix the policy and run again. |
| Failed | An error stopped this source. Other sources were not affected. |

### Verifying the evidence later

```bash
cd i-0123456789abcdef0-20261220T141500Z
sha256sum -c SHA256SUMS          # Linux
shasum -a 256 -c SHA256SUMS      # macOS
```

On Windows, `Get-FileHash -Algorithm SHA256 <file>` and compare with the
manifest. Then check that the hash of `Manifest.json` matches the value you
wrote in the case notes.

---

## The suspicious activity timeline

The timeline puts flagged CloudTrail events and GuardDuty findings in time
order (UTC). Identical events (same rule, person, IP and region) are merged
into one row with a count and first/last time. Each row is a **pointer for
review, not a verdict**: an administrator legitimately creating a user looks
the same as an attacker doing it. Check the "Who" and "Source IP" columns
against what you know about the environment.

| Category | What is flagged | Severity |
| --- | --- | --- |
| Instance credentials | The instance's role credentials used from an IP that is not the instance's own (or its NAT gateway's). The classic sign of stolen credentials. | High |
| Instance credentials | Calls with the instance's credentials that failed (often someone testing what they can do); `GetCallerIdentity` (often the first thing an attacker runs). | Medium / Info |
| Enumeration | Read calls to 5 or more AWS services within 10 minutes with the instance's credentials. | Medium |
| Unusual region | The instance's credentials used outside its own region and us-east-1. | Medium |
| Console sign-in | Root sign-in; IAM user sign-in without MFA; failed sign-ins. | High / Medium |
| Root activity | Any API call by the root user. | High |
| IAM change | New users, access keys, passwords, policies, role trust changes. High if it grants AdministratorAccess or uses the instance's credentials. | Medium / High |
| IAM | MFA device removed. | High |
| Logging tampering | Trails, flow logs, GuardDuty, log groups or DNS logging stopped, deleted or changed. | High |
| Network exposure | Security group opened; High if open to the whole internet. | Medium / High |
| Data sharing | Snapshot or AMI shared with another account; bucket policy or ACL changes. | High / Medium |
| Instance access | Windows password retrieval, new key pairs, SSM commands or sessions, user data changed. | Medium / High |
| Compute | New instances with GPU or very large types (crypto mining), or in other regions. | High / Medium |
| GuardDuty | Every GuardDuty finding for the instance or its role, by its own severity (7+ High, 4+ Medium). Archived findings are Info. | as found |

**Leads** are short summaries of the most important patterns (for example
"Instance role credentials used from 2 other IP addresses") with the file to
look at.

Things that can cause false positives: traffic through a VPC endpoint, proxy or
a NAT the tool did not see; automation that runs from elsewhere with the same
role; admins working in other regions.

---

## Log source gaps

Missing logs mean missing evidence: **if a gap is reported, "no suspicious
events" does not mean nothing happened.**

| Gap | What it means |
| --- | --- |
| No logging trail | Only CloudTrail **Event history** exists: the last 90 days of management events. Nothing older can be recovered, and data events (S3 object access, Lambda invokes) were never recorded. |
| Window older than 90 days | Event history cannot reach that far. Events from that time only exist in a trail's S3 bucket, if there was a trail. |
| Trail without data events | Who read or wrote S3 objects is not recorded anywhere. |
| Trail exists (Info) | CloudTriage reads Event history. The trail's S3 bucket has the complete record; query it with Athena for older or data events. |
| No flow logs | No record of the instance's network connections. |
| Flow logs ACCEPT or REJECT only | Half the traffic is missing. |
| No DNS query logging | Domain lookups (command-and-control, exfiltration) are not recorded. |
| GuardDuty off | No automatic threat findings in that region. |
| Inspector, SSM or Security Hub off | No vulnerability or patch data. |
| No Object Lock on the evidence bucket | Uploaded evidence could be deleted. |
| Memory (always, Info) | CloudTriage does not capture memory. |
| No EBS snapshots (Info) | The run was made without `--snapshots`, so the disks were not preserved. |

The recommended actions explain how to turn each missing source on, for next
time.

---

## Vulnerable systems

The report includes, where the services are enabled:

- **Instance CVEs (Amazon Inspector)**, worst first, with whether an exploit is
  publicly available and which package version fixes it. A critical CVE with a
  known exploit is a likely way in.
- **Other exposed instances** in the same region with exploitable critical or
  high CVEs, with those in the same VPC first. These are likely next targets
  for lateral movement.
- **Missing and failed patches (SSM)** and the installed software inventory.
- **Security Hub findings** for the instance.
- **AMI age**: an instance built from an old image is likely missing patches.

If Inspector, SSM or Security Hub is not enabled, the report says so as a gap.

---

## Recommended actions

`Recommendations.md` and the top of `Summary.html` list action items for the
team that owns the environment, ordered **Now**, **Soon** and **Later**. They
are built from what this run found, for example:

- snapshot the EBS volumes, if this run was made without `--snapshots`;
- protect the instance from termination, and detach it from its Auto Scaling
  group if it is in one;
- capture memory before isolating it, if memory matters;
- isolate it with a no-rules security group (with the caveat that existing
  connections survive a security group change);
- detach its IAM role and revoke the role's active sessions when credentials
  were used elsewhere;
- roll back IAM changes, restore stopped logging, close security group rules
  opened to the internet, look for mining instances;
- turn on the log sources that were missing;
- patch or rebuild, and check neighbouring vulnerable instances.

Each comes with AWS CLI commands to **review and adapt** (placeholders are in
`<angle brackets>`). CloudTriage never runs them.

---

## Analysing the results with an LLM

`LLM-Brief.md` is written for this. It contains the scope, counts, the
suspicious timeline, leads, gaps, vulnerability tables, recommendations and an
index of every raw file with what it holds. Give the brief to the model first;
it can then ask for specific raw files by path.

A starting prompt:

> You are assisting a cloud incident investigation. The attached LLM-Brief.md
> summarises evidence collected by CloudTriage for one EC2 instance. Build a
> timeline of attacker activity, say how the attacker most likely got in, what
> they accessed, and whether they persisted. Separate facts from hypotheses and
> cite the file and row for each fact. Point out where log source gaps limit
> the conclusions, and ask for any raw file you need.

### Redaction

Evidence contains account IDs, IP addresses, access key IDs, email addresses,
and sometimes secrets. Before giving it to an external service, check your
organisation's rules. `--redact` helps:

```bash
python -m cloudtriage aws collect ... --redact
```

It creates two extra files **next to** the evidence folder:

- `<run>.redacted.tar.gz`: copies of every text file (JSON, CSV, the brief,
  the report) with account IDs, IPs, access key IDs and emails replaced by
  consistent tokens (`ACCOUNT-1`, `PUB-IP-3`, `PRIV-IP-1`, `ASIA-KEY-2`,
  `EMAIL-1@redacted.invalid`), and secret-looking fields (passwords, secret
  keys, session tokens, private keys) replaced by `[REDACTED]`. The same value
  always gets the same token, so the model can still follow an attacker's IP
  across files. Binary files (screenshot, user data, compressed flow logs) are
  left out.
- `<run>.redaction-map.json`: the token-to-value map, so you can translate the
  model's answer back. **Never share this file.**

The original evidence is not changed and keeps its hashes. Redaction is
pattern-based and can miss things (for example secrets written in free text in
console output): review before sharing.

---

## Evidence bucket and chain of custody

With `--evidence-bucket`, CloudTriage uploads the archive and a copy of the
manifest after the run, and writes a receipt (`<run>.upload.json`) next to the
archive with each object's key, size, SHA-256, version ID and Object Lock
retention.

- Every upload sends its SHA-256 and S3 checks it on arrival; CloudTriage reads
  the checksum back and compares it.
- Uploads never overwrite an existing object.
- With **Object Lock** on the bucket, the evidence cannot be deleted until the
  retention date. Object Lock must be enabled when the bucket is created:

  ```bash
  aws s3api create-bucket --bucket <evidence-bucket> --object-lock-enabled-for-bucket
  ```

  (outside us-east-1 add `--create-bucket-configuration LocationConstraint=<region>`).
  Then use `--retain-days 365`, or set a default retention on the bucket.

Ideally the evidence bucket lives in a separate security account. If the
bucket is in another account, give the collector role write access in that
bucket's policy.

For snapshots (`--snapshots`), use `--snapshot-lock-days` to stop them being deleted, and copy
them to the security account if your process requires it.

---

## Safety: what CloudTriage changes in AWS

CloudTriage routes every AWS call through a guard that only allows read calls,
plus exactly these:

| Call | Why | When |
| --- | --- | --- |
| `ec2:CreateSnapshots` | Preserve the disks | only with `--snapshots` |
| `ec2:LockSnapshot` | Protect the snapshots | only with `--snapshot-lock-days` |
| `iam:GenerateCredentialReport` | Refresh the account's credential report | `collect`, unless `--no-credential-report` |
| `s3:PutObject` (and multipart upload) | Upload evidence | only to the bucket named in `--evidence-bucket` |

Anything else, such as stopping an instance or changing a security group, is
blocked inside the tool before it reaches AWS, even if the role would allow it.
`check` allows reads only. The console screenshot is taken without the
"wake up" option, which would send a keystroke to the instance.

Every change made is listed under `CloudChangesMade` in `Manifest.json`.

Your activity is logged in the account's CloudTrail like any other API use,
under your role. The attacker could see it if they still have access to the
account's logs.

---

## Time, cost and limits

- **Costs**: EBS snapshots (with `--snapshots`) are billed per GB stored. CloudTrail Event history
  lookups are free. Reading flow logs from S3 or CloudWatch Logs costs a small
  amount for requests and data transfer. Uploads use S3 storage.
- **CloudTrail Event history covers 90 days** and management events only.
- **Lookup speed**: about two requests per second per region. The account-wide
  watch list adds about 40 lookups in us-east-1 and 25 in every other region.
  Use `--regions` or `--no-account-scan` to go faster.
- **Caps**: `--max-events`, `--max-flow-records` and `--max-flow-bytes` stop
  very large sources; a capped source is marked Partial.
- **S3 flow log files** cover every interface the flow log watches (often the
  whole VPC), not only this instance.
- **Flow logs to Kinesis Data Firehose** are reported but not read.
- **Memory and instance-store volumes** are not captured.

---

## Troubleshooting

| Message | What to do |
| --- | --- |
| `boto3 is required` | Activate the virtual environment, then `python -m pip install -r requirements.txt`. |
| `Unable to locate credentials` / `NoCredentialsError` | Pass `--aws-profile`, or sign in (`aws sso login --profile <name>`). |
| `ExpiredToken` | Your session expired. Sign in again and rerun. |
| `AccessDenied` / `UnauthorizedOperation` on the first call | The profile is wrong or cannot assume the role. Run `aws sts get-caller-identity --profile <name>`. |
| A source shows **Denied** | The role is missing that permission. Compare with `policies/collector-policy.json` and `SecurityAudit`, fix, and rerun. |
| `Instance ... not found` | Wrong region or ID, or the instance was terminated more than about an hour ago. Check the console. |
| Many regions show errors | Some regions may be disabled or blocked by an organisation policy. Use `--regions` with the regions in use. |
| `ThrottlingException` | The tool retries automatically. If it persists, use `--regions` or `--no-account-scan`. |
| `--retain-days needs Object Lock` | The bucket was created without Object Lock. Use another bucket or drop `--retain-days`. |
| Upload failed | The local evidence is intact. Check the bucket permissions and rerun without `--snapshots`, or upload the archive by hand and record its hash. |
| Run interrupted | The folder keeps an `INCOMPLETE` file. Start a new run; the old folder can be kept as is. |

---

## Glossary

| Term | Meaning |
| --- | --- |
| EC2 instance | A virtual server in AWS. ID starts with `i-`. |
| Region | AWS location such as `us-east-1`. Most resources live in one region. |
| EBS volume / snapshot | An instance's disk / a point-in-time copy of it that can be restored and examined. |
| IAM role / instance profile | The identity the instance uses to call AWS. Its temporary credentials can be stolen from a compromised instance. |
| CloudTrail | AWS's log of API calls: who did what, when, from where. |
| Event history | The free, always-on last 90 days of CloudTrail management events. |
| Trail | A CloudTrail configuration that keeps events in S3 for as long as you like. |
| VPC flow logs | Records of network connections (IPs, ports, bytes), not the content. |
| GuardDuty | AWS threat detection that raises findings such as credential theft or crypto mining. |
| Inspector | AWS vulnerability scanner that lists CVEs on instances. |
| SSM (Systems Manager) | AWS agent-based management: patching, inventory, remote commands. |
| Security Hub | Collects security findings and configuration checks. |
| Object Lock | S3 setting that prevents objects being deleted or overwritten until a date. |
| SHA-256 | A fingerprint of a file; any change to the file changes it. |

---

## For developers

### Layout

```
cloudtriage/
  cli.py                 cloudtriage <provider> <command>
  core/                  provider-neutral: every cloud uses these
    evidence.py          evidence folder, sources and statuses, hashing,
                         Summary.html, Recommendations.md, timeline, manifest, archive
    brief.py             LLM-Brief.md and the redacted bundle
    redact.py            consistent pseudonymisation
    util.py              time, JSON, hashing helpers
  providers/
    __init__.py          provider registry
    aws/
      __init__.py        CLI options and entry point
      session.py         boto3 session and the API guard
      collect.py         preserve, scene, log sources, logs, upload, commands
      detections.py      suspicious timeline rules
      vulns.py           Inspector, SSM, Security Hub, AMI
      recommend.py       action items for the defender
policies/                IAM policies for the collector role
tests/                   offline tests (moto)
```

### Adding a provider (Azure, GCP)

Create `cloudtriage/providers/<name>/` with `NAME`, `HELP`,
`add_arguments(parser)` and `run(args, argv)`, register it in
`cloudtriage/providers/__init__.py`, and write evidence only through
`cloudtriage.core.evidence` (`start_run`, `Run.source`, `Run.write_*`,
`Run.gap`, `Run.lead`, `Run.flag`, `Run.recommend`, `finalize`). The folder
layout, manifest, report, brief and redaction then work unchanged. Keep the
same safety model: a guard that only allows reads plus explicit preservation
calls.

### Tests

The tests run offline against [moto](https://github.com/getmoto/moto), with
canned answers for the few APIs moto does not implement (CloudTrail
LookupEvents, Inspector, parts of SSM and GuardDuty findings):

```bash
python -m pip install -r requirements-dev.txt
python -m pyflakes cloudtriage tests
python -m unittest discover -s tests -t . -v
```

CI runs them on Linux (Python 3.9 and 3.13), Windows and macOS. They cover the
full collection, hashing, naming, the API guard, detections, the S3 and
CloudWatch flow log paths, Object Lock upload, redaction and argument checks.
They do not prove behaviour against a real AWS account; do a test run against
a non-production instance before relying on it.
