# Microsoft 365 Security Operations
### Conditional Access templates, KQL queries and Sentinel rules

**Secure Scale Systems Ltd** · Microsoft cloud security engineering · United Kingdom
[securescalesystems.com](https://www.securescalesystems.com) · [Evidence ledger](https://www.securescalesystems.com/evidence)

---

## About this repository

Conditional Access policy templates, KQL hunting and detection queries, and Microsoft Sentinel analytics rule specifications for Microsoft 365 and Microsoft Entra ID.

These were built and tested in our own Microsoft 365 and Microsoft Sentinel lab tenant (`sss-sentinel-workspace`), not in a client or production environment. Use them as a starting point: review the prerequisites, test them in your own tenant, and tune thresholds and exclusions to your own activity before relying on them.

For detections with full test harnesses, dated lab evidence and documented limitations, see [sentinel-detections](https://github.com/RabiatuMohammed/sentinel-detections).

---

## What is included

### Conditional Access policy templates

Five templates for a baseline Zero Trust identity configuration. Each documents scope, assignments, conditions, grant controls, exclusions and validation steps.

| Template | What it does | Licensing |
|---|---|---|
| [Block legacy authentication](conditional-access/CA-block-legacy-auth.md) | Blocks IMAP, POP3, SMTP AUTH, Exchange ActiveSync and other legacy protocols that cannot do MFA | Entra ID P1 |
| [Require MFA for administrators](conditional-access/CA-mfa-admins.md) | Requires MFA for privileged directory roles | Entra ID P1 |
| [Require MFA for all users](conditional-access/CA-mfa-all-users.md) | Requires MFA for all users and all resources | Entra ID P1 |
| [Sign-in risk MFA step-up](conditional-access/CA-signin-risk-stepup.md) | Requires MFA when Identity Protection rates a sign-in medium or high risk | Entra ID P2 |
| [User risk, require password change](conditional-access/CA-user-risk-password-change.md) | Requires MFA and a password change for high-risk users | Entra ID P2 |

### KQL queries

Seven queries for identity monitoring and hunting.

| Query | What it looks for | Data source |
|---|---|---|
| [detect-risky-signins.kql](kql/detect-risky-signins.kql) | Medium and high risk sign-ins flagged by Identity Protection (needs P2) | SigninLogs |
| [detect-mfa-fatigue.kql](kql/detect-mfa-fatigue.kql) | Three or more MFA failures for one user within an hour | SigninLogs |
| [detect-ca-failures.kql](kql/detect-ca-failures.kql) | Sign-ins that failed Conditional Access | SigninLogs |
| [detect-privileged-activity.kql](kql/detect-privileged-activity.kql) | Role assignments, admin operations and service principal activity | AuditLogs |
| [hunt-failed-auth.kql](kql/hunt-failed-auth.kql) | Failed sign-ins, for a baseline | SigninLogs |
| [hunt-location-baseline.kql](kql/hunt-location-baseline.kql) | Sign-in countries, to spot locations outside the expected set | SigninLogs |
| [hunt-noninteractive-signins.kql](kql/hunt-noninteractive-signins.kql) | Background token sign-ins from apps and devices | AADNonInteractiveUserSignInLogs |

An empty result means nothing matched in the time range. It does not prove there is no risk, so check first that the source table is receiving data.

### Sentinel analytics rules

Seven rule specifications with KQL, settings and deployment notes.

| Rule | Type | Severity | MITRE ATT&CK |
|---|---|---|---|
| [RULE-001 Geographic anomaly](sentinel-rules/RULE-001-geographic-anomaly.md) | Scheduled | High | T1078 Valid Accounts |
| [RULE-002 Privileged account activity](sentinel-rules/RULE-002-privileged-activity.md) | Scheduled | High | T1078 Valid Accounts |
| [RULE-003 Risky sign-in](sentinel-rules/RULE-003-risky-signin-nrt.md) | Near real-time | High | T1078 Valid Accounts |
| [RULE-004 Legacy authentication](sentinel-rules/RULE-004-legacy-auth-detection.md) | Scheduled | Medium | T1078 Valid Accounts |
| [RULE-005 PIM privilege escalation](sentinel-rules/RULE-005-pim-privilege-escalation.md) | Scheduled, hourly | High | T1078 Valid Accounts |
| [RULE-006 Conditional Access policy tampering](sentinel-rules/RULE-006-ca-policy-tampering.md) | Scheduled, hourly | High | T1556 Modify Authentication Process |
| [RULE-007 MFA authentication method changes](sentinel-rules/RULE-007-mfa-auth-method-changes.md) | Scheduled, hourly | High | T1556 Modify Authentication Process |

### Security assessment framework

[A structured Microsoft 365 assessment method](docs/m365-security-assessment-framework.md) referencing the CIS Microsoft 365 Foundations Benchmark v3.1.0, the Microsoft Zero Trust model, NIST CSF 2.0, the Nigeria Data Protection Act 2023 with its GAID 2025, and UK GDPR.

---

## Repository structure

```
/
├── README.md
├── conditional-access/
│   ├── CA-block-legacy-auth.md
│   ├── CA-mfa-admins.md
│   ├── CA-mfa-all-users.md
│   ├── CA-signin-risk-stepup.md
│   └── CA-user-risk-password-change.md
├── kql/
│   ├── detect-ca-failures.kql
│   ├── detect-mfa-fatigue.kql
│   ├── detect-privileged-activity.kql
│   ├── detect-risky-signins.kql
│   ├── hunt-failed-auth.kql
│   ├── hunt-location-baseline.kql
│   └── hunt-noninteractive-signins.kql
├── sentinel-rules/
│   ├── RULE-001-geographic-anomaly.md
│   ├── RULE-002-privileged-activity.md
│   ├── RULE-003-risky-signin-nrt.md
│   ├── RULE-004-legacy-auth-detection.md
│   ├── RULE-005-pim-privilege-escalation.md
│   ├── RULE-006-ca-policy-tampering.md
│   └── RULE-007-mfa-auth-method-changes.md
└── docs/
    └── m365-security-assessment-framework.md
```

---

## Prerequisites

- Microsoft 365 Business or Enterprise subscription with Microsoft Entra ID
- Entra ID P1 for Conditional Access; Entra ID P2 for the risk-based templates, risky sign-in query and RULE-003
- Microsoft Sentinel on a Log Analytics workspace
- Entra ID diagnostic settings sending SigninLogs, AADNonInteractiveUserSignInLogs and AuditLogs to that workspace

---

## Before you deploy

**Emergency access account.** Create a break-glass account and exclude it, and only it, from every Conditional Access policy before you enable any of them. Day-to-day admin accounts should stay in scope of the MFA policies.

**Security defaults.** Conditional Access and security defaults cannot run together. Put the break-glass account in place, then turn off security defaults before enabling the policies.

**Report-only first.** Run each policy in report-only mode and review the sign-in logs before switching it on.

**Licensing.** The risk-based templates depend on Entra ID P2. Without it, Identity Protection risk detail is not available to them, so check licence status as part of each review.

**Table name.** The interactive sign-in table is `SigninLogs`, with a lowercase i. `SignInLogs` returns a table-not-found error.

---

## About Secure Scale Systems Ltd

Secure Scale Systems Ltd is a UK-registered company (No. 16405375) working on Microsoft cloud security: Entra ID and Conditional Access reviews, Microsoft Sentinel engineering, KQL detection engineering, and testing whether detections actually fire.

[securescalesystems.com](https://www.securescalesystems.com) · hello@securescalesystems.com

---

## References

- [CIS Microsoft 365 Foundations Benchmark](https://www.cisecurity.org/benchmark/microsoft_365)
- [Microsoft Zero Trust guidance](https://learn.microsoft.com/security/zero-trust/)
- [NIST Cybersecurity Framework 2.0](https://www.nist.gov/cyberframework)
- [Microsoft Entra Conditional Access documentation](https://learn.microsoft.com/entra/identity/conditional-access/)
- [Microsoft Sentinel documentation](https://learn.microsoft.com/azure/sentinel/)

Issues and suggestions are welcome.
