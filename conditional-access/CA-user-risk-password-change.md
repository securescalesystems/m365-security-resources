# CA Policy: User Risk, Require Password Change (P2)

## Overview

Requires users with a high user risk score to complete multifactor authentication and change their password before access continues. User risk is a persistent score that accumulates over time as Identity Protection detects signals indicating an account is likely compromised, as distinct from sign-in risk which is evaluated per authentication event.

## Threat Context

An attacker who has established persistent access to a compromised account may operate quietly over an extended period, avoiding the behavioural anomalies that trigger sign-in risk scoring on any individual event. User risk accumulates this evidence over time. When credentials appear in breach databases, when suspicious activity patterns persist across multiple sessions, or when previous risk remediations fail, the user risk score reflects that ongoing threat. Forcing a secure password change on high-risk users rotates the credential the attacker holds.

## Policy Specification

| Field | Value |
|---|---|
| Policy Name | User Risk Require Password Change |
| Users | All users |
| Cloud Apps | All resources |
| Conditions | User risk: High |
| Grant Control | Grant access: Require multifactor authentication and Require password change (require all the selected controls) |
| Session Controls | None |
| State | Enabled |
| Licensing | Entra ID P2 |

## Exclusions

Emergency access account must be excluded.

## Operational Notes

After enabling, monitor the Risky Users blade in Identity Protection regularly. Dismiss false positives to maintain signal quality. Self-service password reset must be enabled and users must be registered for SSPR authentication methods, otherwise users at risk cannot self-remediate and will require administrator intervention to restore access.

## Dependencies

Requires Entra ID P2 licensing and Identity Protection enabled. Operates in tandem with CA004 which handles per-sign-in risk. Together they provide coverage across both real-time and persistent risk scenarios.
