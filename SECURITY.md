# Security Policy

## Reporting a vulnerability

**Contact:** sahjonyllc@gmail.com — the monitored private address for
vulnerability reports for this repository.

Please report vulnerabilities **privately** to that address first. Do
not open a public issue, pull request, or social post about a suspected
vulnerability until it has been handled under the timeline below —
public disclosure of an unpatched flaw puts every self-hosted
deployment's users at risk, and in a messaging product those users are
exactly the people the encryption exists to protect.

A useful report includes: what you found, the affected component
(server, client crypto, ratchet, groups, guest rooms, push), steps to
reproduce against your own test instance, and the impact as you
understand it. Reports against your own deployment only, please — do
not test against deployments you do not operate without their
operator's permission.

## What to expect

- **Acknowledgement:** within 7 days of your report.
- **Coordinated disclosure:** we aim to ship a fix and publish an
  advisory within **90 days** of the report, sooner for actively
  exploited issues. If a fix needs longer, we will say so and agree a
  new date with the reporter rather than letting the clock run silently.
- **Credit:** reporters are credited in the advisory unless they ask
  not to be.
- **No bug bounty.** There is no paid bounty program and no promise of
  payment, swag, or employment. Reports are welcomed and credited, not
  purchased.

## Scope

The security model, what the server can and cannot see, and the known
limits are documented in [`security/THREAT-MODEL.md`](security/THREAT-MODEL.md)
and in the app's `/security` page. Findings that match a limitation
already documented there (for example: the server sees conversation
metadata — participant pairs, timing, ciphertext sizes) are valuable
confirmations but are known-by-design, not vulnerabilities. Findings
that show the implementation doing something *worse* than the threat
model claims — plaintext or keys reaching the server, a broken ratchet
guarantee, an outsider reading a channel — are exactly what this policy
exists for.
