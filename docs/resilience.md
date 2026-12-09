# Resilience — the hot-standby pattern

CryptedChat is a single Python process with a single SQLite database
file, which makes a simple, honest standby pattern possible. This is
the pattern the reference deployment uses; it is described generically
so you can reproduce it on any two hosts.

## Shape

- **Primary:** the app running normally (binds localhost only, behind
  your TLS proxy/tunnel).
- **Standby:** a second host with the same code, its own service unit,
  its own copy of the environment file (admin key, VAPID keys — copied
  once, over SSH, never through chat/tickets/logs), and a database fed
  by replication. It binds the same localhost port on its own host.
- **Replication:** every 5 minutes, take a *consistent* snapshot of the
  primary's SQLite database (the SQLite backup API — e.g. Python's
  `sqlite3` `Connection.backup()` — never a raw file copy of a live
  DB), transfer it to the standby over SSH/rsync with a dedicated,
  least-privilege key, and apply it on the standby **with the standby
  service stopped** (stop → atomic rename → start), so a live process
  never has its DB swapped under it. Sync the code the same way, so a
  deploy refreshes the standby automatically. Record two marker
  timestamps (snapshot taken / snapshot applied) so the real lag is
  measurable, not assumed.
- **Honest numbers from the reference drill:** cadence 5 minutes,
  transfer+apply lag of a few seconds, so the recovery point objective
  is **≤ ~5 minutes of writes**. State your own measured values; do not
  copy these.

## Failover

Failover is a **manual, scripted switch**, not an automatic one:

1. Freeze replication (the standby DB must stay frozen).
2. Stop the primary's public connector (tunnel/proxy) FIRST.
3. Start the standby's connector for the same public hostname.
4. Verify public health (`GET /api/health`) and that writes now land
   only in the standby's database.

> **Split-brain warning:** never run both connectors at once. Two live
> connectors for one hostname split traffic across **two writable
> databases** whose histories then diverge and cannot be merged
> automatically. The standby connector stays stopped and disabled in
> normal operation.

## Failback

Reverse the order, and **reverse-sync first**: stop the standby
connector, snapshot the standby DB, pull the snapshot to the primary,
swap it in with the primary service stopped (keep the old DB file as a
backup), start the primary, start its connector, then resume
replication. Writes made during the failover are preserved — nothing
is discarded.

## Drill it

A standby that has never served traffic is a hope, not a backup. The
reference deployment ran a full live drill (primary connector stopped,
public traffic served from the standby, the end-to-end and ratchet test
suites run against the public hostname through the standby, then
failback with reverse-sync) before claiming any of this. Do the same,
on a schedule, and keep the timings with your runbook.

## Honest limits

- Failover is manual: a human or an agent has to run the switch.
- RPO is the replication cadence (≤ ~5 min here), not zero.
- Whatever kills the primary (power, network, host failure) still
  takes it down first — the standby limits the outage, it does not
  prevent it.
