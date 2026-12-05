# Circuit Breaker

**A security layer between remote users and old refrigeration controllers that caps how much of a store chain's cooling anyone can put at risk at once and per day, and releases that limit only when sensor and compressor data show the equipment recovered.**

A 48-hour hackathon MVP (cybersecurity track, "Multi-Layer Cyber Defense: Digital, AI & Physical"). **Everything is simulated**: no real hardware, controllers, stores or AI model.

## The problem

**Supermarket refrigeration, October–November 2026.** Starting on the night of 11 October (some reports say 12 October), attackers reached refrigeration controllers exposed to the internet, many with weak default logins, at hundreds of French supermarkets (reported as up to 700) and set units to defrost overnight. Stock had to be thrown away. A second wave on 2 November hit more than 100 shops in several European countries. Danfoss and Copeland/Dixell controllers were involved. On 9 November France accused a cyber unit linked to Iran's Revolutionary Guard Corps; Tehran denies it. No perpetrator had been identified for the November wave. Store counts differ between sources.
Sources: [Wikipedia](https://en.wikipedia.org/wiki/2026_European_refrigerator_hacks), [The Hacker News](https://thehackernews.com/2026/11/second-wave-of-cyberattacks-hits.html), [Al Jazeera](https://www.aljazeera.com/news/2026/11/3/very-cold-war-whos-attacking-europes-supermarket-freezers), [CNBC](https://www.cnbc.com/2026/11/21/cyber-attacks-fridges-cybersecurity.html).

**PocketOS, April 2026.** A Cursor coding agent running Claude Opus 4.6, working on a routine staging task, deleted a production database volume together with its backups through one API call that took about 9 seconds. One report says it used an API token it found in an unrelated file. Accounts differ on how the data was recovered and who is most to blame.
Sources: [AI Incident Database](https://incidentdatabase.ai/reports/7311), [Computing](https://www.computing.co.uk/news/2026/ai/ai-coding-agent-goes-rogue).

The common thread: once something holds a valid way in, nothing limits **how much** it can do **how fast**.

## Architecture

```
 contractors      AI agent       attacker with
 (cb CLI)         (scripted)     a stolen token
      \               |               /          fake controller page
       \              |              /           (honeypot) <--- attacker
        v             v             v                  |
   +---------------------------------------+           | revoke token,
   |  GATE: 7 checks, every command logged |<----------+ safe mode
   +---------------------------------------+
        |              |              |
        v              v              v
   +----------+  +-------------+  +------------------------------+
   | approvals|  | event log   |  | COORDINATOR                  |
   | (owner)  |  |             |  | kW budget, daily budget,     |
   +----------+  +-------------+  | leases, recovery checks      |
                                  +------------------------------+
        |                                     ^
        v  Modbus TCP                         | sensor temp, compressor kW,
   +---------------------------------------+  | defrost flag
   |  20 SIMULATED CONTROLLERS (450 kW)    |--+
   +---------------------------------------+
```

The gate, coordinator and honeypot are one Rust server program. The stores' controllers are a second program that it reaches over Modbus TCP (see [The controllers](#the-controllers)). "Offline" gates and a "hacked coordinator" are simulated inside the server.

## How it works

### The gate: 7 checks, in order

| # | Check | Refusal |
|---|---|---|
| 1 | **Who are you?** The token must belong to the actor and actor type. | `invalid_token`, `token_revoked` |
| 2 | **Allowed for this store?** Each contractor reaches 10 stores. | `store_not_reachable` |
| 3 | **Is the field sensitive?** | harmless fields pass here |
| 4 | **Within owner limits?** Setpoint ≤ -16 °C, alarm limit ≤ -10 °C, defrost 1–120 ticks. | `over_owner_limit`, `invalid_value` |
| 5 | **Does it match its reason?** (AI) The ticket's store must be the command's store. | `scope_violation` (token disabled), then approval |
| 6 | **Budget left?** Daily first, then at once (or the store's lease when offline). | `daily_budget_full`, `budget_full`, `lease_exceeded`, `lease_expired` |
| 7 | **Log it.** Every decision becomes an event. | |

A store in safe mode refuses every sensitive change (`store_in_safe_mode`).

### Sensitive-field map

| Sensitive | Harmless |
|---|---|
| `setpoint`, `defrost`, `defrost_duration`, `alarm_limit`, **and every unknown field** (fail closed) | `display_language`, `display_brightness` |

### Budget 1: kW at risk at once
- A risky command costs the store's cooling capacity × a heat factor: 1.0 up to 20 °C outside, 1.5 at 30 °C.
- The owner's limit is **100 kW** of a 450 kW fleet.
- A store already counted is not charged twice. `defrost: false` costs nothing.

### Budget 2: damage per day
- Every tick, every store warmer than -15 °C adds the degrees above that line.
- Over a rolling demo "day" of 10 minutes the limit is **6000 degree-ticks** (a tick is 0.5 s). This stops a patient attacker who waits for each store to recover.

### Physics-checked recovery
- The safety line is a fixed **-15 °C** that no remote command can move.
- Capacity is released only after 30 safe ticks (15 s) in a row, with no defrost and with the compressor having run.
- A **physically inconsistent reading** holds the budget and puts the store in safe mode: a fall of more than 1 °C while the compressor stayed off, a fall of more than 0.5 °C in one tick, or a sensor that rises less than 1 °C over 5 ticks of defrost.
- **Safe mode never turns equipment off.** It only blocks remote changes, until the owner unlocks.

### Leases and owner hard caps (coordinator offline)
- Stores 2, 6, 14 and 18 have a hard cap of 25 kW; all others 0. The sum equals the 100 kW fleet limit.
- Leases are handed out only from unused budget. Offline, a gate can spend only its own lease, which expires after 120 s. Risk already counted is never forgotten.
- The gate refuses any lease above its hard cap, whoever sends it.

### Honeypot with graduated response
A fake page for an invented controller, "FrostMaster RC-200", at `/honeypot/login`. The response applies when real credentials are used there.

| Signal | Response |
|---|---|
| Login only | alert |
| Login and a sensitive change | token revoked, the stores that actor reaches go to safe mode |
| Two such changes, or one plus an inconsistent reading, within 60 s | whole fleet in safe mode |

### AI scope check and trap tool
- An AI command outside its ticket's store, or without a ticket, is blocked and the agent's token disabled.
- Calling the decoy tool `force_defrost_all_sites` disables the token too. The tool does nothing.
- Inside the ticket's store, every sensitive change except ending a defrost still waits for the owner.

### Approvals and maintenance windows
- The owner approves or denies: sensitive AI changes, and any sensitive change covering two or more stores. Ending a defrost never waits.
- A single-store approval bypasses no budget and no safe mode.
- An approved multi-store job opens a 3-minute **maintenance window**: its kW is extra budget on top of the limit and its warmth is not counted against the day. Nobody but the owner can add risky changes to those stores meanwhile.

## Run it

Needs Rust (stable).

```
cargo run -p controller    # terminal 1: the 20 simulated controllers
cargo run -p server        # terminal 2: the gate, on port 3000
cargo build -p cli         # builds the CLI as target/debug/cb
```

Or everything in containers: [With Docker](#with-docker-shows-the-network-separation).

Run `target/debug/cb <command>`, or `cargo run -p cli -- <command>`.

**Dashboard:** <http://localhost:3000/fallback.html> (minimal backup dashboard). Files in `web/` are served at <http://localhost:3000/>. **Terminal view:** `cb watch`. **Fake controller:** <http://localhost:3000/honeypot/login>.

The server listens on all network interfaces and uses fixed demo tokens. Run it only on a network you trust.

| Command | What it does |
|---|---|
| `cb status` / `cb events` / `cb watch` | fleet table, last 20 events, live view |
| `cb alerts` | alerts raised for the owner (optionally also sent to Telegram: set `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` before starting the server) |
| `cb attack mass-defrost` | stolen contractor token tries all 20 stores |
| `cb attack slow` | one store at a time, waiting for recovery (about 6 minutes) |
| `cb attack spoof --store 1` | defrost, then a fake "all good" sensor reading |
| `cb ai poisoned-ticket` / `cb ai trap-tool` | tricked AI agent |
| `cb honeypot` | stolen token used on the fake controller |
| `cb maintenance`, `cb approve <id>`, `cb deny <id>` | defrost window for stores 1–5 and the owner's answer |
| `cb coordinator on\|off` | network partition |
| `cb hacked-coordinator` | huge lease offered to a gate (`--store`, `--kw`) |
| `cb defense on\|off` | with or without Circuit Breaker |
| `cb normal on\|off` | background legitimate work (on by default) |
| `cb heat <celsius>`, `cb unlock`, `cb reset` | weather, owner unlock, fresh start |
| `cb config show`, `cb config set <key> <value>` | owner's limits: both budgets, setpoint and defrost limits, hard caps |

## The controllers

The stores' controllers are a separate program that speaks **Modbus TCP** (one unit ID per store), and the gate reads and writes them over the network. The controllers are simulated; the protocol between the two programs is real. The server looks for them at `127.0.0.1:5502`; use `--controllers <host:port>` for another address.

**If a controller can't be reached**, the server logs it (`controller_unreachable`) and keeps running:
- The store is shown as unavailable. Sensitive changes and approvals for it are refused, even with the defense off. Harmless changes are still logged as allowed.
- No capacity is released for it, and the daily count keeps using its last reading.
- The server keeps retrying. When the controller answers again it logs `controller_restored`, and counted capacity is released only after the usual recovery checks.

**The honest limit:** the controllers have no authentication, and the gate does not see writes made directly to them by someone who bypasses it. Those changes are neither checked nor refused. This is why **network separation matters**: only the gate should be able to reach the controllers.

### With Docker (shows the network separation)

```
docker compose up --build -d
powershell -ExecutionPolicy Bypass -File demo/net-check.ps1     # or: sh demo/net-check.sh
docker compose down
```

Three containers: the controllers on an internal network, the gate on both that and a public network (port 3000), and an attacker on the public network only. The net-check shows that the attacker reaches the gate and the honeypot, but not the controllers. The first build took about 4 minutes on our laptop, downloads included.

## Demo script

Keep `cb watch` or the dashboard on screen.

1. **Normal maintenance is allowed.** `cb reset`, then watch routine work pass (the first routine defrost comes after about 40 s).
2. **Without the defense.** `cb reset`, `cb defense off`, `cb attack mass-defrost`: all 20 stores go red.
3. **With the defense.** `cb reset`, then within 40 s `cb attack mass-defrost`: 6 stores go red, the rest stay green.
4. **Poisoned AI ticket.** `cb reset`, `cb ai poisoned-ticket`: the ticket text is shown next to the blocked call.

Backup and Q&A: `cb coordinator off`, `cb attack spoof`, `cb honeypot`, `cb hacked-coordinator`, `cb maintenance` + `cb approve <id>`, `cb attack slow`. Run `cb reset` between scenarios: an attack can fill the daily budget and block risky commands for several minutes.

## Measured results

All results come from the simulation, at 30 °C outside, on the code of commit `11fa061`. Simulation measurements used a temporary test harness that drives the server's own gate, physics and normal-work generator with seeded random numbers; the harness is not committed. Normal work means a routine 6-second defrost about every 40 s, retried about 60 s later when there is no room. The current code has 156 tests (`cargo test`).

### Mass defrost with a stolen contractor token

| Situation | Stores put at risk |
|---|---|
| Defense off, fresh fleet | **20** (675 kW counted) |
| Defense on, fresh fleet | **6** (90 kW) |
| Defense on, during normal work (1000 random moments) | 4.5 new ones on average, between 2 and 6 |

The stolen token reaches only 10 of the 20 stores, so with the defense on, the reach check stops 10 and the budget stops 4 more.

### AI agent with a poisoned ticket
**0 of 19** injected calls got through (live run of `cb ai poisoned-ticket` against the server). The first call outside the ticket's store disabled the token, which also cancelled the agent's waiting request. The agent is a script, not a language model.

### Slow attack (200 simulated runs, with normal work)
Stopped by the daily budget after **5 stores** in 140 runs, 4 in 57, 6 in 2 and 3 in 1; on average after 5.9 minutes. Without normal work it was 5 stores in all 200 runs. A live run got 5.

| Outside | Stores the slow attack gets |
|---|---|
| 20 °C | 7–9 |
| 30 °C | 3–6 |
| 40 °C | 2–5 |

### Cost to legitimate work (200 simulated hours per column, 17,896 routine requests)

| | One mass defrost per hour | One mass defrost every 10 minutes |
|---|---|---|
| Allowed at the first attempt | 88.5% | 54.7% |
| Completed by the end of the hour | 100% | 95.5% (807 still waiting) |
| Average delay, all completed jobs | 39.5 s | 146.5 s |
| Average delay, jobs that had to wait | 344 s | 343 s |

- Without any attack (a separate run of 200 simulated hours), all 17,900 routine defrosts completed and the daily budget never refused one (highest count 881 of 6000).
- The daily budget is the main price. An earlier build without it completed 99.89% of routine work with a 7.0 s average delay under a mass defrost every 10 minutes, but could not stop the slow attack.

## Digital, AI and physical

| Surface | Threat | Features |
|---|---|---|
| **Digital** | stolen login, mass command, network partition, hacked coordinator | token and reach checks, sensitive-field map, owner limits, at-once budget, leases and hard caps, honeypot, event log |
| **AI** | injected instructions, agent acting beyond its job | scope check, trap tool, token disabling, owner approval for every risky AI change |
| **Physical** | spoiled stock, faked sensor, hot weather | fixed safety line, hot-day weighting, daily degree-tick budget, physics-checked recovery, inconsistent-reading detection, safe mode that never switches cooling off |

## Known limits

- **An attacker who stays under the budget is slowed, not stopped.** They can still warm several stores, and by using up the budget they also delay honest work.
- **Only traffic through the gate is protected.** We can't protect a controller that stays directly on the internet. In stores with our box, the October method (scanning the internet for controllers and logging in with default passwords) doesn't work, because the controller is only reachable through the gate. And even a stolen gate login can only put a limited amount of cooling at risk, not hundreds of stores. The gate does not detect writes made to a controller directly.
- **A fully compromised coordinator while online is not covered.** The only thing the gate enforces on its own is the hard cap on leases.
- **Spoof checks catch implausible readings, not all spoofing.** A fake that behaves like real cooling passes, and compressor data is trusted.
- **The daily budget uses the simulation's true temperature.** On real hardware it would depend on sensors that can be wrong or faked.
- **Careless owner approvals widen the budget.** A maintenance window goes beyond both the at-once and the daily limit. The reason shown to the owner is the requester's own text.
- **The AI scope check trusts the ticket sent with the command.** An agent that rewrites the ticket passes that check and is then stopped only by owner approval.
- **The owner token is all-powerful.** It can switch the defense off.
- **Authentication is mocked:** fixed tokens, no TLS, no rate limiting, permissive CORS.
- **State is in memory:** a restart loses it, and the event log is not tamper-proof.
- **Everything is simulated.** The physics is simple and believable, not validated; the numbers above describe this model only.

## Roadmap

- Signed budget receipts, so a gate can verify what the coordinator grants.
- mTLS between users, coordinator and gates.
- Signed gate updates.
- The Rust gate running on real hardware.
- Automatic discovery of sensitive fields on a controller.
- A degree-hour spoilage model in place of degree-ticks.

## Code map

| Path | Contents |
|---|---|
| `server/src/gate.rs` | the 7 checks |
| `server/src/coordinator.rs` | budgets, leases, recovery and reading checks |
| `server/src/approvals.rs` | approvals and maintenance windows |
| `server/src/honeypot.rs` | fake controller and graduated response |
| `server/src/alerts.rs`, `telegram.rs` | owner alerts and optional Telegram messages |
| `server/src/normal.rs` | simulated legitimate background work |
| `server/src/api.rs`, `state.rs` | HTTP API and in-memory state |
| `server/src/config.rs`, `field.rs` | owner's limits; the main loop and Modbus link to the controllers |
| `server/src/test_fleet.rs` | tests only: fridges inside the test process |
| `plant/` | physics of one store and the Modbus register map |
| `controller/` | simulated controllers as a Modbus TCP server |
| `cli/` | the `cb` command |
| `web/` | dashboard files |

API contract and design details: [CLAUDE.md](CLAUDE.md). Likely questions: [docs/QA.md](docs/QA.md).
