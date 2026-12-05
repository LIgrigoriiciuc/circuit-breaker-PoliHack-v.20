# Questions and answers

Short answers, limited to what the code does today. Measurements and their method are in the [README](../README.md#measured-results).

## The idea

**What is new here? Isn't this just rate limiting?**
It limits physical capacity at risk, not requests. A command costs the store's cooling kW (more on a hot day), and the cost is returned only when sensor and compressor data show recovery, not after a timer.

**Why not just use stronger passwords or 2FA?**
We'd want both, and a real deployment should have them. But they only answer WHO gets in. They don't help when the person who gets in is legitimate: a contractor's laptop that is already logged in and gets taken over, a tired technician who makes a mistake, or an AI agent with a valid session that gets tricked by a poisoned ticket. In October the attackers used weak and default passwords, but the next attack can use a real session. We're the layer after login: anyone short of the owner can only put a limited amount of cooling at risk, unless the owner approves more.

**Would it have stopped the 2026 supermarket attacks?**
We can't protect a controller that stays directly on the internet. In stores with our box, the October method (scanning the internet for controllers and logging in with default passwords) doesn't work, because the controller is only reachable through the gate. And even a stolen gate login can only put a limited amount of cooling at risk, not hundreds of stores. Behind the gate, in our simulation, a stolen contractor token gets 6 stores instead of 20.

**Six stores can still spoil. Is that good enough?**
It is damage limitation. An attacker under the budget is slowed, not stopped. The owner chooses the limit: lower means less damage and more waiting for honest work.

**Why 100 kW and 6000 degree-ticks?**
Demo values tuned on the simulation: 100 kW is about 22% of the 450 kW fleet, and 6000 is about five full defrosts at 30 °C. The owner can change them (`cb config set`, or `PUT /api/config`); every change is logged.

**How does the gate talk to the controller?**
Through a cable. The controller's existing network port (Ethernet, Modbus TCP; older models RS-485 serial, Modbus RTU) is plugged into the gate instead of the router. The gate reads the controller's registers every 0.5 s (temperature, compressor, defrost, setpoint) and is the only thing that writes to them, after its checks. Setup once at install: controller address per fridge, controller model (each vendor uses different register numbers, so we'd ship a profile per model; the demo has one), optionally a current clamp on the compressor for an independent power reading, and the owner's limits. Today only Modbus TCP with one register map is implemented.

## Budgets

**What stops an attacker who waits for each store to recover?**
The daily budget. In 200 simulated runs at 30 °C the slow attack got 3–6 stores (5 in 140 runs) before being refused.

**What does it cost honest users?**
With no attack, all 17,900 routine defrosts in 200 simulated hours completed. With one mass defrost per hour, all completed, with a 39.5 s average delay. With one every 10 minutes, 95.5% completed within the hour, with a 146.5 s average delay.

**So an attacker can block honest maintenance?**
Yes, for risky changes. A filled daily budget refuses them for everyone until old damage drops out of the 10-minute window. Harmless changes still work, and so does ending a defrost on a store that is not in safe mode. The owner can approve a multi-store maintenance window.

**What happens on a very hot day?**
Costs rise 5% per degree above 20 °C. At 40 °C a 50 kW store costs the whole 100 kW; above that, a single-store command on it is refused, and it needs an approved multi-store job.

**Can a counted store be hit again for free?**
It costs nothing more at once, because its capacity is already counted. The extra warming still counts against the day.

**Can a remote user move the safety line by raising the setpoint?**
No. The line is a fixed -15 °C, and remote setpoints above -16 °C are refused.

## Physical layer

**Can you detect sensor spoofing?**
Some of it. We flag readings the equipment could not produce: falling with the compressor off, falling faster than 0.5 °C per tick, or staying flat during a defrost. We call it a "physically inconsistent reading", not proven spoofing. A patient fake that imitates real cooling passes.

**What if the compressor data is faked too?**
The checks trust it. That is a limit.

**Does safe mode switch refrigeration off?**
Never. It blocks remote changes to sensitive fields. That includes a remote "stop defrost"; the simulated controller still ends a defrost by itself when its duration is over.

**How is safe mode lifted?**
The owner runs `cb unlock`. Held capacity is released only after recovery is proven again. A revoked token stays revoked until the demo is reset.

## AI

**Is there a real AI model in the demo?**
No. The agent is a script that obeys the line injected into a ticket. The defense does not depend on what produced the command.

**How do you detect prompt injection?**
We don't try to read the text. We check what the agent does: a command outside the ticket's store is a violation, and the token is disabled.

**What if the injected instruction targets the ticket's own store?**
It passes the scope check and then waits for the owner. While the defense is on, no AI change that adds risk is applied without approval; ending a defrost, which restores cooling, does not wait.

**Can the agent forge the ticket?**
Yes, in this MVP: the ticket arrives with the command. A forged store number passes the scope check but still needs owner approval. A real deployment should fetch tickets from the ticketing system itself.

**Can an AI avoid the AI checks by calling itself human?**
Not with its own token: each token is bound to its actor type. If it holds a human's token, it is treated as that human.

**What is the trap tool?**
`force_defrost_all_sites`: a decoy that does nothing. An agent that calls it loses its token.

## Coordinator and offline mode

**What happens if the coordinator is unreachable?**
Each gate spends only its own lease. By default 4 stores have a 25 kW cap and 16 have none, so those 16 refuse risky remote commands. This is deliberately conservative. Leases expire after 120 s; recovery checks keep working.

**What if the coordinator is hacked?**
A gate refuses any lease above its owner-set hard cap, and the caps add up to no more than the fleet limit. A coordinator that is fully compromised while online is **not** covered beyond that.

**Are gates really separate devices?**
No. Gate and coordinator are modules of one server process; the partition is a simulated switch. Offline gates also read the same daily count, which separate devices could not do without synchronising.

## Honeypot

**Can a random visitor trigger a lockout?**
No. Only a real username and token pair triggers the response. Anything else is logged.

**Can someone with a stolen token lock out the whole fleet on purpose?**
Yes: two sensitive changes on the fake controller within 60 s put every store in safe mode. Cooling keeps running, but remote changes stop until the owner unlocks.

**Why would an attacker find the fake page?**
In a real network it would sit where scanning finds it. In the demo we visit it with `cb honeypot`.

## Alerts

**How is the owner alerted?**
The server raises one `alert` event per incident: more than 80% of the kW budget in use, three blocked risky commands by the same caller within 30 s, use of the fake controller, a physically inconsistent reading, a disabled token, or a setting changed with the owner's token (limits, defense, normal operations, unlock). `cb alerts` lists them and `cb watch` highlights them in red. If a Telegram bot token and chat id are set when the server starts, each alert is also sent as a Telegram message; this never delays the gate, and a failed message is only noted on the server console, not retried. There is no email, SMS or phone call, and an alert does not need to be acknowledged.

**What if the owner's login is stolen?**
It is still all-powerful: it can switch the defense off or raise the limits, and the alert does not stop that. But each such change raises an alert with the old and new value, and switching the defense off always does, so with Telegram configured the real owner hears of it at once. A reset also clears the log and its alerts without raising one; messages already sent to Telegram stay there.

## Approvals

**Doesn't an approval just reopen the hole?**
For one store it bypasses nothing: safe mode and both budgets are checked when the owner approves. For several stores it deliberately grants extra budget and exempts that planned warmth from the daily count, for at most 3 minutes. A careless owner widens the limit.

**Can an attacker pile extra commands onto an approved window?**
No. Further risky commands on those stores from anyone but the owner are refused until they recover or the window ends.

**Can an attacker flood the owner with requests?**
Identical requests are merged, and each actor can have at most 10 waiting.

## Engineering

**Where are the simulated fridges?**
In a separate program, the controller, which the gate reads and writes over Modbus TCP every 500 ms. The server has no fridges of its own: stop the controller and every store shows as unavailable. Only the automated tests run the same physics inside one process, to fast-forward time.

**How is the owner protected?**
Owner actions need the owner token. Logins are fixed demo tokens (one per actor). A real deployment would use per-person logins with MFA; that is out of scope for the demo. There is also no TLS or rate limiting. This is not production security.

**What survives a restart?**
Nothing: state and the event log are in memory.

**How was it tested?**
156 automated tests (`cargo test`), live runs of the CLI scenarios, and seeded simulations for the figures in the README. The measurement harness was temporary and is not in the repository.

**What would you do next?**
Signed budget receipts, mTLS, signed gate updates, the Rust gate on real hardware, automatic discovery of sensitive fields, and a degree-hour spoilage model.
