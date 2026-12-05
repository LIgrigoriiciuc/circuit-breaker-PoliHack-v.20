# Circuit Breaker, explained for the business side

## What we built

1. Circuit Breaker is designed as one gate box per store, placed between the internet and the old fridge controller, so every remote command has to pass through it.
2. One coordinator per chain of stores hands out a shared budget, measured in kW of cooling capacity, that limits how much can be put at risk at the same moment and over a day.
3. The limit applies to a hacker with a stolen password, a tricked AI assistant, a careless contractor, and even a faulty or hijacked coordinator, whose grants to a gate can never exceed the cap the owner set for that store.
4. Capacity is freed again only when temperature and compressor readings show that the equipment really recovered.
5. It is a 48-hour hackathon prototype: the gates and the coordinator run as one program on one laptop, with no real equipment.

## What is real and what is simulated

**Real, working code**

| Part | What it does |
|---|---|
| The gate's 7 checks | Every remote command is checked: who is asking, whether they may touch that store, how sensitive the change is, whether it is within the owner's limits and (for AI) matches its task, and whether there is budget left. Every decision is recorded. |
| The kW budget | Caps how much cooling can be at risk at once. |
| Physics checks on sensors | Readings that cannot physically happen are not trusted, and the store is locked against remote changes. |
| Leases when the coordinator is offline | The "coordinator" is the central part that hands out budget. If it is cut off, each store can only use the small share it was already given. |
| The honeypot | A fake controller login page. Using a stolen login there and trying to change something gets that login cancelled. |
| The AI scope check | An AI assistant working on one store's repair ticket cannot act on another store. |
| Modbus TCP to the controllers | Our software can talk to the (simulated) controllers over the network using a standard industrial protocol. |

**Simulated**

- The separate gate boxes: in the demo, all gates and the coordinator are one program.
- The fridges, controllers, stores, temperatures and sensors.
- The attackers.
- The AI agent: it is a script that plays the part, not a real AI model.
- Logins: fixed demo tokens (one per actor). A real deployment would use per-person logins with MFA; that is out of scope for the demo.
- The coordinator going offline or being hacked: a switch inside the demo.

## Our measured numbers

All from our simulation, with 30 °C outside unless stated. They describe our model, not real stores. The test fleet is 20 stores with 450 kW of cooling.

**A stolen contractor login tries to switch many stores into defrost at once**

| Situation | Stores put at risk |
|---|---|
| Without Circuit Breaker | **20** (all of them; counted as 675 kW, because hot weather weighs 1.5 times) |
| With Circuit Breaker, quiet fleet | **6** (90 kW) |
| With Circuit Breaker, during normal maintenance (1000 random moments) | 4.5 new ones on average, between 2 and 6 |

That contractor login can reach only 10 of the 20 stores. With protection on, the access check stops 10 and the budget stops 4 more.

**A tricked AI assistant:** 0 of 19 injected commands got through.

**A patient attacker, one store at a time (200 simulated runs):** stopped by the daily limit after 5 stores in 140 runs, 4 in 57, 6 in 2 and 3 in 1, on average after 5.9 minutes of demo time. Depending on the weather, the attacker gets 7 to 9 stores at 20 °C, 3 to 6 at 30 °C and 2 to 5 at 40 °C.

**What it costs honest work** (200 simulated hours per column, 17,896 routine maintenance requests)

| | One mass attack per hour | One mass attack every 10 minutes |
|---|---|---|
| Allowed at the first try | 88.5% | 54.7% |
| Completed by the end of the hour | 100% | 95.5% (807 still waiting) |
| Average delay, all completed jobs | 39.5 seconds | 146.5 seconds |
| Average delay, jobs that had to wait | 344 seconds | 343 seconds |

Without any attack, all 17,900 routine jobs in a separate run were completed and the daily limit never refused one.

## How we compare

| | Remote access (Claroty, Xona, Cyolo, BeyondTrust) | Monitoring (Nozomi, Dragos, Armis) | Vendor patches (Danfoss, Copeland) | Circuit Breaker |
|---|---|---|---|---|
| Question it answers | WHO may log in? | What's happening on the network? | Is this one device fixed? | HOW MUCH damage can any login do? |
| Stolen valid login | Gets in | Alerts after the fact | Doesn't help | Capped: max X kW at risk |
| Tricked AI agent | Not designed for it | Not designed for it | - | Scope check + owner approval |
| Fake sensor readings | - | Can flag some anomalies | - | Physics check, stays locked until recovery is proven |
| Central server down/hacked | Depends on cloud | - | - | Each store spends only its own capped lease |
| Old unpatchable controllers | Partly | Watches only | Needs new firmware | Box in front, controller unchanged |

## In one line

**They check who gets in. We limit how much damage anyone who gets in can do, measured in kW and checked against physics.**

## Three honest limits a judge might raise

1. **"This is not real hardware."** Correct. Fridges, controllers and sensors are simulated with simple physics that has not been validated against real equipment. Our numbers show how the idea behaves in our model.
2. **"Your logins are not secure."** Correct for the prototype. It uses fixed demo tokens (one per actor). A real deployment would use per-person logins with MFA; that is out of scope for the demo. There is also no encrypted connection.
3. **"What if someone goes around your box?"** Then it cannot help. If a controller can be reached directly, for example from the internet, changes made that way are neither blocked nor noticed by us. The controllers must be on a separate network that only Circuit Breaker can reach.
