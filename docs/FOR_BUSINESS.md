# Circuit Breaker: how it works

A 48-hour hackathon prototype. Sections a) to f) describe the design and the behaviour of our software; section h) says what is simulated.

## a) What we install

- **One gate box per store**, between the internet and the old fridge controller. The controller is cabled only to the gate, and its firmware is not changed.
- **One coordinator per chain**, at headquarters or in the cloud. It shares out the chain's risk budget among the gates.

## b) The 7 checks on every remote command, in order

| # | Check | Example |
|---|---|---|
| 1 | **Who are you?** | A wrong or cancelled login is refused. |
| 2 | **May you touch this store?** | A contractor responsible for stores 1 to 10 cannot change store 15. |
| 3 | **Is this setting sensitive?** | Screen brightness passes at once. Defrost or temperature goes on to the next checks. Unknown settings count as sensitive. |
| 4 | **Is it within the owner's limits?** | Setting a freezer's target to -10 °C is refused; the highest allowed is -16 °C. |
| 5 | **For AI: does it match the job?** | The repair ticket is for store 12, the AI tries store 14: blocked, and the AI's access is cancelled. |
| 6 | **Is there budget left?** | About 90 kW is already at risk. Another store costing 15 kW is refused, because the limit is 100. |
| 7 | **Record it.** | Every decision, allowed or refused, goes into the log. |

Some changes also wait for the owner's approval: every sensitive change by an AI, and any sensitive change to two or more stores at once.

## c) The budget

- The owner sets the most cooling that may be at risk **at once**: 100 kW out of 450 kW in our test chain of 20 stores.
- A risky command costs **store size × heat factor**. The factor is 1 up to 20 °C outside and 1.5 at 30 °C, so a 10 kW store costs 15 kW on a hot day.
- A **daily limit** also adds up how long, and by how much, stores were too warm (above -15 °C). It stops a patient attacker who takes one store at a time. It is checked when a new command arrives, so work already allowed can push the total past the limit.
- Capacity is **released only when recovery is proven**: the temperature sensor reads safe for a while **and** the compressor has actually been running.
- **Impossible readings are caught**, for example a temperature falling while the compressor is off. The capacity stays counted and the store is locked against remote changes until the owner unlocks it. A lock never switches cooling off. A clever fake that imitates real cooling would pass.

## d) When something fails

| Failure | What happens |
|---|---|
| **Coordinator down** | Each gate may use only the allowance it already holds (a "lease"). By default only stores 2, 6, 14 and 18 can have one, up to 25 kW each. It expires after 2 minutes. The other stores refuse risky remote commands. |
| **Coordinator hacked** | A gate refuses any lease above the maximum the owner set for that store. This is the protection we have against a hijacked coordinator; it does not cover everything such a coordinator could do. |
| **Gate or power down** | By design, the controller is simply cut off from remote access and the fridges keep running on their local program. We have not tested this on real equipment. |
| **AI tricked** | It cannot act outside its job's store, and even inside it every risky change waits for the owner. |

## e) Traps

- **Honeypot:** a fake controller login page. A real stolen login used there raises an alert. If it then tries to change something, that login is cancelled and the stores it could reach are locked. Repeated signals within a minute lock the whole chain. Cooling keeps running.
- **Trap tool for AI:** a decoy action called "defrost all sites" that does nothing. An AI agent that tries it loses its access.

## f) Day to day

- Most defrosts are scheduled inside the controller itself and never pass through the gate. The gate checks only **remote** commands.
- Routine remote work that does not fit the budget is **postponed and retried**, in the demo about a minute later.
- For bigger jobs the owner can approve a **maintenance window** (about 3 minutes in the demo). It deliberately allows more than the normal limits for the approved stores.
- To keep the demo short, **one "day" lasts 10 minutes**.

## g) Our measured numbers

From our simulation, at 30 °C outside unless stated.

| Scenario | Result |
|---|---|
| Stolen contractor login, mass defrost, **without** us | **20 stores** at risk (counted as 675 kW with the heat factor) |
| The same, **with** us, quiet fleet | **6 stores** (90 kW). That login reaches only 10 stores. |
| The same, during normal maintenance (1000 random moments) | 4.5 new stores on average, between 2 and 6 |
| Tricked AI agent | **0 of 19** injected commands got through |
| Patient attacker (200 runs) | Stopped after 5 stores in 140 runs, 4 in 57, 6 in 2, 3 in 1; on average after 5.9 minutes. Range: 7 to 9 stores at 20 °C, 3 to 6 at 30 °C, 2 to 5 at 40 °C. |

| Cost to honest work (200 simulated hours each, 17,896 requests) | One mass attack per hour | One every 10 minutes |
|---|---|---|
| Allowed at the first try | 88.5% | 54.7% |
| Completed by the end of the hour | 100% | 95.5% (807 still waiting) |
| Average delay, all completed jobs | 39.5 s | 146.5 s |
| Average delay, jobs that had to wait | 344 s | 343 s |

Without any attack (a separate run), all 17,900 routine jobs were completed and the daily limit never refused one.

## h) Real and simulated

- **Real, working code:** the gate's decisions, the budgets, the physics checks, leases, the honeypot, the AI job check, and communication with the controllers over Modbus TCP, a standard industrial protocol.
- **Simulated:** fridges and controllers, attackers, the AI agent (a script, not a real AI model), and the separate boxes (gates and coordinator run as one program on one laptop). Logins are fixed demo tokens (one per actor). A real deployment would use per-person logins with MFA; that is out of scope for the demo.

## i) What we do NOT do

- **We would not have stopped the October attacks on our own.** Those controllers were directly on the internet. We protect only controllers that sit behind our box.
- **No real login or MFA in the demo.**
- **No physical security.** Someone physically inside the store is the security company's job.
- **We limit damage, we do not prevent all of it.** An attacker who stays within the budget can still warm several stores.

## j) In one line

**Others check who gets in. We limit how much damage anyone who gets in can do, in kW, checked against physics.**
