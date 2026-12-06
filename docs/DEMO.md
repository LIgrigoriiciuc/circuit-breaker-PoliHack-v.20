# Demo

## Code (click in order)

1. [main starts the gate](../server/src/main.rs#L38)
2. [Job 1: the watching loop](../server/src/field.rs#L321)
3. [Job 2: the web server gets the address book](../server/src/main.rs#L67)
4. [the address book: /api/command → post_command](../server/src/api.rs#L56)
5. [post_command calls the gate](../server/src/api.rs#L159)
6. [handle calls decide](../server/src/gate.rs#L178)
7. [the 7 checks](../server/src/gate.rs#L216)
8. [check 6: does it fit in the budget?](../server/src/coordinator.rs#L59)
9. [when the budget comes back](../server/src/coordinator.rs#L276)

## Before

```powershell
docker compose up -d
```

Open http://localhost:3000/ and press Ctrl+F5.

## Run

```bash
bash demo/main-demo.sh
```

## Extras

```bash
bash demo/4-fake-sensor.sh
bash demo/5-honeypot.sh
bash demo/6-approval.sh
bash demo/9-ai-honest-job.sh
```

## If it breaks

```bash
cb reset
```
