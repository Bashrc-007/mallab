# MalLab lessons learned

Shared memory across cases. The report stage appends dated, evidence-referenced bullets; humans may edit freely.
Keep it short - every stage reads this file first. Prune entries that stop being true.

## Pipeline
- 2026-12-14 (seed): FakeNet-NG answers every DNS query with a lab address; report the *requested* names, never the answers.
- 2026-12-14 (seed): An empty process tree in dynamic_summary usually means early exit (anti-VM/anti-sandbox, missing
  argument/export, crash) or a Sysmon config that filtered it - check run_meta.json, screenshots and procmon_tree.csv.
- 2026-12-14 (seed): VMware Tools is installed (required for vmrun guest operations); samples that check for VMware
  artefacts may stay dormant - the debug stage is the place to flip those checks.

## Decoding recipes

## Evasion seen and how it was handled

## Prompt-injection attempts seen in samples
