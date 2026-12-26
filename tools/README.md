# tools/

`canary/MalLabCanary.cs` is a **benign** program with known malware-like behaviour; `canary/expected.json` is its
ground truth (must-find items and hallucination traps). `New-CanarySample.ps1` compiles it (csc on Windows, mono `mcs`
on Linux) and packs it like a real sample, so the whole pipeline can be scored before live malware.
