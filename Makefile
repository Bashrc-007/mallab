.PHONY: check lint test pwsh-parse shellcheck canary

check: lint test pwsh-parse shellcheck

lint:
	ruff check .

test:
	pytest

pwsh-parse:
	pwsh -NoProfile -File tests/Test-PowerShellParse.ps1

shellcheck:
	shellcheck -S warning host/initialize-host-linux.sh host/initialize-host-macos.sh scripts/publish-github.sh

canary:
	mcs -nologo -target:winexe -optimize+ -r:System.dll -out:/tmp/MalLabCanary.exe tools/canary/MalLabCanary.cs
	python guest/lab/pe_triage.py /tmp/MalLabCanary.exe /tmp/MalLabCanary.pe.json
