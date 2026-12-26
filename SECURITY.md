# Security policy

MalLab executes live malware inside a virtual machine. Treat it as security tooling, not a toy.

## Responsible use

- Use MalLab only on samples you are authorised to analyse, on hardware you own or are allowed to use for this purpose.
- Run it on a **dedicated analysis host**, never on a corporate-managed endpoint or a machine holding sensitive data.
- Keep VMware Workstation, the host OS and the guest snapshot patched. Hypervisor escapes exist.
- Store samples only as password-protected archives (`infected` by convention). Never extract them on the host.
- Indicators that MalLab produces are labelled **Suspicious** until threat intelligence or incident response confirms
  them. Do not push them straight into blocking controls.

## What the design protects against (summary)

| Risk | Control |
|---|---|
| Sample reaches the internet | Host-only network, no gateway, FakeNet-NG answers all traffic |
| Guest attacks the host | Host firewall (nftables `mallab-nft` / Windows Firewall) drops every guest-initiated connection; clipboard, drag-and-drop and shared folders disabled |
| Malware lands on the host | Only allow-listed text types are expanded on the host; binaries return AES-256 encrypted |
| Prompt injection via strings/code/logs | Agent has no shell and no web; `guard.py` confines file access; evidence is untrusted data by policy |
| Runaway agent | Per-stage turn caps, optional budget cap, every stage logged |

Full details: [docs/security-model.md](docs/security-model.md).

## Reporting a vulnerability

If you find a weakness in MalLab's isolation, guard hook, or artifact handling (for example a path that lets guest
content reach the host unencrypted, or a way for sample content to make the agent run code on the host), please
**do not open a public issue**. Use GitHub's *Report a vulnerability* (Security tab → Advisories) on this
repository. Include the version/commit, a description, and reproduction steps with a **benign** test case only.

You can expect an acknowledgement within 7 days.
