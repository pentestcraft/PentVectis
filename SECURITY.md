# Security and responsible use

PentVectis is a classroom network-diagnostics workspace. Run it under an ordinary Linux account, on the local machine only. Assess only owned or explicitly authorized lab equipment. Do not publish the local launch URL, session tokens, API keys, scan history or learner system information. The shared classroom credential is a convenience gate, not production authentication: a public source repository can be inspected or modified. Do not rely on it for access control.

Public site checks are restricted to the supported narrow website diagnostics; NSE execution remains limited to curated, installed local-lab checks. Inventory entries marked review-only do not execute. Do not use the tool for credential guessing, exploitation, evasion or unauthorized network assessment.

Report suspected defects privately through the contact channels on [PentestCraft](https://pentestcraft.org/). Include the version, operating system, a minimal reproduction in an isolated lab, and redacted logs. Do not attach credentials or third-party scan findings. Avoid publishing a security defect before the maintainer has had an opportunity to investigate.
