# 🚀 GitHub publication and SEO checklist

Use this guide to publish the PentestCraft-owned PentVectis release. This package is prepared for publication; it has not been uploaded to GitHub.

## Recommended repository metadata

**Repository name**

```text
PentVectis
```

**Description**

```text
PentVectis by PentestCraft — a Kali Linux graphical network diagnostics and Nmap NSE learning toolkit for authorized cybersecurity labs, TLS/HTTP checks and local evidence review.
```

**Website:** https://tools.pentestcraft.org/

**Suggested topics**

```text
pentvectis
pentestcraft
kali-linux
network-diagnostics
network-scanner
nmap
nse
cybersecurity
network-security
security-education
linux
python
sqlite
tls
ethical-hacking
```

Use topic names that truly describe the release. Do not claim 400+, 500+ or 612 executable scripts, all-in-one exploitation, vulnerability detection guarantees, antivirus bypass or unverified functionality.

## Publish in GitHub

1. Sign into your GitHub account and create a repository named PentVectis under your own or your approved organization account.
2. Extract the release archive. Upload the **contents** of the PentVectis-Network folder to the repository root, not only the ZIP. Keep directory paths unchanged so README images and guide links work.
3. Confirm README rendering and file permissions. Add the repository description, website and relevant topics using GitHub's repository settings. Check the README text on desktop and mobile.
4. Review asset ownership and choose an appropriate source-code license before inviting redistribution. The release currently identifies copyright and third-party license obligations; it does not grant an invented open-source license.
5. Create a release tagged `v1.1.0` with the title and notes below. Attach the release ZIP as the release asset if desired.
6. Publish the official introductory tutorial on the supplied YouTube channel, then add its specific video URL to the README when known. The channel link is used now.
7. Verify the README images, links, release attachment, documentation, security guidance and download instructions from a signed-out view.

## Suggested release title and notes

**PentVectis v1.1.0 — Kali Linux Network Diagnostics & NSE Learning Toolkit**

- 14 network tool integrations covering local diagnostics, report review and passive exact-IP metadata.
- 75 tool profiles, including 41 Nmap options and 37 reviewed executable NSE diagnostic profiles when installed and applicable to an authorized lab target.
- 612 reference NSE filenames, automatic local inventory refresh and multiple selection.
- 28 branded, clearly marked interface illustrations, 14-tool lab manual, loopback HTTP practice fixture and optional actual UI screenshot capture.
- PentestCraft introduction, developer profile, classroom login with official video channel link, system information, history and JSON exports.
- 15 Python tests and a frontend regression test; third-party live scanner and actual Kali GUI validation should be completed by the maintainer.

## Screenshot and privacy checklist

- Preview PNGs are deliberately labelled interface illustrations, not real scan evidence. Keep that label when sharing them.
- Run the actual browser capture task described in the README on Kali when a working browser is available; inspect every capture for secrets before publication.
- Do not commit scan history databases, generated result exports, API keys, launch URLs, credentials, personal machine data or third-party client findings.
- Public code is inspectable. The shared classroom login cannot be used as a secure access-control requirement; the YouTube tutorial is a learning/access-instructions channel.
- Keep third-party executables and scripts out of the repository unless their licenses and redistribution terms have been reviewed.

## Discoverability recommendations

Use consistent brand spelling **PentVectis**, meaningful release titles, accessible image alt text, real tutorials, concise issue descriptions and accurate keywords in natural sentences. Connect the tutorial and tools website to the repository after publication, and add the release page link back to the video description. Publish useful updates and answer reproducible support issues. None of these steps guarantees a search ranking or indexing timeline.

[Return to README](../README.md)
