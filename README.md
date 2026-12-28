# 🦅 PentVectis Network Scanner v1.1.0 — Kali Linux Cybersecurity Lab Toolkit

<p align="center">
  <img src="static/assets/pentestcraft.png" alt="PentestCraft cybersecurity training and network diagnostics" width="760">
</p>

**Discover. Analyze. Secure.**

PentVectis is a PentestCraft network security learning workspace for Kali Linux and Linux systems. Built by **Farakh Fareed**, it combines a desktop-style graphical interface, local network diagnostics, Nmap NSE inventory, service-port observations, HTTP/TLS checks, reporting, and structured classroom exercises in one place. It is designed for cybersecurity learners, instructors, and defenders working with systems they own or are authorized to assess.

> 🔐 **Get classroom access:** Watch the official PentestCraft tutorial on the [PentestCraft YouTube channel](https://www.youtube.com/channel/UCP-Ly1DndR9VqOixrBa1fag/) to obtain the login details. The credentials are intentionally not printed in this README. The login is a local shared classroom gate, not production-grade security.

**Developer:** Farakh Fareed · **Powered by:** PentestCraft · **Release:** 1.1.0 · **Platform:** Kali Linux / Linux · **Interface:** GUI + Python backend

![PentVectis Network Scanner v1.1.0 real Kali Linux dashboard — PentestCraft](docs/previews/dashboard-live.png)

> **Dashboard screenshot:** The image above combines two real screenshots of PentVectis running on Kali Linux. The local machine IP addresses are hidden for privacy. The remaining interface illustrations use example data and are not evidence of completed scans. See [Real UI screenshots](#-real-ui-screenshots-and-tests) for the optional screenshot capture procedure.

## 📚 Table of contents

- [Feature overview](#-feature-overview)
- [Requirements](#-system-requirements)
- [Install PentVectis](#-installation-on-kali-linux)
- [Startup and login walkthrough](#-first-launch-and-classroom-login)
- [Dashboard and target selection](#-dashboard-and-first-network-assessment)
- [Nmap and NSE Script Engine](#-nmap-and-nse-script-engine)
- [Results, export and history](#-results-output-and-scan-history)
- [Tool Manager and settings](#-tool-manager-settings-and-about)
- [14 tool integrations and practical labs](#-tool-integrations-and-hands-on-labs)
- [Troubleshooting](#-troubleshooting)
- [Architecture and privacy](#-architecture-and-privacy)
- [Real UI screenshots and tests](#-real-ui-screenshots-and-tests)
- [GitHub release](#-github-release-and-discoverability)
- [Responsible use and attribution](#-responsible-use-and-attribution)

## ⚡ Feature overview

**Verified scope update (28 December 2026):** Supports routine diagnostics for public IPs, hostnames and HTTP(S) origins. Public IP/URL dialogs retain all profiles, with the six compatible website checks prioritized across the 14-tool interface. Advanced supported local profiles are also available after exact-host verification of a globally numbered on-link lab or owned dedicated public IPv4 server. The separate proof helper requires control of the host, not just classroom login. See [Target compatibility and verification](docs/TARGET_HANDLING.md) for the VMware setup, public dedicated-server verification and CTF limitations.

| Feature | What is actually included |
| --- | --- |
| Tool library | 14 network-security tool cards; 75 executable and report-review profiles combined |
| Nmap options | 41 profiles: 37 individually named NSE diagnostic profiles, one multiple-NSE profile, three connection/service profiles |
| NSE inventory | 612 supplied reference filenames; additional local files may be discovered |
| Active NSE diagnostics | Up to 37 when corresponding standard Nmap scripts are installed, for authorized local lab targets only |
| Multi-selection | Select multiple inventory items; run up to four supported installed diagnostic scripts together |
| TCP service presets | 64 numbered service ports; choose 1–12 in compatible profiles |
| Tool Manager | Installation status, explicit package installation request, official documentation links |
| Target handling | Automatic IP, hostname or HTTP(S) origin detection; original input and pinned resolved IP shown separately |
| Public website checks | Built-in DNS summary, HTTP(S) HEAD/security headers, verified TLS certificate and standard web port reachability |
| Results | State, port, protocol and service observations; output, history, JSON export |
| Inventory export | Complete local NSE filename/status metadata export independent of filters |
| System panel | Hostname, username, CPU, RAM, disk, kernel, own IPs, internet and selected target |
| Shodan | Optional exact-IP passive lookup with the learner's own API key |
| Privacy | Loopback-only app server, local SQLite history, no app telemetry |

PentVectis does not automate exploitation, password guessing, phishing, security evasion or broad network sweeps. Inventory entries are not all executable. Report imports preserve supplied evidence; they do not perform or confirm a vulnerability scan.

## 🖥️ System requirements

- Kali Linux or a compatible Linux desktop; Python 3.10+.
- An ordinary non-root account and a working Chromium/Chrome or default web browser.
- Internet connectivity is required for login and scan submission.
- Optional Linux tools are detected individually. You do not need to install all 14 before launching.
- For network labs, use loopback or an isolated, explicitly authorized lab. Do not expose the local app or test fixture to other networks.

## 🚀 Installation on Kali Linux

### Option A — GitHub clone (recommended)

Clone the official repository and launch PentVectis with Python 3:

```bash
git clone https://github.com/pentestcraft/PentVectis.git
cd PentVectis
python3 pentvectis.py
```

The application has no mandatory third-party Python dependency for its normal launcher. It opens the PentestCraft-branded startup sequence and classroom login. The Python process also opens the official PentestCraft websites.

### Option B — Official ZIP release

Download [PentVectis v1.1.0](https://github.com/pentestcraft/PentVectis/releases/tag/v1.1.0) or the [release ZIP](https://github.com/pentestcraft/PentVectis/releases/download/v1.1.0/PentVectis_Network_Scanner_v1.1.0.zip), then extract and run:

```bash
unzip PentVectis_Network_Scanner_v1.1.0.zip
cd PentVectis-Network
python3 pentvectis.py
```

If the dedicated app window does not open, launch the browser version instead:

```bash
python3 pentvectis.py --browser
```

The server listens only on the local loopback interface at a random port and prints a private launch URL if the app window cannot open. Keep that URL private. Use Ctrl+C in the launching terminal to stop the app.

## 🦅 First launch and classroom login

### 1. PentestCraft introduction — 30 seconds

The first screen introduces the training platform, its branding and the purpose of PentVectis. Enable audio using the sound control when your browser prevents autoplay.

![PentestCraft introduction screen illustration](docs/previews/01-introduction.png)

### 2. Developer introduction — 30 seconds

The developer screen presents Farakh Fareed, the project identity and developer photograph.

![Farakh Fareed developer introduction screen illustration](docs/previews/02-developer.png)

### 3. Educational-use disclaimer — 10 seconds

Read the authorization disclaimer. The entire opening sequence lasts approximately 70 seconds. The startup audio and eagle-like transition cue are packaged locally.

![Educational-use disclaimer screen illustration](docs/previews/03-disclaimer.png)

### 4. Retrieve the classroom login

Visit the [official PentestCraft YouTube channel](https://www.youtube.com/channel/UCP-Ly1DndR9VqOixrBa1fag/), locate the PentVectis tutorial, and follow the instructor's classroom access instructions. If the tutorial is not yet published, ask the instructor. The channel link is also present in the login screen.

### 5. Sign in

Enter the classroom username and password provided in the tutorial, accept the authorization statement and confirm that the internet status is connected. Select **Sign in**. Keep this account and app local; the public source code cannot enforce secret access to a distributed application.

![PentVectis classroom login screen illustration](docs/previews/04-login.png)

## 🎯 Dashboard and first network assessment

The left navigation provides Network Scan, Tool Manager, Scan History, Settings and About. The right panel reflects your local machine and selected target. The center contains target controls, purpose filters, tool cards and results.

### Safe classroom setup

A repeatable loopback-only HTTP service is included for lessons. In a second terminal, run:

```bash
python3 docs/lab_server.py
```

The fixture serves one static page at `http://127.0.0.1:8000/`, with example security response headers. It does not serve files from your repository. Stop it with Ctrl+C when the lesson is finished.

### Step 1 — Set a target

Enter `127.0.0.1`, keep **IP** selected and click **Set Target**. Alternatively use `http://127.0.0.1:8000` as a URL origin. URL paths, credentials, queries and ranges are not accepted. The displayed target retains your original input; the resolution is separate.

![PentVectis target selection and scan purpose interface illustration](docs/previews/06-select-target.png)

### Step 2 — Select your purpose

Choose **Host Discovery**, **Port & Service**, **Web & TLS**, **Vulnerability**, **Diagnostics**, **Firewall Verification**, or **All Tools**. Categories filter tool cards; they do not change execution permissions or automatically run a scan.

### Step 3 — Open a tool profile

Select **PentVectis Diagnostics → Open → TCP reachability**. Deselect unwanted preset ports and select **8000** only. Check the authorization box. Run the selected option. The fixture is local and explicitly controlled by the learner.

### Step 4 — Interpret the result

With the fixture running, port 8000 should be reachable. After stopping it, repeat the lesson to compare the result. A connection result is evidence of reachability, not a confirmed vulnerability. Service preset labels are conventional service names, not fingerprinted versions.

## 🧰 Nmap and NSE Script Engine

![Nmap scan profile interface illustration](docs/previews/tool-nmap.png)

Open Nmap from the Network Tool Library. The profile list includes bounded TCP connection and service identification modes, a web-port check, five additional built-in website diagnostics, multiple NSE diagnostics, and named diagnostic profiles. Public targets show the six routine built-in website checks first. Enable **Show lab-only / unavailable options** to review the remaining profiles. The NSE inventory is discovered locally and reconciled with the supplied filename list.

### Understand availability

| Status | Meaning |
| --- | --- |
| Diagnostic | A supported diagnostic script exists in a standard Nmap directory; executable only within the authorized lab scope |
| Diagnostic · lab only | Supported script, but current target does not meet lab requirements |
| Installed · review | Script file exists, but no reviewed execution adapter is provided |
| Credential audit · review | Credential-guessing metadata only |
| Restricted category · review | Potentially intrusive, external or broadcast activity; metadata only |
| Not installed | Reference filename is present but the corresponding local file was not detected |

![NSE inventory with multiple selection, categories, refresh and availability illustration](docs/previews/08-nse-inventory.png)

### NSE workflow

1. Set the loopback fixture target and open Nmap.
2. Expand the NSE Scripting Engine section. Use **Refresh** to synchronize local files.
3. Select **Show all** to clear category, search and availability filters. Search and review metadata without executing anything.
4. Use **Diagnostic profiles** to view installed reviewed checks. For the loopback HTTP fixture, choose installed HTTP header/title diagnostics if available.
5. Check the supported target and explicit authorization, then choose the single lab service port 8000. At most four installed supported NSE diagnostics may run together. Other selected metadata entries are not launched.
6. Examine the results and raw output. If a script has no applicable service or data, it may return no script output. Do not infer a vulnerability from a missing result.

**Export inventory** downloads the complete inventory metadata regardless of the active filter. It contains filenames, categories and availability, not target information or script commands.

### Scope boundaries

Active NSE checks use one supported authorized private, loopback, locally assigned, or verified dedicated IPv4 endpoint. Public hostname selections with multiple globally routable DNS answers are supported, with one validated address pinned. Routine public website checks use supported native diagnostics, including DNS, HTTP(S) HEAD and TLS certificate inspection. Unverified arbitrary public targets do not enable general port scanning or NSE execution; verified dedicated IPv4 hosts can use supported lab profiles. Shodan exact-IP metadata and existing report review are separate functions. See [Target compatibility and verification](docs/TARGET_HANDLING.md) and [Security guidance](SECURITY.md).

## 📊 Results, output and scan history

![Example TCP result for the loopback training fixture](docs/previews/09-results.png)

- **Results:** structured connection observations and available NSE output.
- **Output:** raw or native diagnostic text, including persistent errors.
- **History:** previous jobs, their original target, state and resolved address when stored.
- **Stop:** requests cancellation of a running job. Inspect the final state.
- **Export JSON:** saves the selected result for your own authorized evidence record. Do not publish private data, secrets or client findings.

![Example HTTP response header output](docs/previews/15-output.png)

Select **Scan History** in the left navigation and click **View** beside a record. The app stores records locally and distinguishes completed, failed and cancelled jobs.

![Scan History interface illustration](docs/previews/11-history.png)

## ⚙️ Tool Manager, settings and About

### Tool Manager

![Tool Manager interface illustration](docs/previews/10-tool-manager.png)

Choose **Refresh status** to detect executables. If a tool is missing, **Install** requests installation of the configured package using your distribution's normal APT authorization mechanism. Review and approve the system dialog yourself. Refresh afterward. Package availability, raw socket permissions and exact versions vary. Built-in and report-review profiles do not necessarily require the corresponding external executable.

### Settings

![Settings and Shodan API key input illustration](docs/previews/12-settings.png)

The Shodan key field is password-masked. Use only your own API key and permissioned exact-IP metadata lookups. It is stored in memory for the session; it is not persisted to SQLite. No live public lookup is required for the classroom guide. Settings also provide audio and sign-out controls.

### About

![About PentVectis and developer information illustration](docs/previews/13-about.png)

The About page includes the developer profile and the official websites listed below.

## 🧪 Tool integrations and hands-on labs

Open the **[complete 14-tool illustrated lab manual](docs/LABS.md)** for prerequisites, step-by-step GUI actions, expected observations and exercises. Every tool card has its own interface illustration. The guide focuses on read-only local checks, passive concepts, and reviewing existing evidence.

| Tool | Actual supported role | Lab |
| --- | --- | --- |
| PentVectis Diagnostics | Local reachability, headers, DNS summary, TLS observation, route and neighbors | [Lab 01](docs/LABS.md#lab-01--pentvectis-diagnostics) |
| Nmap | Bounded TCP/service and curated NSE checks | [Lab 02](docs/LABS.md#lab-02--nmap-and-nse) |
| Zenmap | Import and inspect Nmap XML; no embedded Zenmap GUI | [Lab 03](docs/LABS.md#lab-03--zenmap-report-review) |
| RustScan | Bounded single-host service-port checks, no secondary script chaining | [Lab 04](docs/LABS.md#lab-04--rustscan) |
| hping3 | Finite ordinary echo diagnostics | [Lab 05](docs/LABS.md#lab-05--hping3) |
| Netdiscover | Native local neighbor and route observation, no active sweep | [Lab 06](docs/LABS.md#lab-06--netdiscover) |
| ARP-Scan | Single on-link lab IPv4 check | [Lab 07](docs/LABS.md#lab-07--arp-scan) |
| Fping | Single-host finite reachability | [Lab 08](docs/LABS.md#lab-08--fping) |
| Traceroute | Limited hop diagnostics and local route | [Lab 09](docs/LABS.md#lab-09--traceroute) |
| SSLScan | Local TLS configuration observation | [Lab 10](docs/LABS.md#lab-10--sslscan) |
| testssl.sh | Bounded TLS protocol information | [Lab 11](docs/LABS.md#lab-11--testsslsh) |
| Nikto | Existing report and native HTTP-header review; no automated Nikto vulnerability scan | [Lab 12](docs/LABS.md#lab-12--nikto-report-review) |
| Greenbone GVM | Existing report import and review; no automated appliance setup or scan | [Lab 13](docs/LABS.md#lab-13--greenbone-gvm-report-review) |
| Shodan API | Optional passive, exact authorized IP metadata | [Lab 14](docs/LABS.md#lab-14--shodan-api) |

## 🛠️ Troubleshooting

![Persistent validation message inside scan profile illustration](docs/previews/14-validation-error.png)

| Issue | What to check |
| --- | --- |
| Cannot launch | Python version, correct cloned or extracted folder, default browser; use the browser fallback |
| Login button disabled | Wait for the 70-second introduction and restore internet connectivity |
| Incorrect login | Watch the official tutorial; contact PentestCraft if access instructions are not yet published |
| Audio silent | Use the sound control; browser autoplay policies vary |
| Tool missing | Tool Manager → Install or official package instructions; refresh status |
| NSE shows only some scripts | Clear filters via Show all; refresh the actual Nmap inventory |
| NSE review-only | No reviewed execution adapter; installation does not change execution eligibility |
| Local diagnostic not available | Check installed tool, authorized private or actually assigned system IP, selected port and script status |
| Public website tool not available | Use the built-in website checks inside any tool panel. For your own dedicated globally numbered lab/server, complete exact-host verification; unsupported profiles remain disabled |
| Permission error | Some adapters require OS-authorized socket capabilities; ask the lab administrator; do not run the entire application as root |
| No header output | Start the loopback fixture, verify port 8000, and choose the HTTP rather than HTTPS origin |
| TLS verification fails | Use a properly trusted lab certificate. A trust failure is an observation; do not disable verification |
| Report fails to import | Check report format and 200 KB input limit; supplied samples are intentionally synthetic |
| No Shodan result | A permitted exact public IP, API key and an eligible account plan are required |

## 🏗️ Architecture and privacy

```text
PentVectis/                     Cloned GitHub project
├── run.sh                       Launcher
├── pentvectis.py                Local Python server, validation and adapters
├── catalog.py                   Tool and diagnostic profiles
├── data/nse_reference_manifest.txt
├── static/
│   ├── index.html               Startup, login and workspace
│   ├── app.js                   GUI and API interactions
│   ├── style.css                Dark PentestCraft branding
│   └── assets/                  Logo, developer photo, original audio
├── docs/
│   ├── LABS.md                  14-tool lab manual
│   ├── GITHUB.md                Publishing and SEO recommendations
│   ├── lab_server.py            Loopback-only practice fixture
│   ├── examples/                Synthetic report files
│   └── previews/                Dashboard screenshot and labelled interface illustrations
├── test_pentvectis.py           Backend regression tests
├── test_frontend.js             Frontend DOM-stub tests
├── test_ui.py                   Optional live browser capture/smoke test
├── TEST_REPORT.txt               Validation results and limitations
└── SECURITY.md                  Responsible use and reporting
```

The interface uses HTML, CSS and JavaScript served only on loopback by Python. SQLite stores the tool catalog, NSE inventory and scan history under `~/.local/share/pentvectis/` or the configured XDG data directory. Tool adapters use fixed argument lists rather than an arbitrary command shell. The app checks internet connectivity using HTTPS, and brand tabs open separately. A chosen Shodan lookup sends the selected allowed IP to Shodan; otherwise the app does not upload diagnostic results.

The shared classroom login retains the existing credential behavior, with its value represented by a hash in the application code and absent from the documentation. A publicly distributed application can still be inspected or modified; this is not a secure authentication barrier. Do not expose the service or use the classroom gate to protect confidential systems.

## 📸 Real UI screenshots and tests

The main dashboard image is a stitched capture supplied by the maintainer, with local IP details redacted. A separate [dashboard design concept](docs/previews/dashboard-design-concept.png) is illustrative and displays example data. Other bundled previews are educational illustrations, not genuine live captures. On a Kali system with Playwright and a working Chromium/Chrome installation, the optional screenshot test records the actual application screens using a temporary test-only account, lab fixture and synthetic system details. It never starts external scanners or public scans.

```bash
python3 -m unittest -v test_pentvectis.py
node test_frontend.js
```

For a working local Playwright environment, run the optional capture. If Playwright is not already installed in your Python environment, create a dedicated virtual environment first:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install playwright
```

With a working Chromium installation:

```bash
python3 test_ui.py --screenshots docs/screenshots/live --browser /usr/bin/chromium
```

If using Playwright's configured Chromium installation, omit the `--browser` argument. Inspect screenshots before committing any of them. The live capture directory is excluded from Git by default to avoid publishing machine-specific information. See [TEST_REPORT.txt](TEST_REPORT.txt) for actual tests and limitations.

## 🌐 GitHub release and discoverability

See **[GitHub publishing checklist and SEO metadata](docs/GITHUB.md)** for a suggested repository slug, description, topics, release notes, upload instructions and screenshot verification. Search ranking is not guaranteed; relevant descriptive text, meaningful releases, good documentation and authentic use improve discoverability over time.

### Official websites & video

- [PentestCraft — cybersecurity training](https://pentestcraft.org/)
- [PentestCraft tools](https://tools.pentestcraft.org/)
- [PentestCraft Solutions](https://solutions.pentestcraft.org/)
- [PentestCraft.com](https://pentestcraft.com/)
- [PentestCraft official YouTube — tutorial and classroom login](https://www.youtube.com/channel/UCP-Ly1DndR9VqOixrBa1fag/)

## 🛡️ Responsible use and attribution

Use PentVectis only for educational, defensive and explicitly authorized network assessments. Do not equate open ports, missing headers or a tool's output with validated vulnerabilities. Third-party tools, Nmap scripts and dependencies remain subject to their respective licenses; their executables and script source are not bundled. © 2026 PentestCraft, for the original application and branding. The maintainer should choose an appropriate license before offering the source for redistribution.

**Developer: Farakh Fareed — PentestCraft**

**Discover. Analyze. Secure.**
