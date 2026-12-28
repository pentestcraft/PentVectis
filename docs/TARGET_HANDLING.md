# IP, URL, hostname and verified scope (v1.1.0)

## Target handling
- IP (public or private), hostname and HTTP(S) origins are accepted. Public hostname/URL inputs with several globally routable answers are pinned to one endpoint. Mixed-scope DNS results require an exact IP. URL input is an origin, not arbitrary path/query/credentials.
- Ordinary public website checks are available on numeric IPs too: standard TCP 80/443 reachability, DNS/address summary, headers, security headers, redirect observation and verified TLS. A numeric-IP certificate may fail validation where the certificate covers only a domain; use the correct hostname.
- For IP and URL selections, the interface displays all profiles with compatible ones first. Hostname selections default to compatible profiles. **Show lab-only / unavailable options** is available for review. Unavailable profiles remain disabled.
- Private and loopback lab endpoints retain supported profiles. Globally numbered endpoints assigned to the running Kali system also qualify as local. Globally numbered peers, including a VMware host-only lab, and owned dedicated public IPv4 servers can be verified using the narrow proof helper below.

## VMware host-only base machine (reported 150.1.7.100 example)
1. Run PentVectis from the new package on Kali. Enter the exact base-machine IP and select **Set Target**. Open **Verify on-link lab host** in the target panel.
2. The app checks that the selected peer is directly reachable through a connected interface without a gateway. It displays the exact source, target, and a temporary session code.
3. Copy only `lab_peer.py` to the base machine and run the generated Python command there. It binds to the exact base-machine IPv4 and allows only the Kali source IPv4. If the OS firewall requires configuration, allow TCP 8765 only from that authorized client on the lab network. Do not disable the firewall.
4. Click **Confirm lab verification**. If successful, the selected target is labelled **Verified lab / dedicated server**. Open Nmap and the other applicable tools. The existing supported lab profiles are available subject to installation and protocol requirements; review-only scripts are still not executable.
5. Keep the helper running for the practice session; use **End lab pairing** and stop the helper with Ctrl+C afterward. If the network is not directly attached, check the actual VMware adapter and subnet or use a private RFC1918 lab range instead.

## Dedicated public server you control
1. Set the exact public IPv4 of the dedicated server. Use **Verify dedicated public server** and confirm that you control the whole dedicated host and are authorized to assess the selected services. Do not use this on shared hosting or machines you do not control.
2. The generated command has two placeholders: SERVER_INTERFACE_IP (the exact assigned address on the server) and CLIENT_EGRESS_IP (your authorized client's source IPv4 as seen by that server). Replace them. The target IPv4 must route to the same dedicated host running the helper. Keep the private session code confidential.
3. Copy `lab_peer.py` to the server and run that command. Restrict TCP 8765 to the exact authorized client IP using the host/cloud firewall. The helper exposes only a narrow challenge response and does not launch scans. It sends no secret in plaintext, and a fresh HMAC challenge binds proof to the selected exact IP.
4. Confirm lab verification in PentVectis. The verification covers only that exact peer and lasts up to an hour, within the app session. The helper is checked before and again when a job starts. No arbitrary public address is granted by a successful pairing. Select another target only with separate authorization and verification. Stop and remove the temporary listener and firewall exception after use.
5. Public URLs with a nonstandard port: verify the exact IPv4 first, then select the authorized origin. A multi-address hostname does not inherit a single-IP pairing. IPv6 public origins support the routine website profiles, not the IPv4 verification helper.

**Hosted CTFs:** This helper is for owned dedicated labs/servers, not third-party challenge machines on which you cannot deploy a verification service. Use the platform's documented authorized lab connection and scope. This package does not grant arbitrary CTF public IPs advanced access merely because a student asserts authorization. Ask the instructor to establish platform-specific authorized scope.

## Compatibility
| Capability | Unverified public IP/domain/URL | Private/loopback lab or verified dedicated IPv4 |
| --- | --- | --- |
| Address summary | Yes | Yes |
| HTTP(S) headers and redirects | Yes (80/443) | Supported profiles |
| Web-port connectivity | Yes (80/443) | Supported profiles |
| Verified TLS certificate | Yes (443; certificate must validate) | Supported profiles |
| General TCP/service diagnostics | No | Supported profiles only |
| NSE execution | No | Curated installed diagnostics only |
| NSE inventory review | Yes | Yes |

## Verification before publishing
- 20 Python tests passed, including mocked on-link route for the reported address, exact-host pairing/expiration/revocation logic, correct and wrong challenge secrets, unverified public IP/URL scope and actual loopback HTTP diagnostics.
- Node DOM-stub regression passed: public IP/URL options are visible, compatible profiles prioritized, verified target selection, existing native dispatch and NSE inventory tests. Compilation passed.
- Actual loopback verification-helper challenge and wrong-secret rejection tested. External scanners, actual public network access, VMware peer connectivity and full interactive Kali browser have not been tested here. This is a release candidate; validate on your own system before public use.
- The dashboard footer reads **v1.1.0 · Verified scope update**. Close earlier Python processes and launch the newly extracted directory using `python3 pentvectis.py`.
- Existing GitHub repository and release are not modified by this ZIP.
