# 🧪 PentVectis Practical Network Security Lab Manual

**PentestCraft · Farakh Fareed · v1.1.0**

This hands-on training guide covers all **14 tool cards** and their intended uses. Every image is a labelled example interface illustration, not a live scan. Activities are limited to authorized local laboratory devices, the supplied loopback fixture, passive concepts, or synthetic report files. Never substitute a third-party target.

[Return to README](../README.md) · [Complete profile reference](PROFILES.md)

## Lab setup and evidence checklist

1. Run PentVectis from its project folder and obtain classroom login details through the [official YouTube tutorial channel](https://www.youtube.com/channel/UCP-Ly1DndR9VqOixrBa1fag/).
2. In a separate terminal run `python3 docs/lab_server.py`. This creates a loopback-only static HTTP fixture on port 8000.
3. Use `127.0.0.1` or the origin `http://127.0.0.1:8000`. The ARP lesson requires one instructor-owned device on an isolated on-link network; a TLS exercise requires an instructor-provided trusted TLS fixture.
4. Check Tool Manager and installation status before a third-party utility exercise. Never install or run tools as root automatically.
5. Record the purpose, authorization, exact selected target, port where relevant, profile, observed output, limitations and your own conclusion.
6. Stop the fixture with Ctrl+C when finished. Keep results and API credentials private.

## Lab 01 — PentVectis Diagnostics

**Objective:** Demonstrate TCP reachability and HTTP response-header observation without optional utilities.

![Native diagnostic profile illustration](previews/tool-native.png)

**Steps**

1. Open Network Scan, set `127.0.0.1` and select **All Tools** or **Diagnostics**.
2. Open **PentVectis Diagnostics** → **TCP reachability**. Select only the fixture port 8000.
3. Confirm authorization and run. Compare the result with the fixture running and stopped.
4. Restart the fixture. Use the URL origin `http://127.0.0.1:8000`. Open the **HTTP(S) headers** profile and set port 8000.
5. Review Output and export your observed evidence if needed.
6. Repeat with **Security headers** to compare the observed headers. Use **Redirect observation** to confirm whether an initial Location header is present.

**Expected observation:** TCP port 8000 is reachable when the fixture runs. Its HTTP response contains a successful status and selected defensive headers. An absent header in this educational fixture does not establish a real application vulnerability.

**Student task:** Explain the difference between TCP reachability and HTTP response validation.

## Lab 02 — Nmap and NSE

**Objective:** Use a reviewed diagnostic profile and understand installation/availability status.

![Nmap profile illustration](previews/tool-nmap.png)

1. Confirm Nmap is installed. Set the loopback training target.
2. Open **Nmap** → **TCP connection check**. Select only port 8000, then confirm authorization and run.
3. Open Nmap again and expand the **NSE Scripting Engine**. Select Refresh and Show all.
4. Compare reference filenames, installed count, missing count and installed diagnostic count.
5. Filter **Diagnostic profiles**. If installed and applicable, select the HTTP header/title checks; use port 8000 for the local fixture. Confirm authorization and run.
6. Examine both structured and raw output. A script may not return output if Nmap does not classify the chosen service as applicable; record that limitation rather than assuming success.
7. Export inventory metadata. It includes review-only entries but does not execute them.

![NSE library filters and multiple selection illustration](previews/08-nse-inventory.png)

**Expected observation:** The 612 reference entries remain visible after clearing filters. The diagnostic count depends on installed files; up to 37 profiles are integrated. Four supported diagnostics per run is the maximum.

**Student task:** Explain why an installed script is not necessarily executable through PentVectis and why open ports are not confirmed findings.

## Lab 03 — Zenmap report review

**Objective:** Understand structured scan data from existing evidence without running a new scan.

![Zenmap import profile illustration](previews/tool-zenmap.png)

1. Set the loopback target.
2. Open **Zenmap → Import Nmap XML**.
3. Choose `docs/examples/loopback-example.xml`.
4. Confirm authorization and run the import. Inspect the imported result and history.
5. Compare the row against your own Lab 01 observation.

**Expected observation:** The teaching XML contains a synthetic port 8000 row. It is not a live result. Zenmap's standalone GUI is not embedded.

**Student task:** Mark which values came from the supplied report and which you independently observed.

## Lab 04 — RustScan

**Objective:** Compare a bounded reachability check with the native diagnostic.

![RustScan profile illustration](previews/tool-rustscan.png)

1. Use only the loopback fixture and verify RustScan is installed.
2. Set the target to `127.0.0.1`.
3. Open **RustScan → TCP port discovery**. Select only port 8000.
4. Confirm authorization, run and inspect the Output tab.
5. Compare the observation with Lab 01. Do not expand the target or port selection for this exercise.

**Expected observation:** A reachable fixture may be reported. Package compatibility and output formatting can vary; no secondary scanning script is chained.

**Student task:** Explain why speed alone is not proof of accuracy or vulnerability.

## Lab 05 — hping3

**Objective:** Learn the meaning of a finite ordinary ICMP reachability observation.

![hping3 profile illustration](previews/tool-hping3.png)

1. Verify the installed tool and use a single authorized loopback or instructor-owned isolated lab endpoint.
2. Open **hping3 → Single echo**.
3. Confirm authorization and run the single ordinary probe.
4. Observe the response or permission error; do not attempt to bypass OS restrictions.

**Expected observation:** An echo response indicates the specific probe returned; failure can reflect filtering, permissions or unavailability.

**Student task:** Explain why one failed echo does not prove that a service or host is absent.

## Lab 06 — Netdiscover

**Objective:** Review Linux's existing neighbor and route records.

![Netdiscover profile illustration](previews/tool-netdiscover.png)

1. Set an authorized isolated lab target; instructor should supply the exact device address.
2. Open **Netdiscover → Local neighbor table** and review the output.
3. Use **Local route** to compare the local routing decision.
4. Record whether the OS already has a neighbor record. Avoid sweeping a subnet.

**Expected observation:** The table may be empty for loopback or an uncached neighbor. The implementation observes Linux state; it does not automate a Netdiscover sweep.

**Student task:** Describe the difference between a cached neighbor record and an active discovery result.

## Lab 07 — ARP-Scan

**Objective:** Understand a single on-link IPv4 neighbor check in an isolated classroom lab.

![ARP-Scan profile illustration](previews/tool-arp-scan.png)

**Prerequisite:** The instructor provides one explicitly authorized device on the same lab link and the correct local interface. Loopback is not an ARP target.

1. Set that single lab IPv4 address. Open **ARP-Scan**.
2. Start with the **Cached neighbor record (native)** profile to inspect existing OS state.
3. If the instructor has authorized the adapter and the correct OS permissions are configured, the **Single-host ARP** profile accepts the relevant local interface.
4. Review the one-device observation or validation error. Do not scan ranges.

**Expected observation:** A directly attached device may produce an address-to-hardware association; cached information can be absent or stale.

**Student task:** Explain why ARP does not cross an ordinary routed boundary.

## Lab 08 — Fping

**Objective:** Observe finite single-endpoint reachability and compare response observations.

![Fping profile illustration](previews/tool-fping.png)

1. Set one loopback lab address and verify Fping is installed.
2. Open **Fping → One echo probe**.
3. Confirm authorization and run.
4. Record the returned status. Compare with the ordinary single probe in Lab 05 without expanding scope.

**Expected observation:** A response may indicate reachability; packet loss and filtering can affect interpretation.

**Student task:** Identify at least two explanations for a missing echo response.

## Lab 09 — Traceroute

**Objective:** Learn how the OS routing decision and limited hop observations differ.

![Traceroute profile illustration](previews/tool-traceroute.png)

1. Use a loopback or one instructor-provided isolated lab target.
2. Open **Traceroute → Local route (native)**.
3. Review the interface and route decision. An instructor may demonstrate the bounded **Route diagnostic** profile within that same isolated network.
4. Record missing responses as unknown, rather than inventing a hop.

**Expected observation:** Loopback has a local route. An isolated routed lab may display a few hop observations.

**Student task:** Explain how a route-table decision differs from an observed path.

## Lab 10 — SSLScan

**Objective:** Interpret TLS protocol and certificate information in a controlled TLS fixture.

![SSLScan profile illustration](previews/tool-sslscan.png)

1. The instructor supplies a trusted HTTPS endpoint inside the local lab; the provided HTTP fixture is not TLS.
2. Set the instructor-supplied origin or hostname, and open **SSLScan**.
3. Begin with **Certificate and TLS (native)** to inspect the verified certificate. A trust error is valid evidence; do not disable verification.
4. If the optional scanner is installed, the local TLS configuration profile provides bounded observation of the designated lab TLS endpoint.
5. Record the observed protocol, certificate trust status and any tool limitations.

**Expected observation:** A properly trusted lab certificate can be inspected. A connection or verification failure should be reported accurately.

**Student task:** Explain the distinction between encryption negotiation and trusted server identity.

## Lab 11 — testssl.sh

**Objective:** Compare bounded protocol-support observation with certificate verification.

![testssl.sh profile illustration](previews/tool-testssl.png)

1. Use the same instructor-approved local TLS fixture as in Lab 10.
2. Open **testssl.sh → Certificate and TLS (native)** for a verified certificate observation.
3. If the optional tool is installed, the **Protocol support** profile observes supported protocol versions at the designated lab endpoint.
4. Compare observations with Lab 10. Do not treat unverified output as a confirmed flaw.

**Expected observation:** A protocol observation may reveal a configuration difference. The integration does not perform exploit validation.

**Student task:** Write a concise recommendation to use supported TLS protocols and maintain correct certificate trust.

## Lab 12 — Nikto report review

**Objective:** Separate imported security claims from direct HTTP evidence.

![Nikto profile illustration](previews/tool-nikto.png)

1. Set the loopback origin `http://127.0.0.1:8000`.
2. Open **Nikto → HTTP response headers (native)** and use the fixture port 8000 to observe the response.
3. Open **Security headers (native)**. Capture observations and explain their context.
4. Select **Import existing report** and choose `docs/examples/report-review-example.txt`.
5. Compare imported assertions with your own observed headers.

**Expected observation:** The native profiles observe the training response; imported content is not independently verified. No automated Nikto vulnerability scan occurs.

**Student task:** Classify an observation as independently observed, imported/unverified, or not supported by evidence.

## Lab 13 — Greenbone GVM report review

**Objective:** Practice reviewing existing vulnerability-assessment evidence without automated appliance setup or scanning.

![Greenbone GVM profile illustration](previews/tool-gvm.png)

1. Set the loopback lab target.
2. Open **Greenbone (GVM) → Import existing GVM report**.
3. Choose the synthetic `docs/examples/report-review-example.txt`, or a redacted report provided by the instructor within the size limit.
4. Review the imported text. Note evidence gaps and suggested validation questions for authorized environments.

**Expected observation:** Report text is preserved as unverified input. GVM feeds, scanner setup and new vulnerability scans are not automated.

**Student task:** Write a short evidence summary and distinguish a potential finding from a confirmed vulnerability.

## Lab 14 — Shodan API

**Objective:** Understand the distinction between passive indexed metadata and direct network diagnostics.

![Shodan API profile illustration](previews/tool-shodan.png)

1. Open **Settings** and identify the API key field. Do not share or commit a real key.
2. Review the Shodan tool dialog and the passive exact-IP profile. A loopback lab address is not a supported public-IP lookup.
3. Discuss an instructor-supplied redacted Shodan observation or report, without making a live request. The instructor may use their own key for an explicitly authorized public IP they manage.
4. Document whether the evidence is indexed metadata or a live observation, and its update time if available.

**Expected observation:** Indexed data may be stale, incomplete, or unavailable. No live public lookup is required to complete this exercise.

**Student task:** Explain why passive metadata cannot prove that a service is currently reachable.

## Assessment and cleanup

| Evidence | Record |
| --- | --- |
| Target and authorization | Single lab target and approved purpose |
| Tool and mode | Actual chosen profile |
| Time and output | Observed state or import source |
| Caveat | Availability, filtering, trust, permissions, stale data or uncertainty |
| Recommendation | Defensive action supported by the evidence |

Stop the loopback fixture, sign out of PentVectis, close the launcher and keep exported results private. The optional GUI capture script creates actual interface screenshots using a temporary local test context, without running optional third-party scanners.

[Return to README](../README.md)
