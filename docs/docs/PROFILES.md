# 📖 PentVectis tool profile reference

This reference is generated from the v1.1.0 local application catalog. Profiles are subject to installed-package status, target scope and explicit authorization. Report-only modes do not perform scanning. No exploitation commands are provided.

[Return to README](../README.md) · [14-tool lab manual](LABS.md)

## Nmap

![Nmap profile interface illustration](previews/tool-nmap.png)

Bounded TCP connectivity, service identification and read-only NSE checks.

For public website targets, six built-in profiles are available and shown first. The Nmap external scan and NSE profiles remain lab-only. Other tool panels also provide the six shared built-in website checks, without executing unrelated external utilities.

| # | Profile | Description |
|---:|---|---|
| 01 | TCP connection check | Connect to selected TCP service ports on one lab host. |
| 02 | Service identification | Light service version probes; results are not vulnerability confirmation. |
| 03 | Web port reachability | Check only HTTP and HTTPS TCP ports (80 and 443). Public website checks use the built-in engine. |
| 04 | DNS resolution summary (built-in) | Show the hostname's resolved addresses and pinned endpoint. |
| 05 | HTTP(S) response headers (built-in) | Read the initial HTTP response using one HEAD request. |
| 06 | Security headers (built-in) | Observe standard security response headers; not a confirmed vulnerability. |
| 07 | HTTP redirect observation (built-in) | Read the initial redirect response without following it. |
| 08 | TLS certificate (built-in) | Verify the HTTPS certificate and report negotiated TLS details. |
| 09 | Multiple NSE diagnostics | Choose 1–4 installed diagnostic checks in the NSE library. |
| 10 | ssl-cert | Display the presented TLS certificate |
| 11 | ssh-hostkey | Read SSH public host keys |
| 12 | ssh2-enum-algos | List SSH algorithms |
| 13 | banner | Read a service's initial banner |
| 14 | ftp-syst | Query FTP system information |
| 15 | pop3-capabilities | List POP3 capabilities |
| 16 | imap-capabilities | List IMAP capabilities |
| 17 | smtp-commands | List SMTP capabilities |
| 18 | http-title | Read the HTTP page title |
| 19 | http-headers | Read HTTP response headers |
| 20 | http-security-headers | Review HTTP security response headers |
| 21 | http-date | Compare HTTP server date with local time |
| 22 | ssl-date | Inspect TLS server time where supported |
| 23 | tls-alpn | List negotiated application protocols |
| 24 | smb-protocols | List supported SMB protocol dialects |
| 25 | smb2-capabilities | Inspect advertised SMB2 capabilities |
| 26 | smb2-security-mode | Inspect SMB2 signing policy |
| 27 | smb2-time | Read SMB2 server date |
| 28 | ldap-rootdse | Read LDAP root DSE metadata |
| 29 | mysql-info | Read MySQL protocol and capability information |
| 30 | mongodb-info | Read MongoDB server build and status information |
| 31 | vnc-info | Inspect VNC protocol and advertised security types |
| 32 | amqp-info | Inspect AMQP server properties |
| 33 | telnet-encryption | Check Telnet encryption support |
| 34 | http-robots.txt | Read the published robots.txt file |
| 35 | afp-serverinfo | Read advertised AFP service capabilities without accessing shared files |
| 36 | http-cookie-flags | Review session-cookie security flags at the root resource |
| 37 | rdp-enum-encryption | Inspect advertised RDP security layers and encryption support |
| 38 | rtsp-methods | Query supported RTSP methods |
| 39 | xmpp-info | Inspect advertised XMPP stream and TLS capabilities |
| 40 | cups-info | Read printer service inventory from an authorized lab CUPS server |
| 41 | tls-nextprotoneg | Check legacy TLS NPN application-protocol negotiation |
| 42 | sslv2 | Check whether obsolete SSLv2 is enabled and report advertised ciphers |
| 43 | daytime | Read the clock value advertised by a lab Daytime service |
| 44 | rfc868-time | Read the RFC 868 Time service clock value |
| 45 | socks-auth-info | Inspect advertised SOCKS authentication mechanisms without trying credentials |
| 46 | http-favicon | Identify the served favicon or its hash on a lab web service |

## Zenmap

![Zenmap profile interface illustration](previews/tool-zenmap.png)

Graphical Nmap report viewer; import a saved XML report.

| # | Profile | Description |
|---:|---|---|
| 01 | Import Nmap XML | View an existing XML report inside PentVectis. |

## RustScan

![RustScan profile interface illustration](previews/tool-rustscan.png)

Single-host, bounded port discovery without invoking a secondary scanner.

| # | Profile | Description |
|---:|---|---|
| 01 | TCP port discovery | Check selected TCP ports using a limited batch size. |
| 02 | Web ports (lab) | Check HTTP and HTTPS ports on a lab host. |
| 03 | SSH port (lab) | Check SSH port on a lab host. |

## hping3

![hping3 profile interface illustration](previews/tool-hping3.png)

Finite ICMP reachability probe; raw socket permission may be needed.

| # | Profile | Description |
|---:|---|---|
| 01 | ICMP diagnostic | Send up to three ordinary ICMP echo probes. |
| 02 | Single echo | Send one ordinary ICMP echo probe. |

## Netdiscover

![Netdiscover profile interface illustration](previews/tool-netdiscover.png)

Inspect local neighbor records without capturing unrelated traffic.

| # | Profile | Description |
|---:|---|---|
| 01 | Local neighbor table | Use Linux ip neigh to inspect the selected host in the local ARP cache; no active sweep. |
| 02 | Local route | Show the OS route to this lab address. |

## ARP-Scan

![ARP-Scan profile interface illustration](previews/tool-arp-scan.png)

Check one local IPv4 host on an explicitly selected interface.

| # | Profile | Description |
|---:|---|---|
| 01 | Single-host ARP | One bounded ARP request; requires an on-link host. |
| 02 | Cached neighbor record (native) | Read the local neighbor cache. |

## Fping

![Fping profile interface illustration](previews/tool-fping.png)

Finite single-target latency and packet loss checks.

| # | Profile | Description |
|---:|---|---|
| 01 | Echo probes | Measure reachability and loss. |
| 02 | One echo probe | One reachability measurement. |
| 03 | Two echo probes | Compare two reachability measurements. |

## Traceroute

![Traceroute profile interface illustration](previews/tool-traceroute.png)

Limited hop diagnostic for a single lab destination.

| # | Profile | Description |
|---:|---|---|
| 01 | Route diagnostic | One probe per hop, up to eight hops. |
| 02 | Local route (native) | Read the local OS route without sending network probes. |

## SSLScan

![SSLScan profile interface illustration](previews/tool-sslscan.png)

Observe TLS protocol/certificate information.

| # | Profile | Description |
|---:|---|---|
| 01 | TLS configuration | Inspect the selected lab TLS endpoint. |
| 02 | Certificate and TLS (native) | Display a verified certificate and negotiated TLS version. |

## testssl.sh

![testssl.sh profile interface illustration](previews/tool-testssl.png)

Bounded TLS protocol checks; no exploitation.

| # | Profile | Description |
|---:|---|---|
| 01 | Protocol support | Check supported TLS protocol versions. |
| 02 | Certificate and TLS (native) | Observe the verified HTTPS certificate. |

## Nikto

![Nikto profile interface illustration](previews/tool-nikto.png)

Review an existing Nikto report; native HTTP header check is also available.

| # | Profile | Description |
|---:|---|---|
| 01 | HTTP response headers (native) | One HEAD request to the selected origin. |
| 02 | Security headers (native) | Review common security headers from one HEAD response. |
| 03 | Redirect observation (native) | Check the initial HTTP response only; never follow redirects. |
| 04 | Import existing report | Read a saved text/JSON report. |

## Greenbone (GVM)

![Greenbone (GVM) profile interface illustration](previews/tool-gvm.png)

Review exported Greenbone vulnerability reports; appliance setup is external.

| # | Profile | Description |
|---:|---|---|
| 01 | Import existing GVM report | Read a saved XML/text/JSON report. |

## Shodan API

![Shodan API profile interface illustration](previews/tool-shodan.png)

Passive lookup of one explicitly authorized public IP. No target search or active scan.

| # | Profile | Description |
|---:|---|---|
| 01 | Exact IP metadata | Retrieve compact host metadata using your API key. |

## PentVectis Diagnostics

![PentVectis Diagnostics profile interface illustration](previews/tool-native.png)

Built-in checks do not require optional packages.

| # | Profile | Description |
|---:|---|---|
| 01 | TCP reachability | Connect to selected TCP ports on your lab host. |
| 02 | Web port reachability | Check only ports 80 and 443. |
| 03 | HTTP(S) headers | One request to the selected origin. |
| 04 | Security headers | Observe common security response headers; presence is not proof of security. |
| 05 | Redirect observation | Show the initial response and Location without following redirects. |
| 06 | TLS certificate | Verify the peer, report negotiated TLS and certificate metadata. |
| 07 | DNS resolution summary | Show the resolved addresses and pinned endpoint. |
| 08 | Local neighbor table | Read the local neighbor cache. |
| 09 | Local OS route | Read the local routing decision. |

## NSE inventory

The separate 612-filename reference manifest is stored in `../data/nse_reference_manifest.txt`. It contains filenames only. The UI synchronizes the actual installed files. Review-only entries are not runnable.
