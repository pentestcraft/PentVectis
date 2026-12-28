"""Curated Linux network diagnostic adapters; never arbitrary shell commands."""
PORTS = [
(13,"Daytime"),(20,"FTP data"),(21,"FTP"),(22,"SSH"),(23,"Telnet"),(25,"SMTP"),(37,"RFC 868 Time"),(53,"DNS"),(67,"DHCP server"),(68,"DHCP client"),(69,"TFTP"),(80,"HTTP"),(88,"Kerberos"),(110,"POP3"),(111,"RPCbind"),(119,"NNTP"),(123,"NTP"),(135,"MS RPC"),(137,"NetBIOS name"),(138,"NetBIOS datagram"),(139,"NetBIOS session"),(143,"IMAP"),(161,"SNMP"),(162,"SNMP trap"),(179,"BGP"),(389,"LDAP"),(443,"HTTPS"),(445,"SMB"),(465,"SMTP TLS"),(500,"IKE"),(514,"Syslog"),(515,"LPD"),(548,"AFP"),(554,"RTSP"),(587,"SMTP submission"),(631,"IPP"),(636,"LDAPS"),(873,"rsync"),(902,"VMware"),(993,"IMAPS"),(995,"POP3S"),(1080,"SOCKS"),(1194,"OpenVPN"),(1433,"MS SQL"),(1521,"Oracle DB"),(1723,"PPTP"),(1883,"MQTT"),(2049,"NFS"),(2375,"Docker API"),(2376,"Docker TLS"),(3000,"Development web"),(3128,"HTTP proxy"),(3306,"MySQL"),(3389,"RDP"),(4369,"Erlang EPMD"),(5000,"Development web"),(5060,"SIP"),(5222,"XMPP"),(5432,"PostgreSQL"),(5672,"AMQP"),(5900,"VNC"),(5985,"WinRM HTTP"),(5986,"WinRM TLS"),(6379,"Redis"),(6443,"Kubernetes API"),(8000,"HTTP alternate"),(8080,"HTTP alternate"),(8443,"HTTPS alternate"),(8883,"MQTT TLS"),(9000,"Application service"),(9090,"Monitoring"),(9200,"Elasticsearch HTTP"),(10000,"Web management"),(11211,"Memcached"),(27017,"MongoDB")]
# TCP reachability is not proof of a service; some entries conventionally use UDP.
TCP_PORTS = [(p,n) for p,n in PORTS if p not in {67,68,69,123,137,138,161,162,500,514,1194}]
NSE = {
"ssl-cert":"Display the presented TLS certificate",
"ssh-hostkey":"Read SSH public host keys",
"ssh2-enum-algos":"List SSH algorithms",
"banner":"Read a service's initial banner",
"ftp-syst":"Query FTP system information",
"pop3-capabilities":"List POP3 capabilities",
"imap-capabilities":"List IMAP capabilities",
"smtp-commands":"List SMTP capabilities",
"http-title":"Read the HTTP page title",
"http-headers":"Read HTTP response headers",
"http-security-headers":"Review HTTP security response headers",
"http-date":"Compare HTTP server date with local time",
"ssl-date":"Inspect TLS server time where supported",
"tls-alpn":"List negotiated application protocols",
"smb-protocols":"List supported SMB protocol dialects",
"smb2-capabilities":"Inspect advertised SMB2 capabilities",
"smb2-security-mode":"Inspect SMB2 signing policy",
"smb2-time":"Read SMB2 server date",
"ldap-rootdse":"Read LDAP root DSE metadata",
"mysql-info":"Read MySQL protocol and capability information",
"mongodb-info":"Read MongoDB server build and status information",
"vnc-info":"Inspect VNC protocol and advertised security types",
"amqp-info":"Inspect AMQP server properties",
"telnet-encryption":"Check Telnet encryption support",
"http-robots.txt":"Read the published robots.txt file",
"afp-serverinfo":"Read advertised AFP service capabilities without accessing shared files",
"http-cookie-flags":"Review session-cookie security flags at the root resource",
"rdp-enum-encryption":"Inspect advertised RDP security layers and encryption support",
"rtsp-methods":"Query supported RTSP methods",
"xmpp-info":"Inspect advertised XMPP stream and TLS capabilities",
"cups-info":"Read printer service inventory from an authorized lab CUPS server",
"tls-nextprotoneg":"Check legacy TLS NPN application-protocol negotiation",
"sslv2":"Check whether obsolete SSLv2 is enabled and report advertised ciphers",
"daytime":"Read the clock value advertised by a lab Daytime service",
"rfc868-time":"Read the RFC 868 Time service clock value",
"socks-auth-info":"Inspect advertised SOCKS authentication mechanisms without trying credentials",
"http-favicon":"Identify the served favicon or its hash on a lab web service",


}
# Suggested TCP service presets; users may change the selection within the existing bounds.
NSE_PORTS={
"ssl-cert":[443],"ssh-hostkey":[22],"ssh2-enum-algos":[22],"banner":[22,80,443],
"ftp-syst":[21],"pop3-capabilities":[110],"imap-capabilities":[143],"smtp-commands":[25,587],
"http-title":[80,443],"http-headers":[80,443],"http-security-headers":[80,443],"http-date":[80,443],
"ssl-date":[443],"tls-alpn":[443],"smb-protocols":[445],"smb2-capabilities":[445],
"smb2-security-mode":[445],"smb2-time":[445],"ldap-rootdse":[389],
"mysql-info":[3306],"mongodb-info":[27017],"vnc-info":[5900],"amqp-info":[5672],"telnet-encryption":[23],"http-robots.txt":[80,443],
"afp-serverinfo":[548],"http-cookie-flags":[80,443],"rdp-enum-encryption":[3389],
"rtsp-methods":[554],"xmpp-info":[5222],"cups-info":[631],
"tls-nextprotoneg":[443],"sslv2":[443],"daytime":[13],"rfc868-time":[37],
"socks-auth-info":[1080],"http-favicon":[80,443]}
def mode(id, title, desc, **kw): return dict(id=id,title=title,description=desc,**kw)
def tool(id,name,exe,package,icon,color,purposes,desc,modes,docs):
    return dict(id=id,name=name,exe=exe,package=package,icon=icon,color=color,purposes=purposes,description=desc,modes=modes,docs=docs)
TOOLS = [
tool("nmap","Nmap","nmap","nmap","◉","cyan",["host","port","vuln","firewall"],"Bounded TCP connectivity, service identification and read-only NSE checks.",[
mode("connect","TCP connection check","Connect to selected TCP service ports on one lab host.",ports=True),
mode("version","Service identification","Light service version probes; results are not vulnerability confirmation.",ports=True),
mode("web-connect","Web port reachability","Check only HTTP and HTTPS TCP ports (80 and 443). Public website checks use the built-in engine.",public=True),
mode("dns","DNS resolution summary (built-in)","Show the hostname's resolved addresses and pinned endpoint.",public=True,native=True),
mode("headers","HTTP(S) response headers (built-in)","Read the initial HTTP response using one HEAD request.",port=True,public=True,native=True),
mode("security-headers","Security headers (built-in)","Observe standard security response headers; not a confirmed vulnerability.",port=True,public=True,native=True),
mode("redirect","HTTP redirect observation (built-in)","Read the initial redirect response without following it.",port=True,public=True,native=True),
mode("certificate","TLS certificate (built-in)","Verify the HTTPS certificate and report negotiated TLS details.",port=True,public=True,native=True),
mode("nse:batch","Multiple NSE diagnostics","Choose 1–4 installed diagnostic checks in the NSE library.",ports=True,library=True),
*[mode("nse:"+s,s,d,ports=True,default_ports=NSE_PORTS[s]) for s,d in NSE.items()]],"https://www.kali.org/tools/nmap/"),
tool("zenmap","Zenmap","zenmap","zenmap","▣","cyan",["host","port"],"Graphical Nmap report viewer; import a saved XML report.",[mode("import","Import Nmap XML","View an existing XML report inside PentVectis.",file=True)],"https://nmap.org/zenmap/"),
tool("rustscan","RustScan","rustscan","rustscan","➤","red",["port"],"Single-host, bounded port discovery without invoking a secondary scanner.",[mode("connect","TCP port discovery","Check selected TCP ports using a limited batch size.",ports=True),mode("web-connect","Web ports (lab)","Check HTTP and HTTPS ports on a lab host."),mode("ssh-connect","SSH port (lab)","Check SSH port on a lab host.")],"https://github.com/RustScan/RustScan"),
tool("hping3","hping3","hping3","hping3","⚡","amber",["diagnostics","firewall"],"Finite ICMP reachability probe; raw socket permission may be needed.",[mode("icmp","ICMP diagnostic","Send up to three ordinary ICMP echo probes.",count=True),mode("icmp-one","Single echo","Send one ordinary ICMP echo probe.")],"https://www.kali.org/tools/hping3/"),
tool("netdiscover","Netdiscover","netdiscover","netdiscover","◉","purple",["host","diagnostics"],"Inspect local neighbor records without capturing unrelated traffic.",[mode("neighbors","Local neighbor table","Use Linux ip neigh to inspect the selected host in the local ARP cache; no active sweep."),mode("route","Local route","Show the OS route to this lab address.")],"https://www.kali.org/tools/netdiscover/"),
tool("arp-scan","ARP-Scan","arp-scan","arp-scan","▱","cyan",["host"],"Check one local IPv4 host on an explicitly selected interface.",[mode("arp","Single-host ARP","One bounded ARP request; requires an on-link host.",interface=True),mode("neighbors","Cached neighbor record (native)","Read the local neighbor cache.")],"https://www.kali.org/tools/arp-scan/"),
tool("fping","Fping","fping","fping","◉","green",["host","diagnostics"],"Finite single-target latency and packet loss checks.",[mode("ping","Echo probes","Measure reachability and loss.",count=True),mode("ping-one","One echo probe","One reachability measurement."),mode("ping-two","Two echo probes","Compare two reachability measurements.")],"https://www.kali.org/tools/fping/"),
tool("traceroute","Traceroute","traceroute","traceroute","⌁","cyan",["diagnostics"],"Limited hop diagnostic for a single lab destination.",[mode("trace","Route diagnostic","One probe per hop, up to eight hops."),mode("route","Local route (native)","Read the local OS route without sending network probes.")],"https://www.kali.org/tools/traceroute/"),
tool("sslscan","SSLScan","sslscan","sslscan","🔒","cyan",["web","vuln"],"Observe TLS protocol/certificate information.",[mode("tls","TLS configuration","Inspect the selected lab TLS endpoint.",port=True),mode("certificate","Certificate and TLS (native)","Display a verified certificate and negotiated TLS version.",public=True,port=True)],"https://www.kali.org/tools/sslscan/"),
tool("testssl","testssl.sh","testssl.sh","testssl.sh","▣","purple",["web","vuln"],"Bounded TLS protocol checks; no exploitation.",[mode("tls","Protocol support","Check supported TLS protocol versions.",port=True),mode("certificate","Certificate and TLS (native)","Observe the verified HTTPS certificate.",public=True,port=True)],"https://www.kali.org/tools/testssl.sh/"),
tool("nikto","Nikto","nikto","nikto","♡","red",["web","vuln"],"Review an existing Nikto report; native HTTP header check is also available.",[mode("headers","HTTP response headers (native)","One HEAD request to the selected origin.",port=True,public=True),mode("security-headers","Security headers (native)","Review common security headers from one HEAD response.",port=True,public=True),mode("redirect","Redirect observation (native)","Check the initial HTTP response only; never follow redirects.",port=True,public=True),mode("import","Import existing report","Read a saved text/JSON report.",file=True)],"https://www.kali.org/tools/nikto/"),
tool("gvm","Greenbone (GVM)","gvm-start","gvm","▤","green",["vuln"],"Review exported Greenbone vulnerability reports; appliance setup is external.",[mode("import","Import existing GVM report","Read a saved XML/text/JSON report.",file=True)],"https://www.kali.org/tools/gvm/"),
tool("shodan","Shodan API",None,None,"◎","blue",["host","port","vuln"],"Passive lookup of one explicitly authorized public IP. No target search or active scan.",[mode("lookup","Exact IP metadata","Retrieve compact host metadata using your API key.")],"https://developer.shodan.io/api"),
tool("native","PentVectis Diagnostics",None,None,"✳","cyan",["host","port","web","diagnostics","firewall"],"Built-in checks do not require optional packages.",[mode("connect","TCP reachability","Connect to selected TCP ports on your lab host.",ports=True),
mode("web-connect","Web port reachability","Check only ports 80 and 443.",public=True),
mode("headers","HTTP(S) headers","One request to the selected origin.",port=True,public=True),
mode("security-headers","Security headers","Observe common security response headers; presence is not proof of security.",port=True,public=True),
mode("redirect","Redirect observation","Show the initial response and Location without following redirects.",port=True,public=True),
mode("certificate","TLS certificate","Verify the peer, report negotiated TLS and certificate metadata.",port=True,public=True),
mode("dns","DNS resolution summary","Show the resolved addresses and pinned endpoint.",public=True),
mode("neighbors","Local neighbor table","Read the local neighbor cache."),
mode("route","Local OS route","Read the local routing decision.")],"https://tools.pentestcraft.org")]
