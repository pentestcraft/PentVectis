#!/usr/bin/env python3
"""PentVectis local desktop web runtime. Python 3.10+ standard library only."""
import argparse, base64, concurrent.futures, datetime, getpass, hashlib, hmac, http.client, http.cookies, ipaddress, json, os, platform, re, secrets, shutil, socket, ssl, sqlite3, subprocess, tempfile, threading, time, urllib.error, urllib.parse, urllib.request, webbrowser, xml.etree.ElementTree as ET
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from catalog import TOOLS, TCP_PORTS, NSE

ROOT=Path(__file__).resolve().parent
STATIC=ROOT/"static"
TOOLMAP={t["id"]:t for t in TOOLS}
PORTSET={p for p,n in TCP_PORTS}
DATA=Path(os.environ.get("XDG_DATA_HOME",Path.home()/".local/share"))/"pentvectis"
LIMIT=200_000
PUBLIC_WEB_HOSTS={"pentestcraft.org"}
BRAND_URLS=("https://pentestcraft.org/","https://tools.pentestcraft.org/","https://solutions.pentestcraft.org/","https://pentestcraft.com/")
NSE_BATCH_LIMIT=4
LAB_PROOF_PORT=8765
LAB_PROOF_PATH="/.well-known/pentvectis-lab"
# Public classroom gate, not a secure production authentication system.
CLASSROOM_LOGIN_HASH="8d0173eb9200d21e12d62b2099f71a0a191413dcc1b942903dec450fd2279d31"
LAB_NETS=[ipaddress.ip_network(n) for n in ["127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","::1/128","fc00::/7"]]
class UserError(Exception): pass
def assigned_local_ip(ip):
    # Recognize only an address actually assigned to this machine; never infer
    # authorization for a globally numbered connected subnet or neighboring host.
    try:
        a=ipaddress.ip_address(ip)
        if a.is_multicast or a.is_unspecified or a.is_link_local:return False
        raw=subprocess.run(["ip","-j","address","show"],capture_output=True,text=True,timeout=3,check=True).stdout
        return any(ipaddress.ip_address(rec["local"])==a for iface in json.loads(raw) for rec in iface.get("addr_info",[]) if rec.get("local"))
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):return False
def lab(ip):
    a=ipaddress.ip_address(ip)
    return any(a.version==n.version and a in n for n in LAB_NETS) or assigned_local_ip(a)
def direct_peer_route(ip):
    """Verify a single IPv4 peer is directly on a connected interface."""
    try:
        addr=ipaddress.IPv4Address(ip)
        if not addr.is_global or addr.is_multicast or assigned_local_ip(addr):return None
        route=json.loads(subprocess.run(["ip","-j","route","get",str(addr)],capture_output=True,text=True,timeout=3,check=True).stdout)[0]
        if route.get("gateway") or route.get("via") or route.get("multipath") or route.get("type","unicast")!="unicast":return None
        dev=route.get("dev"); src=route.get("prefsrc") or route.get("src")
        if not dev or dev=="lo" or not src:return None
        src=ipaddress.IPv4Address(src)
        data=json.loads(subprocess.run(["ip","-j","address","show","dev",dev],capture_output=True,text=True,timeout=3,check=True).stdout)
        for iface in data:
            if iface.get("ifname")!=dev:continue
            for rec in iface.get("addr_info",[]):
                if rec.get("family")!="inet" or rec.get("local")!=str(src):continue
                net=ipaddress.IPv4Network((src,rec["prefixlen"]),strict=False)
                if addr in net and addr not in (src,net.network_address,net.broadcast_address):
                    return {"dev":dev,"source":str(src),"network":str(net)}
    except (OSError,ValueError,TypeError,KeyError,IndexError,subprocess.SubprocessError):pass
    return None

def peer_proof(ip,route,code):
    # Exact host challenge; the secret is never transmitted in the request.
    # On-link mode binds the known local source and checks the route twice.
    if route is not None and direct_peer_route(ip)!=route:return False
    challenge=secrets.token_hex(24)
    expected=hmac.new(bytes.fromhex(code),(ip+":"+challenge).encode("ascii"),hashlib.sha256).hexdigest()
    c=http.client.HTTPConnection(ip,LAB_PROOF_PORT,timeout=3,source_address=(route["source"],0) if route else None)
    try:
        c.request("GET",LAB_PROOF_PATH+"/"+challenge);r=c.getresponse()
        body=r.read(65).decode("ascii")
        return r.status==200 and hmac.compare_digest(body,expected) and (route is None or direct_peer_route(ip)==route)
    except (OSError,ValueError,http.client.HTTPException):return False
    finally:c.close()

def read_target(value,kind,peer_check=None):
    if kind not in ("IP","URL","Hostname"): raise UserError("Invalid target type.")
    value=value.strip()
    if not value or len(value)>253: raise UserError("Enter a valid single target.")
    if kind=="URL":
        u=urllib.parse.urlsplit(value)
        if u.scheme not in ("http","https") or not u.hostname or u.username or u.password or u.query or u.fragment or u.path not in ("","/"):
            raise UserError("Use an HTTP(S) origin only, without credentials, query or path.")
        host=u.hostname
        try: port=u.port
        except ValueError: raise UserError("Invalid URL port.")
    else:
        host=value; port=None
    try: a=ipaddress.ip_address(host); addresses=[str(a)]; literal=True
    except ValueError:
        literal=False
        if kind=="IP" or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?",host) or ".." in host:
            raise UserError("Use one IP, hostname or URL origin; ranges and command arguments are not supported.")
        try: addresses=sorted({x[4][0] for x in socket.getaddrinfo(host,None,type=socket.SOCK_STREAM)})
        except OSError as e: raise UserError("Hostname could not be resolved.") from e
    host=host.lower().rstrip(".")
    # Routine web/DNS observations can use public origins, including numeric
    # IP addresses. A globally numbered lab peer requires separate pairing.
    addresses=sorted(addresses,key=lambda i:(ipaddress.ip_address(i).version,i))
    if not addresses:raise UserError("No address was resolved.")
    ip=addresses[0];a=ipaddress.ip_address(ip)
    if any(ipaddress.ip_address(x).is_multicast or ipaddress.ip_address(x).is_unspecified or ipaddress.ip_address(x).is_link_local for x in addresses):
        raise UserError("Multicast, unspecified and link-local targets are not supported.")
    verified=bool(len(addresses)==1 and peer_check and peer_check(ip))
    is_lab=len(addresses)==1 and (lab(ip) or verified)
    public_web=not is_lab and all(ipaddress.ip_address(x).is_global for x in addresses)
    if len(addresses)!=1 and not public_web:raise UserError("Target resolves to multiple or mixed-scope addresses. Select a specific authorized IP.")
    if public_web and port not in (None,80,443):raise UserError("Public website diagnostics support standard HTTP/HTTPS ports only.")
    return {"value":value,"kind":kind,"host":host,"ip":ip,"port":port,"lab":is_lab,"verified_lab":verified,"public":a.is_global and not is_lab,"public_web":public_web,"public_owner":public_web and host in PUBLIC_WEB_HOSTS,"addresses":addresses,"scheme":u.scheme if kind=="URL" else None}

def status(t):
    return "Built-in" if t["exe"] is None else ("Installed" if shutil.which(t["exe"]) else "Missing")
def interfaces():
    try: return [n for _,n in socket.if_nameindex()]
    except OSError:
        try: return sorted(p.name for p in Path("/sys/class/net").iterdir())
        except OSError: return []

def info():
    mem={}
    try: mem={l.split(":")[0]:int(l.split()[1])*1024 for l in Path("/proc/meminfo").read_text().splitlines() if len(l.split())>=2 and l.split()[1].isdigit()}
    except OSError: pass
    d=shutil.disk_usage(Path.home()); total=mem.get("MemTotal",0); used=total-mem.get("MemAvailable",total)
    ips=[]
    try:
        raw=subprocess.run(["ip","-j","address","show"],capture_output=True,text=True,timeout=3,check=True).stdout
        ips=[a["local"] for i in json.loads(raw) for a in i.get("addr_info",[]) if a["family"] in ("inet","inet6") and a.get("scope")!="host"]
    except (OSError,ValueError,subprocess.SubprocessError):
        try: ips=sorted({x[4][0] for x in socket.getaddrinfo(socket.gethostname(),None)})
        except OSError: pass
    return dict(hostname=socket.gethostname(),username=getpass.getuser(),cpu=os.cpu_count() or 1,ram=[used,total],disk=[d.used,d.total],kernel=platform.release(),ips=ips,os=platform.platform(),interfaces=interfaces())
def internet():
    for url in ("https://pentestcraft.org/","https://www.kali.org/"):
        try:
            with urllib.request.urlopen(urllib.request.Request(url,method="HEAD",headers={"User-Agent":"PentVectis/1.0"}),timeout=4) as r: return True
        except urllib.error.HTTPError: return True
        except (OSError,urllib.error.URLError): pass
    return False
def xml_rows(raw):
    if len(raw)>LIMIT or "<!ENTITY" in raw.upper(): return []
    raw=re.sub(r"<!DOCTYPE\s+nmaprun\s*>","",raw,flags=re.I)
    if "<!DOCTYPE" in raw.upper(): return []
    try: root=ET.fromstring(raw)
    except ET.ParseError: return []
    rows=[]
    for p in root.findall(".//host/ports/port"):
        s=p.find("state"); service=p.find("service")
        row={"port":p.get("portid",""),"protocol":p.get("protocol",""),"state":s.get("state","") if s is not None else "", "service":" ".join(service.get(k,"") for k in ("name","product","version")).strip() if service is not None else ""}
        findings=[{"id":q.get("id",""),"output":q.get("output","")[:12000]} for q in p.findall("script")]
        if findings:row["scripts"]=findings
        rows.append(row)
    return rows
def checked_ports(opts):
    ps=opts.get("ports",[22,80,443])
    if not isinstance(ps,list) or not 1<=len(ps)<=12 or any(type(p)!=int or p not in PORTSET for p in ps): raise UserError("Select 1–12 supported TCP service presets.")
    return sorted(set(ps))
def single_port(opts):
    p=opts.get("port",443)
    if type(p)!=int or not 1<=p<=65535: raise UserError("Port must be 1–65535.")
    return p
def run_process(args, max_seconds=45, cancel=None):
    if not shutil.which(args[0]): raise UserError("Required executable is unavailable: "+args[0])
    # No shell; fixed command arguments. Bounded output and process lifetime.
    import signal
    with tempfile.TemporaryFile() as out:
        p=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT,start_new_session=True,env={**os.environ,"LC_ALL":"C"})
        start=time.monotonic(); reason=""
        while p.poll() is None:
            if cancel and cancel.is_set(): reason="Cancelled"; break
            if time.monotonic()-start>max_seconds: reason="Time limit exceeded"; break
            if os.fstat(out.fileno()).st_size>LIMIT: reason="Output limit exceeded"; break
            time.sleep(.1)
        if reason:
            try: os.killpg(p.pid,signal.SIGKILL)
            except ProcessLookupError: pass
        rc=p.wait(); out.seek(0); content=out.read(LIMIT).decode("utf-8","replace")
    return content+(f"\n[{reason}]" if reason else ""),rc,reason
def active_requirement(target,tool,mode,opts):
    if lab(target["ip"]) or target.get("verified_lab"): return
    meta=next((m for m in TOOLMAP[tool]["modes"] if m["id"]==mode),{})
    # Only ordinary website checks on standard web ports are supported.
    website_mode=(tool in {"native","nmap"} and mode in {"web-connect","headers","security-headers","redirect","certificate","dns"}) or (tool=="nikto" and mode in {"headers","security-headers","redirect"}) or (tool in {"sslscan","testssl"} and mode=="certificate")
    if target.get("public_web") and meta.get("public") and website_mode:
        if meta.get("port") and single_port(opts) not in (80,443): raise UserError("Public website diagnostics support ports 80 and 443 only.")
        if mode=="certificate" and single_port(opts)!=443: raise UserError("Use port 443 for public TLS certificate checks.")
        return
    raise UserError("This profile requires an authorized lab host. For public hostnames choose PentVectis Diagnostics: DNS, HTTP(S) headers, web reachability or TLS certificate. Public IPs can use standard web checks. Pair an on-link lab peer to use supported lab profiles.")
# Standard Nmap data directories; personal/custom scripts are catalogued as metadata only.
SYSTEM_NSE_DIRS=(Path("/usr/share/nmap/scripts"),Path("/usr/local/share/nmap/scripts"),Path("/usr/share/nmap-common/scripts"))
def reference_nse_names():
    try:
        body=(ROOT/"data"/"nse_reference_manifest.txt").read_text(encoding="utf-8")
    except OSError:return set()
    return {x[:-4] for x in body.splitlines() if re.fullmatch(r"[A-Za-z0-9_.-]{1,200}\.nse",x)}

def nse_directory(roots=None,expected=None):
    if expected is None:expected=reference_nse_names() if roots is None else set()
    expected=set(expected)
    if roots is None:
        roots=[(p,True) for p in SYSTEM_NSE_DIRS]+[(Path.home()/".nmap/scripts",False)]
        custom=os.environ.get("NMAPDIR")
        if custom: roots.append((Path(custom).expanduser()/"scripts",False))
    entries={}; sources=[]
    for root,system_owned in roots:
        root=Path(root)
        if not root.is_dir():continue
        sources.append(str(root));index={}
        try:
            db=root/"script.db"
            if db.stat().st_size<=2_000_000:
                raw=db.read_text(errors="replace")
                for name,cats in re.findall(r'filename\s*=\s*"([A-Za-z0-9_.-]+)\.nse"\s*,\s*categories\s*=\s*\{([^}]+)\}',raw):
                    index[name]=re.findall(r'"([A-Za-z0-9_-]+)"',cats)
        except OSError:pass
        # Actual files, not stale script.db names. Missing indexes and fresh additions are handled.
        try:
            paths=sorted(root.glob("*.nse"))
        except OSError:continue
        for file in paths[:10000]:
            name=file.stem
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,200}",name) or not file.is_file():continue
            cats=index.get(name,[])
            if not cats:
                try:
                    with file.open("rb") as f: raw=f.read(65536).decode("utf-8","replace")
                    m=re.search(r'\bcategories\s*=\s*\{([^}]+)\}',raw,re.S)
                    if m:cats=re.findall(r'["\']([A-Za-z0-9_-]+)["\']',m.group(1))
                except OSError:pass
            available=bool(system_owned and name in NSE and not file.is_symlink())
            item=entries.get(name)
            if item:
                if str(root) not in item["sources"]:item["sources"].append(str(root))
                item["categories"]=sorted(set(item["categories"]+cats))
                item["runnable"]=item["runnable"] or available
            else:
                entries[name]={"name":name,"categories":sorted(set(cats)),"sources":[str(root)],"runnable":available,"description":NSE.get(name,"Installed script metadata; review the official documentation.")}
    installed_names=set(entries)
    for name,item in entries.items():
        item["installed"]=True
        item["listed"]=name in expected
        if item["runnable"]:
            item["status"]="Diagnostic"
            item["reason"]="Installed supported diagnostic; executable on authorized local lab targets."
        elif "brute" in item["categories"] or name.endswith("-brute"):
            item["status"]="Credential audit · review"
            item["reason"]="Credential-guessing / password-auditing script. Metadata review only; refresh cannot enable execution."
        elif set(item["categories"]) & {"exploit","intrusive","dos","fuzzer","malware","external","broadcast"}:
            item["status"]="Restricted category · review"
            item["reason"]="Installed script categorized for potentially intrusive activity, external communication or broadcast traffic; metadata review only."
        else:
            item["status"]="Installed · review"
            item["reason"]="Installed script without a reviewed execution profile in PentVectis."
    for name in expected-installed_names:
        entries[name]={"name":name,"categories":[],"sources":["Supplied reference filename list"],"runnable":False,"installed":False,"listed":True,"status":"Not installed","reason":"Present in the supplied inventory, not found in the current system script directories. Refresh verifies actual files.","description":NSE.get(name,"Reference filename; script contents are not supplied.")}
    return {"installed":bool(installed_names),"installed_count":len(installed_names),"reference_count":len(expected),"reference_installed_count":len(expected&installed_names),"reference_missing_count":len(expected-installed_names),"installed_unlisted_count":len(installed_names-expected),"total_count":len(entries),"installed_review_count":sum(s["installed"] and not s["runnable"] for s in entries.values()),"scripts":sorted(entries.values(),key=lambda x:x["name"]),"curated":sum(x["runnable"] for x in entries.values()),"supported":len(NSE),"sources":sources,"updated":datetime.datetime.now().astimezone().isoformat(timespec="seconds")}
def packaged_nse(name):
    if name not in NSE:raise UserError("This NSE script is not an executable diagnostic profile.")
    for root in SYSTEM_NSE_DIRS:
        file=root/(name+".nse")
        if file.is_file() and not file.is_symlink():return str(file)
    raise UserError("The selected NSE script is not installed in the system Nmap directory. Refresh the NSE library.")

def checked_nse_batch(opts):
    names=opts.get("scripts")
    if not isinstance(names,list) or not 1<=len(names)<=NSE_BATCH_LIMIT:
        raise UserError(f"Select between 1 and {NSE_BATCH_LIMIT} supported NSE diagnostics.")
    if any(not isinstance(n,str) or n not in NSE for n in names):
        raise UserError("Only installed, supported NSE diagnostic profiles may be executed.")
    if len(set(names))!=len(names):raise UserError("Select each diagnostic only once.")
    return names

def open_brand_tabs(opener=None):
    opener=opener or webbrowser.open_new_tab
    opened=[]
    for url in BRAND_URLS:
        try:opened.append(bool(opener(url)))
        except (OSError,webbrowser.Error):opened.append(False)
    return opened

def uses_native(tool,mode,target):
    # Public HTTP(S) connectivity in the Nmap panel is implemented natively,
    # never by launching an external Nmap port scan.
    return (tool=="native" or (tool=="nmap" and (mode in {"dns","headers","security-headers","redirect","certificate"} or (mode=="web-connect" and target.get("public_web"))))
            or (tool=="nikto" and mode in {"headers","security-headers","redirect"}) or tool=="netdiscover" or mode in {"certificate","neighbors","route"})

def adapter(tool,mode,target,opts):
    ip=target["ip"]; v6=ipaddress.ip_address(ip).version==6
    if tool=="nmap":
        if not (lab(ip) or target.get("verified_lab")) or uses_native(tool,mode,target): raise UserError("Use the built-in website diagnostic for this profile.")
        ps=[80,443] if mode=="web-connect" else checked_ports(opts); cmd=["nmap",* (["-6"] if v6 else []),"-sT","-Pn","-n","--max-rate","10","--max-retries","1","--host-timeout","30s","-p",",".join(map(str,ps))]
        if mode=="version": cmd+=["-sV","--version-light"]
        if mode=="nse:batch":
            names=checked_nse_batch(opts)
            cmd+=["--script",",".join(names),"--script-timeout","10s"]
        elif mode.startswith("nse:"):
            script=mode[4:]
            if script not in NSE: raise UserError("Unsupported NSE check.")
            cmd+=["--script",script,"--script-timeout","10s"]
        return cmd+["-oX","-",ip]
    if tool=="rustscan":
        return ["rustscan","-a",ip,"-p",",".join(map(str,[80,443] if mode=="web-connect" else [22] if mode=="ssh-connect" else checked_ports(opts))),"-b","4","-t","1000","--tries","1","--scan-order","serial","--no-config","--scripts","none"]
    if tool=="hping3":
        if v6: raise UserError("This adapter supports IPv4.")
        n=1 if mode=="icmp-one" else opts.get("count",3)
        if type(n)!=int or not 1<=n<=3: raise UserError("Choose 1–3 echo probes.")
        return ["hping3","-1","-c",str(n),"-i","u500000",ip]
    if tool=="arp-scan":
        iface=opts.get("interface","")
        if v6 or iface not in interfaces() or iface=="lo": raise UserError("Choose a local non-loopback IPv4 interface.")
        # Check that route is directly attached before making an ARP request.
        try:
            r=subprocess.run(["ip","-j","route","get",ip],capture_output=True,text=True,check=True,timeout=3); route=json.loads(r.stdout)[0]
        except (OSError,ValueError,IndexError,subprocess.SubprocessError): raise UserError("Could not verify on-link route.")
        if route.get("dev")!=iface or route.get("gateway"): raise UserError("Target must be on-link on the selected interface.")
        return ["arp-scan","--interface",iface,"--retry=1",ip]
    if tool=="fping":
        n=1 if mode=="ping-one" else 2 if mode=="ping-two" else opts.get("count",3)
        if type(n)!=int or not 1<=n<=3: raise UserError("Choose 1–3 echo probes.")
        return ["fping",* (["-6"] if v6 else ["-4"]),"-c",str(n),"-t","800",ip]
    if tool=="traceroute": return ["traceroute",* (["-6"] if v6 else []),"-n","-m","8","-q","1","-w","1",ip]
    endpoint=f"[{ip}]:{single_port(opts)}" if v6 else f"{ip}:{single_port(opts)}"
    if tool=="sslscan": return ["sslscan","--no-colour",endpoint]
    if tool=="testssl": return ["testssl.sh","--protocols","--color","0","--connect-timeout","3",endpoint]
    raise UserError("This mode does not use an external scanner.")
def native_check(mode,target,opts,cancel):
    ip=target["ip"]; rows=[]; output=""
    if mode in ("connect","web-connect"):
        for p in ([80,443] if mode=="web-connect" else checked_ports(opts)):
            if cancel.is_set(): break
            try:
                with socket.create_connection((ip,p),timeout=.7): state="open"
            except ConnectionRefusedError: state="closed"
            except OSError: state="unreachable / filtered"
            rows.append(dict(port=p,protocol="tcp",state=state,service=dict(TCP_PORTS).get(p,"")))
        output="TCP connect results; service names are conventional labels, not detected versions."
    elif mode in ("headers","security-headers","redirect"):
        p=single_port(opts); host=target["host"]
        secure=p==443 or (target.get("scheme")=="https" and p!=80)
        c=http.client.HTTPSConnection(host,p,timeout=5,context=ssl.create_default_context()) if secure else http.client.HTTPConnection(host,p,timeout=5)
        # Connect only to the pinned, validated address; HTTP Host and TLS SNI remain the selected hostname.
        c._create_connection=lambda _address,timeout=None,source_address=None: socket.create_connection((ip,p),timeout,source_address)
        try:
            c.request("HEAD","/",headers={"User-Agent":"PentVectis/1.1"}); r=c.getresponse()
            hdrs=r.getheaders(); lower={k.lower():v for k,v in hdrs}
            prefix=f"{'HTTPS' if secure else 'HTTP'} {r.status} {r.reason} | {host}:{p}\n"
            if mode=="security-headers":
                keys=["strict-transport-security","content-security-policy","x-content-type-options","x-frame-options","referrer-policy","permissions-policy"]
                output=prefix+"\n".join(f"{k}: {lower.get(k,'Not observed')}" for k in keys)+"\nObservation only: absence/presence alone is not a confirmed vulnerability."
            elif mode=="redirect":output=prefix+"Location: "+lower.get("location","Not present")+"\nNo redirect followed."
            else:output=prefix+"\n".join(f"{k}: {v}" for k,v in hdrs if k.lower() not in ("set-cookie","authorization","proxy-authenticate"))
        finally: c.close()
    elif mode=="certificate":
        p=single_port(opts)
        with socket.create_connection((ip,p),timeout=5) as sock:
            with ssl.create_default_context().wrap_socket(sock,server_hostname=target["host"]) as tls:
                output=json.dumps({"hostname":target["host"],"ip":ip,"tls":tls.version(),"cipher":tls.cipher(),"certificate":tls.getpeercert(),"verified":True},indent=2)
    elif mode=="dns":
        output=json.dumps({"hostname":target["host"],"resolved_addresses":target.get("addresses",[ip]),"pinned_address":ip},indent=2)
    elif mode=="route":
        output,rc,reason=run_process(["ip","route","get",ip],5,cancel)
        if rc: raise UserError(output or "Unable to read local route.")
    elif mode=="neighbors":
        output,rc,reason=run_process(["ip","neigh","show","to",ip],5,cancel)
        if rc: raise UserError(output or "Unable to read neighbor table.")
    return output,rows
class App:
    def __init__(self,data=DATA,network=internet):
        self.data=Path(data); self.data.mkdir(parents=True,exist_ok=True,mode=0o700); self.db=self.data/"pentvectis.sqlite"; self.network=network
        self.token=secrets.token_urlsafe(32); self.csrf=secrets.token_urlsafe(32); self.start=time.monotonic(); self.session=None; self.lock=threading.RLock(); self.jobs={}; self.pool=concurrent.futures.ThreadPoolExecutor(max_workers=2); self.target=None; self.peer=None; self.pending_peer=None; self.net=(0,False); self.key=""
        with self.conn() as c:
            c.execute("CREATE TABLE IF NOT EXISTS tools (id TEXT PRIMARY KEY, data TEXT NOT NULL)")
            c.execute("CREATE TABLE IF NOT EXISTS history (id TEXT PRIMARY KEY, time TEXT, tool TEXT, target TEXT, mode TEXT, state TEXT, output TEXT, rows TEXT)")
            if "resolved_ip" not in {r[1] for r in c.execute("PRAGMA table_info(history)")}:
                c.execute("ALTER TABLE history ADD COLUMN resolved_ip TEXT")
            c.execute("CREATE TABLE IF NOT EXISTS nse_inventory (name TEXT PRIMARY KEY, metadata TEXT NOT NULL)")
            c.execute("CREATE TABLE IF NOT EXISTS nse_inventory_info (id INTEGER PRIMARY KEY CHECK(id=1), metadata TEXT NOT NULL)")
            c.executemany("INSERT OR REPLACE INTO tools VALUES (?,?)",[(t["id"],json.dumps(t)) for t in TOOLS])
        os.chmod(self.db,0o600)
        self.refresh_nse()
    def refresh_nse(self):
        result=nse_directory()
        with self.lock, self.conn() as c:
            c.execute("DELETE FROM nse_inventory")
            c.executemany("INSERT INTO nse_inventory VALUES (?,?)",[(x["name"],json.dumps(x)) for x in result["scripts"]])
            c.execute("INSERT OR REPLACE INTO nse_inventory_info VALUES (1,?)",(json.dumps({k:v for k,v in result.items() if k!="scripts"}),))
        return result
    def cached_nse(self):
        with self.conn() as c:
            row=c.execute("SELECT metadata FROM nse_inventory_info WHERE id=1").fetchone()
            scripts=[json.loads(r[0]) for r in c.execute("SELECT metadata FROM nse_inventory ORDER BY name")]
        return {**(json.loads(row[0]) if row else {}),"scripts":scripts}
    def conn(self): return sqlite3.connect(self.db,timeout=5)
    def online(self,force=False):
        if force or time.monotonic()-self.net[0]>20:
            self.net=(time.monotonic(),bool(self.network()))
        return self.net[1]
    def catalog(self,purpose="all"):
        with self.conn() as c: ts=[json.loads(r[0]) for r in c.execute("SELECT data FROM tools ORDER BY rowid")]
        return [{**t,"status":status(t)} for t in ts if purpose=="all" or purpose in t["purposes"]]
    def history(self):
        with self.conn() as c:
            c.row_factory=sqlite3.Row; return [dict(r) for r in c.execute("SELECT id,time,tool,target,mode,state,resolved_ip FROM history ORDER BY time DESC LIMIT 100")]
    def detail(self,id):
        with self.conn() as c:
            c.row_factory=sqlite3.Row; r=c.execute("SELECT * FROM history WHERE id=?",(id,)).fetchone()
        if not r: raise UserError("History item not found.")
        return {**dict(r),"rows":json.loads(r["rows"])}
    def peer_matches(self,ip):
        p=self.peer
        return bool(p and p["ip"]==ip and time.monotonic()<p["expires"] and (p["route"] is None or direct_peer_route(ip)==p["route"]))
    def select_target(self,value,kind):
        self.target=None
        self.target=read_target(value,kind,self.peer_matches)
        return self.target
    def begin_peer(self,remote=False):
        t=self.target
        if not t or not t["public"] or len(t["addresses"])!=1:raise UserError("Select one globally numbered on-link lab peer first.")
        ip=t["ip"];route=direct_peer_route(ip)
        if not route and remote is not True:raise UserError("Not a directly attached IPv4 lab peer. For an owned dedicated public server, use the separate server verification option.")
        if ipaddress.ip_address(ip).version!=4:raise UserError("Verification helper currently supports IPv4 hosts.")
        if remote is True:route=None
        code=secrets.token_hex(16)
        self.pending_peer={"ip":ip,"route":route,"code":code,"expires":time.monotonic()+600}
        return {"ip":ip,"source":route["source"] if route else None,"code":code,"port":LAB_PROOF_PORT,"remote":route is None}
    def confirm_peer(self):
        p=self.pending_peer;t=self.target
        if not p or not t or p["ip"]!=t["ip"] or time.monotonic()>=p["expires"]:raise UserError("Generate a new verification code for this host.")
        if not peer_proof(p["ip"],p["route"],p["code"]):raise UserError("Verification failed. Run lab_peer.py on the selected machine, and allow TCP 8765 only from your authorized client IP.")
        self.peer={**p,"expires":time.monotonic()+3600};self.pending_peer=None
        return self.select_target(t["value"],t["kind"])
    def revoke_peer(self):
        self.peer=None;self.pending_peer=None
        t=self.target
        if t:
            try:return self.select_target(t["value"],t["kind"])
            except UserError:return None
        return None
    def submit(self,b):
        tid=b.get("tool"); m=b.get("mode"); opts=b.get("options",{}); target=self.target
        if tid not in TOOLMAP or m not in [x["id"] for x in TOOLMAP[tid]["modes"]]: raise UserError("Choose a supported profile.")
        if b.get("authorized") is not True: raise UserError("Confirm authorization before proceeding.")
        if not self.online(True): raise UserError("Internet unavailable. Restore the connection before starting.")
        if not target: raise UserError("Set a target first.")
        if target.get("verified_lab"):
            p=self.peer
            if not self.peer_matches(target["ip"]) or not peer_proof(target["ip"],p["route"],p["code"]):
                self.revoke_peer()
                raise UserError("Lab verification expired or the host proof is unavailable. Re-pair the lab peer before using lab profiles.")
        if not isinstance(opts,dict): raise UserError("Invalid options.")
        if m!="import" and tid!="shodan": active_requirement(target,tid,m,opts)
        if tid=="shodan" and not target["public"]: raise UserError("Shodan requires a single public IP.")
        meta=next(x for x in TOOLMAP[tid]["modes"] if x["id"]==m)
        if meta.get("ports"): checked_ports(opts)
        if meta.get("port"): single_port(opts)
        external=(m!="import" and tid!="shodan" and not uses_native(tid,m,target))
        if external and not shutil.which(TOOLMAP[tid]["exe"]): raise UserError("Required tool is missing. Install "+TOOLMAP[tid]["name"]+" in Tool Manager first.")
        if tid=="nmap" and m=="nse:batch":
            for name in checked_nse_batch(opts):packaged_nse(name)
        elif tid=="nmap" and m.startswith("nse:"): packaged_nse(m[4:])
        if tid=="shodan" and not self.key: raise UserError("Set a Shodan API key in Settings.")
        with self.lock:
            if sum(j["state"] in ("Queued","Running") for j in self.jobs.values())>=2: raise UserError("Two jobs are already active.")
            id=secrets.token_hex(8); event=threading.Event()
            label=TOOLMAP[tid]["name"]+(" · built-in diagnostics" if tid!="native" and uses_native(tid,m,target) else "")
            j={"id":id,"state":"Queued","tool":label,"target":target["value"],"resolved_ip":target["ip"],"mode":m,"output":"","rows":[],"cancel":event}
            if tid=="nmap" and m=="nse:batch":j["scripts"]=list(checked_nse_batch(opts))
            self.jobs[id]=j; self.pool.submit(self.work,id,tid,m,target,opts)
        return id
    def work(self,id,tid,m,target,opts):
        j=self.jobs[id]; j["state"]="Running"; state="Completed"; output=""; rows=[]
        try:
            if target.get("verified_lab"):
                p=self.peer
                if not self.peer_matches(target["ip"]) or not peer_proof(target["ip"],p["route"],p["code"]):
                    raise UserError("Verified lab peer is no longer available.")
            if m=="import":
                output=opts.get("report","")
                if not isinstance(output,str) or not output or len(output)>LIMIT: raise UserError("Choose a valid report up to 200 KB.")
                rows=xml_rows(output); output="Imported report (not independently verified)\n"+output
            elif tid=="shodan":
                key=self.key
                if not key: raise UserError("Set a Shodan API key in Settings.")
                url="https://api.shodan.io/shodan/host/"+urllib.parse.quote(target["ip"],safe="")+ "?"+urllib.parse.urlencode({"key":key,"minify":"true"})
                try:
                    with urllib.request.urlopen(url,timeout=10) as r: obj=json.loads(r.read(LIMIT))
                    output=json.dumps({k:obj[k] for k in ("ip_str","org","isp","asn","hostnames","ports","last_update","country_name") if k in obj},indent=2)
                except (OSError,ValueError,urllib.error.URLError): raise UserError("Shodan request failed. Check API key, plan, connectivity and IP.")
            elif uses_native(tid,m,target):
                output,rows=native_check(m,target,opts,j["cancel"])
            else:
                args=adapter(tid,m,target,opts);
                if tid=="nmap" and m=="nse:batch":
                    args[args.index("--script")+1]=",".join(packaged_nse(name) for name in checked_nse_batch(opts))
                elif tid=="nmap" and m.startswith("nse:"):args[args.index("--script")+1]=packaged_nse(m[4:])
                output,rc,reason=run_process(args,70 if tid in ("testssl","sslscan") else 45,j["cancel"])
                if tid=="nmap": rows=xml_rows(output)
                if rc: state="Cancelled" if j["cancel"].is_set() else "Failed"
            if j["cancel"].is_set(): state="Cancelled"
        except (UserError,OSError,ValueError,http.client.HTTPException) as e: state="Failed"; output=str(e)
        except Exception: state="Failed"; output="Unexpected adapter error. Review configuration and package version."
        with self.lock:
            with self.conn() as c: c.execute("INSERT INTO history (id,time,tool,target,mode,state,output,rows,resolved_ip) VALUES (?,?,?,?,?,?,?,?,?)",(id,datetime.datetime.now().astimezone().isoformat(timespec="seconds"),j["tool"],j["target"],(m+" ["+", ".join(j["scripts"])+"]") if j.get("scripts") else m,state,output[:LIMIT],json.dumps(rows),j["resolved_ip"]))
            j.update(state=state,output=output[:LIMIT],rows=rows)
    def install(self,b):
        tid=b.get("tool"); t=TOOLMAP.get(tid)
        if not t or not t["package"]: raise UserError("No external package required.")
        if not self.online(): raise UserError("Internet unavailable.")
        pkg=t["package"]
        try:
            r=subprocess.run(["apt-cache","policy",pkg],capture_output=True,text=True,timeout=8)
        except (OSError,subprocess.SubprocessError): raise UserError("APT package manager is not available.")
        if not re.search(r"Candidate:[ \t]+(?!\(none\))[^\s]+",r.stdout): raise UserError("Package is not available in your configured APT repositories. See the official documentation.")
        if b.get("confirm") is not True: return {"preview":"apt-get --no-remove install "+pkg,"message":"Install from your configured distribution repositories. Administrator approval required."}
        if not shutil.which("pkexec"): raise UserError("Graphical policy authorization unavailable. Use your distribution package manager.")
        # Start the system authorization dialog. No automatic privilege escalation or repository changes.
        try: subprocess.Popen(["pkexec","/usr/bin/apt-get","--no-remove","-y","install",pkg],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        except OSError: raise UserError("Could not launch package manager.")
        return {"message":"Installation requested. Approve the system dialog, then refresh tool status."}
class Handler(BaseHTTPRequestHandler):
    server_version="PentVectis/1.1"
    def log_message(self,*args): pass
    @property
    def app(self): return self.server.app
    def send_json(self,data,code=200,cookie=None):
        body=json.dumps(data).encode(); self.send_response(code); self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(body))); self.send_header("Cache-Control","no-store")
        if cookie:self.send_header("Set-Cookie",cookie)
        self.end_headers(); self.wfile.write(body)
    def valid_host(self): return self.headers.get("Host")==f"127.0.0.1:{self.server.server_port}"
    def authed(self):
        try: c=http.cookies.SimpleCookie(self.headers.get("Cookie","")); return bool(self.app.session and "pvsession" in c and hmac.compare_digest(c["pvsession"].value,self.app.session))
        except http.cookies.CookieError: return False
    def do_GET(self):
        if not self.valid_host(): return self.send_json({"error":"Invalid host"},403)
        u=urllib.parse.urlsplit(self.path)
        if u.path=="/":
            if urllib.parse.parse_qs(u.query).get("launch",[""])[0]!=self.app.token:return self.send_json({"error":"Start using the PentVectis launcher."},403)
            html=(STATIC/"index.html").read_text().replace("__CSRF__",self.app.csrf).encode()
            self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Cache-Control","no-store"); self.send_header("Referrer-Policy","no-referrer"); self.send_header("Content-Security-Policy","default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"); self.end_headers(); self.wfile.write(html); return
        if u.path.startswith("/static/"):
            import mimetypes
            p=(ROOT/u.path.lstrip("/")).resolve()
            if STATIC not in p.parents or not p.is_file(): return self.send_json({"error":"Not found"},404)
            body=p.read_bytes(); self.send_response(200); self.send_header("Content-Type",mimetypes.guess_type(p.name)[0] or "application/octet-stream"); self.send_header("Content-Length",str(len(body))); self.send_header("X-Content-Type-Options","nosniff"); self.send_header("Cache-Control","no-store"); self.end_headers(); self.wfile.write(body); return
        if not self.authed():return self.send_json({"error":"Login required"},401)
        try:
            path=u.path
            if path=="/api/dashboard": return self.send_json({"tools":self.app.catalog(),"system":info(),"target":self.app.target,"online":self.app.online(),"ports":TCP_PORTS,"history":self.app.history()})
            if path=="/api/nse": return self.send_json(self.app.refresh_nse() if urllib.parse.parse_qs(u.query).get("refresh")==["1"] else self.app.cached_nse())
            if path=="/api/tools": return self.send_json(self.app.catalog(urllib.parse.parse_qs(u.query).get("purpose",["all"])[0]))
            if path=="/api/system": return self.send_json({"system":info(),"online":self.app.online()})
            if path=="/api/history": return self.send_json(self.app.history())
            if path.startswith("/api/history/"): return self.send_json(self.app.detail(path.split("/")[-1]))
            if path.startswith("/api/job/"):
                j=self.app.jobs.get(path.split("/")[-1])
                if j: return self.send_json({k:v for k,v in j.items() if k!="cancel"})
            return self.send_json({"error":"Not found"},404)
        except UserError as e: return self.send_json({"error":str(e)},400)
    def do_POST(self):
        if not self.valid_host() or self.headers.get("Origin")!=f"http://127.0.0.1:{self.server.server_port}" or self.headers.get("X-PV-CSRF")!=self.app.csrf: return self.send_json({"error":"Invalid request"},403)
        try:
            n=int(self.headers.get("Content-Length",0))
            if not 0<n<=250000: raise UserError("Invalid request size.")
            b=json.loads(self.rfile.read(n)); path=self.path
            if not isinstance(b,dict): raise UserError("Invalid request.")
            if path=="/api/connectivity": return self.send_json({"online":self.app.online(True)})
            if path=="/api/login":
                if time.monotonic()-self.app.start<69 or b.get("accepted") is not True: raise UserError("Complete the introduction and accept the disclaimer.")
                if not self.app.online(True): raise UserError("Internet connection required.")
                if not all(isinstance(b.get(k),str) and hmac.compare_digest(hashlib.sha256(b[k].encode("utf-8")).hexdigest(),CLASSROOM_LOGIN_HASH) for k in ("username","password")): raise UserError("Incorrect classroom login.")
                self.app.session=secrets.token_urlsafe(32); return self.send_json({"ok":True},cookie=f"pvsession={self.app.session}; HttpOnly; SameSite=Strict; Path=/")
            if not self.authed(): return self.send_json({"error":"Login required"},401)
            if path=="/api/target":
                return self.send_json(self.app.select_target(b.get("value",""),b.get("kind","IP")))
            if path=="/api/peer/begin":return self.send_json(self.app.begin_peer(b.get("remote") is True and b.get("dedicated_authorized") is True))
            if path=="/api/peer/confirm":return self.send_json(self.app.confirm_peer())
            if path=="/api/peer/revoke":return self.send_json({"target":self.app.revoke_peer()})
            if path=="/api/run": return self.send_json({"id":self.app.submit(b)})
            if path=="/api/cancel":
                j=self.app.jobs.get(b.get("id"))
                if j: j["cancel"].set()
                return self.send_json({"ok":bool(j)})
            if path=="/api/key":
                key=b.get("key","")
                if not isinstance(key,str) or len(key)>128: raise UserError("Invalid key.")
                self.app.key=key.strip(); return self.send_json({"ok":True})
            if path=="/api/install": return self.send_json(self.app.install(b))
            if path=="/api/logout":
                for job in self.app.jobs.values():
                    if job["state"] in ("Queued","Running"): job["cancel"].set()
                self.app.session=None; self.app.key=""; self.app.target=None; self.app.peer=None; self.app.pending_peer=None; return self.send_json({"ok":True},cookie="pvsession=; Max-Age=0; Path=/")
            return self.send_json({"error":"Not found"},404)
        except (UserError,ValueError,TypeError,AttributeError) as e: return self.send_json({"error":str(e)},400)
        except Exception: return self.send_json({"error":"Local runtime error."},500)
def serve(app,port=0):
    s=ThreadingHTTPServer(("127.0.0.1",port),Handler); s.app=app; return s
def main():
    parser=argparse.ArgumentParser(); parser.add_argument("--browser",action="store_true",help="Open in default browser instead of a dedicated app window"); parser.add_argument("--no-brand-tabs",action="store_true",help="Skip opening the four PentestCraft websites"); args=parser.parse_args()
    if os.name!="posix": raise SystemExit("PentVectis is intended for Linux.")
    if os.geteuid()==0: raise SystemExit("Run PentVectis as a normal user, not root.")
    app=App(); server=serve(app); url=f"http://127.0.0.1:{server.server_port}/?launch={app.token}"
    print("PentVectis is running. Close with Ctrl+C.\nLocal launch URL: "+url,flush=True)
    process=None
    if not args.no_brand_tabs:
        # Browser launches are separate from the local application. A desktop handler
        # that is slow or unavailable must not block the network scanner.
        brand_thread=threading.Thread(target=open_brand_tabs,daemon=True,name="pentvectis-brand-tabs")
        brand_thread.start(); brand_thread.join(timeout=2.0)
    with tempfile.TemporaryDirectory(prefix="pentvectis-ui-") as profile:
        try:
            browser=next((p for p in ("chromium","chromium-browser","google-chrome","google-chrome-stable") if shutil.which(p)),None)
            if browser and not args.browser:
                process=subprocess.Popen([browser,"--app="+url,"--user-data-dir="+profile,"--autoplay-policy=no-user-gesture-required","--no-first-run","--window-size=1600,950"])
                time.sleep(.7)
                if process.poll() is not None: print("Dedicated browser window unavailable. Open the local launch URL in your browser.",flush=True); process=None; webbrowser.open(url)
            else: webbrowser.open(url)
            if process:
                server.timeout=.5
                while process.poll() is None: server.handle_request()
            else: server.serve_forever()
        except KeyboardInterrupt: pass
        finally:
            for j in app.jobs.values(): j["cancel"].set()
            app.pool.shutdown(wait=False,cancel_futures=True); server.server_close()
            if process and process.poll() is None: process.terminate()
if __name__=="__main__":main()
