import unittest,tempfile,time,threading,socket,http.client,json,os,hashlib
from unittest.mock import patch
from pentvectis import App,serve,read_target,lab,adapter,xml_rows,native_check,UserError,checked_ports,active_requirement,nse_directory,packaged_nse,checked_nse_batch,reference_nse_names,open_brand_tabs,BRAND_URLS,uses_native,direct_peer_route,peer_proof
from catalog import TOOLS,TCP_PORTS,NSE,NSE_PORTS
class Tests(unittest.TestCase):
    def test_target(self):
        self.assertEqual(read_target("127.0.0.1","IP")["ip"],"127.0.0.1")
        self.assertEqual(read_target("http://127.0.0.1:8080","URL")["port"],8080)
        for value in ["127.0.0.0/8","127.0.0.1; id","0.0.0.0","224.0.0.1"]:
            with self.assertRaises(UserError):read_target(value,"IP")
        self.assertFalse(lab("8.8.8.8"))
    def test_public_scope(self):
        addresses=[(socket.AF_INET,socket.SOCK_STREAM,6,"",("93.184.216.34",0)),(socket.AF_INET6,socket.SOCK_STREAM,6,"",("2606:4700::1111",0,0,0))]
        with patch("pentvectis.socket.getaddrinfo",return_value=addresses):
            t=read_target("https://pentestcraft.org","URL")
            self.assertEqual(t["host"],"pentestcraft.org")
            self.assertEqual(t["value"],"https://pentestcraft.org")
            self.assertTrue(t["public_web"])
            self.assertEqual(t["ip"],"93.184.216.34")
            active_requirement(t,"native","headers",{"port":443})
            active_requirement(t,"native","dns",{})
            active_requirement(t,"nmap","web-connect",{})
            self.assertTrue(uses_native("nmap","web-connect",t))
            with self.assertRaises(UserError):adapter("nmap","web-connect",t,{})
            for tool,mode,opts in [("native","headers",{"port":22}),("nmap","connect",{"ports":[22]}),("nmap","nse:ssl-cert",{"ports":[443]}),("native","certificate",{"port":80})]:
                with self.assertRaises(UserError):active_requirement(t,tool,mode,opts)
            with self.assertRaises(UserError):read_target("https://pentestcraft.org:8080","URL")
            other_site=read_target("facebook.com","Hostname") # DNS answers are mocked; no public scan.
            self.assertTrue(other_site["public_web"])
            self.assertFalse(other_site["public_owner"])
            self.assertEqual(other_site["ip"],"93.184.216.34")
            for tool,mode,opts in [("native","dns",{}),("native","headers",{"port":443}),("native","certificate",{"port":443}),("nikto","headers",{"port":80}),("sslscan","certificate",{"port":443})]:
                active_requirement(other_site,tool,mode,opts)
            for mode,opts in [("web-connect",{}),("dns",{}),("headers",{"port":443}),("security-headers",{"port":443}),("redirect",{"port":80}),("certificate",{"port":443})]:
                active_requirement(other_site,"nmap",mode,opts)
                self.assertTrue(uses_native("nmap",mode,other_site))
            with self.assertRaises(UserError):active_requirement(other_site,"nmap","headers",{"port":8080})
            for tool,mode,opts in [("native","connect",{"ports":[22]}),("nmap","connect",{"ports":[22]}),("nmap","nse:ssl-cert",{"ports":[443]}),("sslscan","tls",{"port":443}),("native","headers",{"port":8080})]:
                with self.assertRaises(UserError):active_requirement(other_site,tool,mode,opts)
        mixed=[(socket.AF_INET,socket.SOCK_STREAM,6,"",("192.168.0.10",0)),addresses[0]]
        with patch("pentvectis.socket.getaddrinfo",return_value=mixed):
            with self.assertRaises(UserError):read_target("mixed.example","Hostname")
        other=read_target("8.8.8.8","IP")
        self.assertTrue(other["public_web"])
        active_requirement(other,"native","headers",{"port":443})
        active_requirement(other,"nmap","web-connect",{})
        with self.assertRaises(UserError):active_requirement(other,"nmap","version",{"ports":[443]})
        t=read_target("http://8.8.8.8","URL")
        self.assertTrue(t["public_web"])
        active_requirement(t,"nmap","web-connect",{})
    def test_public_nmap_panel_native_worker(self):
        # Reproduce the reported Facebook hostname with mocked DNS and I/O.
        # No public scans; verify submit, native dispatch, history and guard.
        addresses=[(socket.AF_INET,socket.SOCK_STREAM,6,"",("93.184.216.34",0))]
        with tempfile.TemporaryDirectory() as td:
            app=App(td,network=lambda:True)
            try:
                with patch("pentvectis.socket.getaddrinfo",return_value=addresses):
                    app.target=read_target("facebook.com","Hostname")
                with patch("pentvectis.shutil.which",return_value=None),patch("pentvectis.native_check",return_value=("Fixture website result",[])) as native,patch("pentvectis.run_process") as external:
                    for mode,opts in [("web-connect",{}),("dns",{}),("headers",{"port":443}),("security-headers",{"port":443}),("redirect",{"port":80}),("certificate",{"port":443})]:
                        jid=app.submit({"tool":"nmap","mode":mode,"authorized":True,"options":opts})
                        deadline=time.monotonic()+5
                        while app.jobs[jid]["state"] in ("Queued","Running") and time.monotonic()<deadline:time.sleep(.01)
                        self.assertEqual(app.jobs[jid]["state"],"Completed")
                        self.assertEqual(native.call_args.args[:3],(mode,app.target,opts))
                        self.assertIn("built-in diagnostics",app.jobs[jid]["tool"])
                        self.assertEqual(app.detail(jid)["target"],"facebook.com")
                    external.assert_not_called()
                    for mode,opts in [("connect",{"ports":[22]}),("version",{"ports":[80]}),("nse:ssl-cert",{"ports":[443]}),("headers",{"port":22})]:
                        with self.assertRaises(UserError):app.submit({"tool":"nmap","mode":mode,"authorized":True,"options":opts})
                # Actual local TCP adapter remains Nmap for a loopback lab.
                labtarget=read_target("127.0.0.1","IP")
                self.assertFalse(uses_native("nmap","web-connect",labtarget))
                self.assertIn("80,443",adapter("nmap","web-connect",labtarget,{}))
            finally:app.pool.shutdown()
    def test_assigned_local_global_numbered_ip(self):
        from types import SimpleNamespace
        result=SimpleNamespace(stdout=json.dumps([{"addr_info":[{"family":"inet","local":"150.1.7.101"},{"family":"inet","local":"192.168.56.102"}]}]))
        with patch("pentvectis.subprocess.run",return_value=result):
            self.assertTrue(lab("150.1.7.101"))
            self.assertFalse(lab("150.1.7.102"))
            self.assertTrue(lab("192.168.56.102"))
            t=read_target("150.1.7.101","IP")
            self.assertTrue(t["lab"])
            self.assertFalse(t["public"])
            active_requirement(t,"native","connect",{"ports":[8000]})
            unfamiliar=read_target("150.1.7.102","IP")
            self.assertFalse(unfamiliar["lab"])
            with self.assertRaises(UserError):active_requirement(unfamiliar,"native","connect",{"ports":[8000]})
        with patch("pentvectis.subprocess.run",side_effect=OSError):
            self.assertFalse(lab("150.1.7.101"))
    def test_direct_peer_route(self):
        from types import SimpleNamespace
        def ip_runner(cmd,**kw):
            if cmd==["ip","-j","address","show"]:out=[{"addr_info":[{"family":"inet","local":"150.1.7.101"}]}]
            elif cmd==["ip","-j","route","get","150.1.7.100"]:out=[{"dev":"eth1","prefsrc":"150.1.7.101"}]
            elif cmd==["ip","-j","address","show","dev","eth1"]:out=[{"ifname":"eth1","addr_info":[{"family":"inet","local":"150.1.7.101","prefixlen":24}]}]
            else:out=[{"dev":"eth0","gateway":"192.168.1.1","prefsrc":"192.168.1.10"}]
            return SimpleNamespace(stdout=json.dumps(out))
        with patch("pentvectis.subprocess.run",side_effect=ip_runner):
            self.assertEqual(direct_peer_route("150.1.7.100"),{"dev":"eth1","source":"150.1.7.101","network":"150.1.7.0/24"})
            self.assertIsNone(direct_peer_route("8.8.8.8"))
    def test_peer_scope(self):
        route={"dev":"eth1","source":"150.1.7.101","network":"150.1.7.0/24"}
        with tempfile.TemporaryDirectory() as td:
            app=App(td,network=lambda:True)
            try:
                with patch("pentvectis.direct_peer_route",side_effect=lambda ip:route if ip=="150.1.7.100" else None):
                    self.assertTrue(app.select_target("150.1.7.100","IP")["public_web"])
                    self.assertFalse(app.target["lab"])
                    with self.assertRaises(UserError):app.submit({"tool":"nmap","mode":"connect","authorized":True,"options":{"ports":[22]}})
                    data=app.begin_peer();self.assertEqual(data["source"],"150.1.7.101")
                    with patch("pentvectis.peer_proof",return_value=False):
                        with self.assertRaises(UserError):app.confirm_peer()
                    with patch("pentvectis.peer_proof",return_value=True) as proof:
                        self.assertTrue(app.confirm_peer()["verified_lab"])
                        self.assertTrue(app.select_target("https://150.1.7.100","URL")["lab"])
                        with patch("pentvectis.shutil.which",return_value="/mock/nmap"),patch("pentvectis.run_process",return_value=("<nmaprun/>",0,None)) as proc:
                            jid=app.submit({"tool":"nmap","mode":"connect","authorized":True,"options":{"ports":[22]}})
                            deadline=time.monotonic()+5
                            while app.jobs[jid]["state"] in ("Running","Queued") and time.monotonic()<deadline:time.sleep(.01)
                            self.assertEqual(app.jobs[jid]["state"],"Completed");self.assertEqual(proc.call_args.args[0][-1],"150.1.7.100")
                            self.assertGreaterEqual(proof.call_count,3)
                    app.peer["expires"]=time.monotonic()-1
                    self.assertFalse(app.select_target("150.1.7.100","IP")["lab"])
                    self.assertFalse(app.select_target("150.1.7.102","IP")["lab"])
                    app.select_target("8.8.8.8","IP")
                    with self.assertRaises(UserError):app.begin_peer()
                    remote=app.begin_peer(remote=True);self.assertTrue(remote["remote"])
                    with patch("pentvectis.peer_proof",return_value=False):
                        with self.assertRaises(UserError):app.confirm_peer()
                    with patch("pentvectis.peer_proof",return_value=True):
                        self.assertTrue(app.confirm_peer()["verified_lab"])
                    with patch("pentvectis.peer_proof",return_value=False):
                        with self.assertRaises(UserError):app.submit({"tool":"nmap","mode":"connect","authorized":True,"options":{"ports":[22]}})
                    self.assertFalse(app.target["lab"])
            finally:app.pool.shutdown()
    def test_peer_challenge(self):
        from lab_peer import response
        from types import SimpleNamespace
        code="b"*32
        class FakeConnection:
            def __init__(self,*args,**kwargs): self.path=""
            def request(self,method,path):self.path=path
            def getresponse(self):
                nonce=self.path.rsplit("/",1)[1]
                return SimpleNamespace(status=200,read=lambda n:response(code,"8.8.8.8",nonce).encode("ascii"))
            def close(self):pass
        with patch("pentvectis.http.client.HTTPConnection",side_effect=FakeConnection):
            self.assertTrue(peer_proof("8.8.8.8",None,code))
            self.assertFalse(peer_proof("8.8.8.8",None,"a"*32))
            self.assertFalse(peer_proof("8.8.4.4",None,code))
    def test_nse_directory(self):
        from pathlib import Path
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)/"system";root.mkdir();custom=Path(td)/"personal";custom.mkdir()
            (root/"ssl-cert.nse").write_text('categories={"safe","discovery"}')
            (root/"unreviewed-test.nse").write_text('categories={"intrusive"}')
            (root/"script.db").write_text('Entry { filename = "ssl-cert.nse", categories = { "safe", "discovery", } }\nEntry { filename = "deleted.nse", categories = { "safe", } }')
            (custom/"banner.nse").write_text('categories={"safe"}')
            (custom/"ssl-cert.nse").write_text('categories={"safe"}')
            d=nse_directory([(root,True),(custom,False)])
            self.assertTrue(d["installed"]);self.assertEqual(len(d["scripts"]),3)
            scripts={x["name"]:x for x in d["scripts"]}
            self.assertTrue(scripts["ssl-cert"]["runnable"]);self.assertEqual(len(scripts["ssl-cert"]["sources"]),2)
            self.assertFalse(scripts["unreviewed-test"]["runnable"])
            self.assertFalse(scripts["banner"]["runnable"])
            self.assertEqual(scripts["unreviewed-test"]["categories"],["intrusive"])
            self.assertNotIn("deleted",scripts)
            with patch("pentvectis.SYSTEM_NSE_DIRS",(root,)):
                self.assertEqual(packaged_nse("ssl-cert"),str(root/"ssl-cert.nse"))
                with self.assertRaises(UserError):packaged_nse("unreviewed-test")
                with self.assertRaises(UserError):packaged_nse("banner")
    def test_nse_cache_refresh(self):
        from pathlib import Path
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)/"scripts";root.mkdir(); appdata=Path(td)/"app"
            with patch("pentvectis.SYSTEM_NSE_DIRS",(root,)),patch("pentvectis.Path.home",return_value=Path(td)):
                (root/"ssl-cert.nse").write_text('categories={"safe"}')
                app=App(appdata,network=lambda:True)
                try:
                    self.assertEqual([s["name"] for s in app.cached_nse()["scripts"] if s["installed"]],["ssl-cert"])
                    (root/"ssl-cert.nse").unlink()
                    (root/"vnc-info.nse").write_text('categories={"safe","discovery"}')
                    app.refresh_nse()
                    self.assertEqual([s["name"] for s in app.cached_nse()["scripts"] if s["installed"]],["vnc-info"])
                    self.assertEqual(app.cached_nse()["curated"],1)
                    self.assertEqual(app.cached_nse()["reference_count"],612)
                    self.assertEqual(app.cached_nse()["reference_missing_count"],611)
                finally:app.pool.shutdown()
    def test_inventory_612_files(self):
        from pathlib import Path
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            for i in range(612):
                (root/f"fixture-{i}.nse").write_text('categories={"safe"}')
            (root/"script.db").write_text("")
            d=nse_directory([(root,True)])
            self.assertEqual(len(list(root.iterdir())),613)
            self.assertEqual(len(d["scripts"]),612)
    def test_supplied_reference_manifest(self):
        from pathlib import Path
        expected=reference_nse_names()
        self.assertEqual(len(expected),612)
        self.assertIn("mongodb-brute",expected)
        self.assertIn("mongodb-info",expected)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            (root/"mongodb-brute.nse").write_text('categories={"brute","intrusive"}')
            (root/"mongodb-info.nse").write_text('categories={"safe","discovery"}')
            d=nse_directory([(root,True)],expected=expected)
            self.assertEqual(d["installed_count"],2)
            self.assertEqual(d["reference_count"],612)
            self.assertEqual(d["reference_missing_count"],610)
            self.assertEqual(len(d["scripts"]),612)
            by_name={x["name"]:x for x in d["scripts"]}
            self.assertTrue(by_name["mongodb-brute"]["installed"])
            self.assertFalse(by_name["mongodb-brute"]["runnable"])
            self.assertIn("Credential audit",by_name["mongodb-brute"]["status"])
            self.assertTrue(by_name["mongodb-info"]["runnable"])
            self.assertEqual(by_name["ssl-cert"]["status"],"Not installed")
            with self.assertRaises(UserError):
                checked_nse_batch({"scripts":["mongodb-brute"]})
    def test_complete_reference_inventory_and_added_diagnostics(self):
        from pathlib import Path
        added={"afp-serverinfo","http-cookie-flags","rdp-enum-encryption","rtsp-methods","xmpp-info","cups-info","tls-nextprotoneg","sslv2","daytime","rfc868-time","socks-auth-info","http-favicon"}
        expected=reference_nse_names()
        self.assertTrue(added <= set(NSE))
        self.assertTrue(set(NSE) <= expected)
        self.assertEqual(set(NSE),set(NSE_PORTS))
        self.assertFalse({"afp-brute","afp-ls","mongodb-brute"} & set(NSE))
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            for name in expected:
                (root/(name+".nse")).write_text('categories={"safe"}')
            (root/"script.db").write_text("")
            (root/"afp-brute.nse").write_text('categories={"brute","intrusive"}')
            (root/"afp-path-vuln.nse").write_text('categories={"exploit","intrusive"}')
            (root/"custom-metadata.nse").write_text('categories={"safe"}')
            d=nse_directory([(root,True)],expected=expected)
            self.assertEqual(d["installed_count"],613)
            self.assertEqual(d["reference_installed_count"],612)
            self.assertEqual(d["installed_unlisted_count"],1)
            self.assertEqual(d["reference_missing_count"],0)
            self.assertEqual(d["total_count"],613)
            self.assertEqual(d["curated"],37)
            self.assertEqual(d["installed_review_count"],576)
            self.assertEqual(set(s["name"] for s in d["scripts"]),expected|{"custom-metadata"})
            by_name={s["name"]:s for s in d["scripts"]}
            self.assertFalse(by_name["afp-brute"]["runnable"])
            self.assertEqual(by_name["afp-brute"]["status"],"Credential audit · review")
            self.assertFalse(by_name["afp-path-vuln"]["runnable"])
            self.assertEqual(by_name["afp-path-vuln"]["status"],"Restricted category · review")

            self.assertFalse(by_name["afp-ls"]["runnable"])
            self.assertTrue(by_name["afp-serverinfo"]["runnable"])
            target=read_target("127.0.0.1","IP")
            for name in added:
                self.assertTrue(by_name[name]["runnable"])
                self.assertTrue(set(NSE_PORTS[name])<=set(dict(TCP_PORTS)))
                cmd=adapter("nmap","nse:"+name,target,{"ports":NSE_PORTS[name]})
                self.assertEqual(cmd[cmd.index("--script")+1],name)
                with self.assertRaises(UserError):
                    active_requirement(read_target("8.8.8.8","IP"),"nmap","nse:"+name,{"ports":NSE_PORTS[name]})
            for name in ("afp-brute","afp-ls","mongodb-brute"):
                with self.assertRaises(UserError):checked_nse_batch({"scripts":[name]})
    def test_nse_batch(self):
        target=read_target("127.0.0.1","IP")
        opts={"scripts":["ssl-cert","ssh-hostkey"],"ports":[22,443]}
        self.assertEqual(checked_nse_batch(opts),opts["scripts"])
        cmd=adapter("nmap","nse:batch",target,opts)
        self.assertEqual(cmd[cmd.index("--script")+1],"ssl-cert,ssh-hostkey")
        for bad in [[],["ssl-cert","ssl-cert"],["unknown"],["ssl-cert,other"],["ssl-cert","ssh-hostkey","banner","ftp-syst","ssl-date"],[17]]:
            with self.assertRaises(UserError):checked_nse_batch({"scripts":bad})
        active_requirement(target,"nmap","nse:batch",opts)
        with self.assertRaises(UserError):active_requirement(read_target("8.8.8.8","IP"),"nmap","nse:batch",opts)
    def test_nse_batch_worker_and_guard(self):
        from pathlib import Path
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);root=d/"scripts";root.mkdir()
            for n in ["ssl-cert","ssh-hostkey"]:(root/(n+".nse")).write_text('categories={"safe"}')
            with patch("pentvectis.SYSTEM_NSE_DIRS",(root,)),patch("pentvectis.Path.home",return_value=d),patch("pentvectis.shutil.which",return_value="/usr/bin/nmap"),patch("pentvectis.run_process",return_value=("<nmaprun/>",0,"")) as runner:
                a=App(d/"app",network=lambda:True)
                try:
                    a.target=read_target("127.0.0.1","IP")
                    req={"tool":"nmap","mode":"nse:batch","authorized":True,"options":{"scripts":["ssl-cert","ssh-hostkey"],"ports":[22,443]}}
                    job=a.submit(req)
                    for _ in range(40):
                        if a.jobs[job]["state"] not in ("Queued","Running"):break
                        time.sleep(.025)
                    self.assertEqual(a.jobs[job]["state"],"Completed")
                    cmd=runner.call_args.args[0]
                    self.assertEqual(cmd[cmd.index("--script")+1],str(root/"ssl-cert.nse")+","+str(root/"ssh-hostkey.nse"))
                    self.assertIn("ssl-cert, ssh-hostkey",a.history()[0]["mode"])
                    req["options"]["scripts"]=["catalog-only"]
                    with self.assertRaises(UserError):a.submit(req)
                finally:a.pool.shutdown()
    def test_brand_tabs(self):
        calls=[]
        def opener(url):calls.append(url);return len(calls)!=2
        self.assertEqual(open_brand_tabs(opener),[True,False,True,True])
        self.assertEqual(tuple(calls),BRAND_URLS)
    def test_catalog(self):
        self.assertEqual(len(TOOLS),14);self.assertEqual(len(TCP_PORTS),64);self.assertEqual(len(NSE),37)
        for t in TOOLS:self.assertTrue(t["modes"])
    def test_adapter(self):
        target=read_target("127.0.0.1","IP")
        for tool,mode,opts in [("nmap","connect",{"ports":[22,80]}),("nmap","nse:ssl-cert",{"ports":[443]}),("rustscan","connect",{"ports":[22]}),("hping3","icmp",{}),("fping","ping",{"count":2}),("traceroute","trace",{}),("sslscan","tls",{"port":443}),("testssl","tls",{"port":443})]:
            a=adapter(tool,mode,target,opts);self.assertIsInstance(a,list);self.assertTrue(any("127.0.0.1" in x for x in a))
        with self.assertRaises(UserError):adapter("nmap","nse:bad",target,{"ports":[443]})
        with self.assertRaises(UserError):checked_ports({"ports":["22;id"]})
    def test_xml(self):
        raw='<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><host><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host></nmaprun>'
        self.assertEqual(xml_rows(raw)[0]["port"],"80")
        out=xml_rows(raw.replace("</port>",'<script id="ssl-cert" output="Certificate details"/></port>'));self.assertEqual(out[0]["scripts"][0]["id"],"ssl-cert")
        self.assertEqual(xml_rows('<!DOCTYPE x [<!ENTITY a SYSTEM "file:///etc/passwd">]><x>&a;</x>'),[])
    def test_http(self):
        class Dummy(__import__("http.server",fromlist=["BaseHTTPRequestHandler"]).BaseHTTPRequestHandler):
            def do_HEAD(self):self.send_response(200);self.send_header("X-Lab","test");self.send_header("Content-Security-Policy","default-src self");self.send_header("Location","https://example.invalid/");self.end_headers()
            def log_message(self,*args):pass
        srv=__import__("http.server",fromlist=["ThreadingHTTPServer"]).ThreadingHTTPServer(("127.0.0.1",0),Dummy)
        th=threading.Thread(target=srv.serve_forever,daemon=True);th.start()
        try:
            result,_=native_check("headers",read_target("127.0.0.1","IP"),{"port":srv.server_port},threading.Event());self.assertIn("X-Lab: test",result)
            t=read_target("127.0.0.1","IP"); options={"port":srv.server_port}
            result,_=native_check("security-headers",t,options,threading.Event());self.assertIn("content-security-policy: default-src self",result);self.assertIn("Not observed",result)
            result,_=native_check("redirect",t,options,threading.Event());self.assertIn("https://example.invalid/",result);self.assertIn("No redirect followed",result)
        finally:srv.shutdown();srv.server_close();th.join()
    @patch("pentvectis.CLASSROOM_LOGIN_HASH", hashlib.sha256(b"local-ui-test").hexdigest())
    def test_api(self):
        with tempfile.TemporaryDirectory() as td:
            a=App(td,network=lambda:True);s=serve(a);th=threading.Thread(target=s.serve_forever,daemon=True);th.start()
            h=http.client.HTTPConnection("127.0.0.1",s.server_port,timeout=5);headers={"Origin":f"http://127.0.0.1:{s.server_port}","X-PV-CSRF":a.csrf,"Content-Type":"application/json"}
            def req(path,body=None):
                h.request("POST" if body is not None else "GET",path,json.dumps(body) if body is not None else None,headers);r=h.getresponse();data=json.loads(r.read());return r.status,data,r.getheader("Set-Cookie")
            try:
                self.assertEqual(req("/api/dashboard")[0],401)
                self.assertEqual(req("/api/login",{"username":"local-ui-test","password":"local-ui-test","accepted":True})[0],400)
                a.start-=71
                a.network=lambda:False;self.assertEqual(req("/api/login",{"username":"local-ui-test","password":"local-ui-test","accepted":True})[0],400)
                a.network=lambda:True
                self.assertEqual(req("/api/login",{"username":"wrong","password":"local-ui-test","accepted":True})[0],400)
                code,_,cookie=req("/api/login",{"username":"local-ui-test","password":"local-ui-test","accepted":True});self.assertEqual(code,200);headers["Cookie"]=cookie.split(";")[0]
                self.assertEqual(req("/api/dashboard")[0],200)
                self.assertEqual(req("/api/nse?refresh=1")[0],200)
                self.assertEqual(req("/api/nse")[0],200)
                self.assertEqual(req("/api/target",{"value":"8.8.8.8","kind":"IP"})[0],200)
                self.assertEqual(req("/api/run",{"tool":"native","mode":"connect","authorized":True,"options":{"ports":[22]}})[0],400)
                self.assertEqual(req("/api/target",{"value":"127.0.0.1","kind":"IP"})[0],200)
                self.assertEqual(req("/api/run",{"tool":"native","mode":"connect","options":{"ports":[22]}})[0],400)
                code,res,_=req("/api/run",{"tool":"native","mode":"connect","authorized":True,"options":{"ports":[22]}});self.assertEqual(code,200)
                for i in range(40):
                    _,j,_=req("/api/job/"+res["id"])
                    if j["state"] not in ("Queued","Running"):break
                    time.sleep(.1)
                self.assertEqual(j["state"],"Completed");self.assertEqual(j["rows"][0]["port"],22)
                self.assertEqual(len(req("/api/history")[1]),1)
                real_getaddrinfo=socket.getaddrinfo
                def scoped_dns(host,*args,**kwargs):
                    if host=="pentestcraft.org":return [(socket.AF_INET,socket.SOCK_STREAM,6,"",("93.184.216.34",0))]
                    return real_getaddrinfo(host,*args,**kwargs)
                with patch("pentvectis.socket.getaddrinfo",side_effect=scoped_dns):
                    code,targ,_=req("/api/target",{"value":"pentestcraft.org","kind":"Hostname"});self.assertEqual(code,200);self.assertTrue(targ["public_web"])
                self.assertEqual(req("/api/run",{"tool":"nmap","mode":"nse:ssl-cert","authorized":True,"options":{"ports":[443]}})[0],400)
                code,res,_=req("/api/run",{"tool":"native","mode":"dns","authorized":True,"options":{}});self.assertEqual(code,200)
                for i in range(40):
                    _,j,_=req("/api/job/"+res["id"])
                    if j["state"] not in ("Queued","Running"):break
                    time.sleep(.1)
                self.assertEqual(j["state"],"Completed");self.assertIn("93.184.216.34",j["output"])
                self.assertEqual(j["target"],"pentestcraft.org")
                self.assertEqual(j["resolved_ip"],"93.184.216.34")
                self.assertEqual(a.detail(res["id"])["target"],"pentestcraft.org")
                self.assertEqual(a.detail(res["id"])["resolved_ip"],"93.184.216.34")
                with patch("pentvectis.socket.getaddrinfo",side_effect=scoped_dns):
                    code,targ,_=req("/api/target",{"value":"https://pentestcraft.org/","kind":"URL"});self.assertEqual(code,200)
                self.assertEqual(targ["value"],"https://pentestcraft.org/")
                self.assertEqual(req("/api/dashboard")[1]["target"]["value"],"https://pentestcraft.org/")
                code,res,_=req("/api/run",{"tool":"native","mode":"dns","authorized":True,"options":{}});self.assertEqual(code,200)
                for i in range(40):
                    _,j,_=req("/api/job/"+res["id"])
                    if j["state"] not in ("Queued","Running"):break
                    time.sleep(.1)
                self.assertEqual(j["state"],"Completed")
                self.assertEqual(j["target"],"https://pentestcraft.org/")
                self.assertEqual(a.detail(res["id"])["resolved_ip"],"93.184.216.34")
                self.assertIn("https://pentestcraft.org/",[x["target"] for x in a.history()])

                self.assertEqual(req("/api/logout",{})[0],200);self.assertEqual(req("/api/dashboard")[0],401)
            finally:h.close();s.shutdown();s.server_close();th.join();a.pool.shutdown()
if __name__=="__main__": unittest.main(verbosity=2)
