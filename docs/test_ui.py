"""Optional local browser smoke test + actual UI capture (no public network requests).
Use: python3 test_ui.py [--screenshots docs/screenshots/live] [--browser /path/to/chromium]
This test uses a temporary profile, a test-only login and synthetic system details.
"""
import argparse
import hashlib
import shutil
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch
from http.server import ThreadingHTTPServer
from playwright.sync_api import sync_playwright
from pentvectis import App, serve
from catalog import TOOLS
from docs.lab_server import LabHandler

def main():
    args = argparse.ArgumentParser()
    args.add_argument("--screenshots", type=Path, default=Path("docs/screenshots/live"))
    args.add_argument("--browser", default=None, help="Optional path to a working Chromium/Chrome binary")
    opts = args.parse_args()
    out=opts.screenshots
    out.mkdir(parents=True,exist_ok=True)
    system = dict(hostname="kali-lab",username="student",cpu=4,ram=[4*1024**3,8*1024**3],
                  disk=[32*1024**3,80*1024**3],kernel="Linux (test fixture)",ips=["192.168.56.102"],
                  os="Linux lab",interfaces=["lo","eth0"])
    fixture = "local-ui-test"
    # No real classroom credentials or personal host details are captured.
    with tempfile.TemporaryDirectory() as td, patch("pentvectis.CLASSROOM_LOGIN_HASH",hashlib.sha256(fixture.encode()).hexdigest()), patch("pentvectis.info",return_value=system):
        lab=None
        for port in (8000,8080,9000):
            try:
                lab=ThreadingHTTPServer(("127.0.0.1",port),LabHandler)
                break
            except OSError: pass
        if lab is None: raise RuntimeError("No free loopback fixture port (8000, 8080 or 9000).")
        threading.Thread(target=lab.serve_forever,daemon=True).start()
        a=App(td,network=lambda:True);a.start-=71
        s=serve(a);th=threading.Thread(target=s.serve_forever,daemon=True);th.start()
        try:
            with sync_playwright() as p:
                browser_path=opts.browser
                options=dict(headless=True,args=["--disable-dev-shm-usage","--autoplay-policy=no-user-gesture-required"])
                if browser_path: options["executable_path"]=browser_path
                b=p.chromium.launch(**options)
                page=b.new_page(viewport={"width":1600,"height":1000})
                errors=[];page.on("pageerror",lambda e:errors.append(str(e)))
                page.clock.install()
                page.goto(f"http://127.0.0.1:{s.server_port}/?launch={a.token}")
                def snap(n):
                    page.screenshot(path=str(out/(n+".png")),animations="disabled")
                page.locator("#introStage").get_by_text("Discover. Analyze. Secure.").wait_for()
                snap("01-introduction")
                page.clock.fast_forward(31000);page.get_by_text("Meet the developer").wait_for();snap("02-developer")
                page.clock.fast_forward(30000);page.get_by_text("Legal & educational use").wait_for();snap("03-disclaimer")
                page.clock.fast_forward(11000)
                page.locator("#login").wait_for(state="visible");page.wait_for_function("!document.querySelector('#loginButton').disabled")
                snap("04-login")
                page.locator("#user").fill(fixture);page.locator("#pass").fill(fixture)
                page.locator("#accepted").check();page.locator("#loginButton").click()
                page.locator("#workspace").wait_for(state="visible");snap("05-dashboard")
                page.locator("#targetInput").fill("127.0.0.1");page.locator("#setTarget").click()
                page.wait_for_function("document.querySelector('#targetNote').textContent.includes('127.0.0.1')")
                snap("06-select-target")
                # Capture every tool dialog. No third-party scanner is launched.
                for t in TOOLS:
                    page.locator(f'[data-open="{t["id"]}"]').click()
                    page.locator("#profileDialog").wait_for(state="visible")
                    snap("tool-"+t["id"])
                    if t["id"]=="nmap":
                        page.wait_for_function("document.querySelector('#nseCount').textContent.includes('Inventory:')")
                        page.locator("#nseDirectory").scroll_into_view_if_needed()
                        snap("08-nse-inventory")
                    page.locator("#closeProfile").click()
                page.locator('[data-open="native"]').click()
                page.locator("#runProfile").click()
                page.locator("#profileError").wait_for(state="visible")
                snap("14-validation-error")
                page.locator('input[name="servicePort"]:checked').evaluate_all("(els)=>els.forEach(e=>e.click())")
                page.locator(f'input[name="servicePort"][value="{lab.server_port}"]').check()
                page.locator("#authorization").check();page.locator("#runProfile").click()
                page.clock.run_for(2000)
                page.wait_for_function("document.querySelector('#jobState').textContent.includes('Completed')")
                page.get_by_role("cell",name=str(lab.server_port),exact=True).wait_for();snap("09-results")
                page.locator('[data-open="native"]').click()
                page.locator('input[name="mode"][value="headers"]').check()
                page.locator("#singlePort").fill(str(lab.server_port))
                page.locator("#authorization").check();page.locator("#runProfile").click()
                page.clock.run_for(2000)
                page.wait_for_function("document.querySelector('#jobState').textContent.includes('Completed')")
                page.locator('[data-tab="output"]').click()
                page.get_by_text("X-Frame-Options: DENY",exact=False).wait_for();snap("15-output")
                for name,n in (("manager","10-tool-manager"),("history","11-history"),("settings","12-settings"),("about","13-about")):
                    page.locator(f'[data-page="{name}"]').click()
                    page.locator(f"#{name}Page").wait_for(state="visible")
                    if name=="history": page.get_by_text("PentVectis Diagnostics · 127.0.0.1",exact=True).first.wait_for()
                    snap(n)
                assert not errors,errors
                print("PASS: browser smoke test; actual UI captures saved to",out)
                b.close()
        finally:
            s.shutdown();s.server_close();th.join();a.pool.shutdown()
            lab.shutdown();lab.server_close()

if __name__=="__main__": main()
