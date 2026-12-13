"""CLI request simulation, not an HTTP/session-cookie integration or cPanel deployment."""
import base64
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile

php = os.environ.get("PSS_PHP", "php")
project = pathlib.Path(__file__).resolve().parents[1]
checks = 0
with tempfile.TemporaryDirectory(prefix="pss-controller-") as tmp:
    base = pathlib.Path(tmp)
    web = base / "public_html"
    web.mkdir()
    shutil.copytree(project / "public", web / "scanner")
    private = base / "php-security-scanner-private"
    shutil.copytree(project / "private", private, ignore=shutil.ignore_patterns("config.php", "data"))
    (web / "test.php").write_text('<?php echo "Test site";', encoding="utf-8")
    credentials = subprocess.check_output(
        [php, str(private / "bin/install.php"), str(web), "admin"], text=True
    )
    password = re.search(r"^Password: (.+)$", credentials, re.M)[1]
    sessions = private / "data/sessions"
    wrapper = base / "request.php"
    wrapper.write_text("""<?php
$params=json_decode(base64_decode($argv[1]),true,512,JSON_THROW_ON_ERROR);
$_SERVER['HTTPS']='on';
$_SERVER['DOCUMENT_ROOT']=__DIR__.'/public_html';
$_SERVER['SCRIPT_NAME']='/scanner/index.php';
$_SERVER['REQUEST_METHOD']=$params['method']??'GET';
$_SERVER['REMOTE_ADDR']='127.0.0.1';
$_GET=$params['get']??[];
$_POST=$params['post']??[];
if (isset($params['sid'])) session_id($params['sid']);
require __DIR__.'/public_html/scanner/index.php';
""", encoding="utf-8")

    def run(**kwargs):
        arg = base64.b64encode(json.dumps(kwargs).encode()).decode()
        env = {**os.environ, "PSS_PRIVATE_DIR": str(private)}
        return subprocess.check_output([php, str(wrapper), arg], env=env, text=True)

    def check(name, ok):
        global checks
        if not ok:
            raise AssertionError(name)
        checks += 1
        print("PASS", name)

    def sid():
        return max(sessions.glob("sess_*"), key=lambda p: p.stat().st_mtime_ns).name[5:]

    def csrf(html):
        return re.search(r'name="csrf" value="([^"]+)"', html)[1]

    def post(session, token, action, **extra):
        return run(method="POST", sid=session, post={"csrf": token, "action": action, **extra})

    page = run(get={"lang": "en"})
    old = sid()
    tok = csrf(page)
    check("Login renders", "Sign in to your scanner" in page)
    check("Unauthenticated scan denied", post(old, tok, "scan") == "Forbidden.")
    check("Invalid CSRF blocked", post(old, "incorrect", "login", username="admin", password="invalid") == "Invalid request.")
    check("Unauthenticated export denied", post(old, tok, "export") == "Forbidden.")
    post(old, tok, "login", username="admin", password=password)
    new = sid()
    check("Session identifier regenerated", new != old)
    page = run(sid=new)
    tok = csrf(page)
    check("Authenticated dashboard renders", "Security overview" in page)
    post(new, tok, "scan")
    page = run(sid=new)
    tok = csrf(page)
    check("Scan report generated", "Scan coverage" in page)
    report = json.loads(post(new, tok, "export"))
    check("Authenticated JSON report", "findings" in report and "hashes" not in report)
    page = post(new, tok, "baseline")
    check("Baseline requires confirmation", "Review confirmation is required" in page)
    post(new, tok, "baseline", confirm="yes")
    check("Baseline persisted", (private / "data/baseline.json").exists())
    page = run(sid=new, get={"lang": "tr"})
    tok = csrf(page)
    check("Turkish dashboard renders", "Güvenlik özeti" in page)
    post(new, tok, "logout")
    check("Logout invalidates session", "Tarama paneline giriş" in run(sid=new))
print(f"{checks}/{checks} controller checks passed (CLI request simulation)")
