"""Exercise the public CLI as an independent downstream consumer."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
cli = root / "bin" / "pss-scan"
php = os.environ.get("PHP_BINARY", "php")

def run(*args):
    return subprocess.run([php, str(cli), *map(str,args)], capture_output=True, text=True)

with tempfile.TemporaryDirectory() as folder:
    site = Path(folder)
    clean = site / "index.php"
    clean.write_text("<?php echo 'hello';\n")
    assert run(site, "--fail-on=high").returncode == 0
    sample = site / "fixture.php"
    sample.write_text("<?php /* eval(\x24_GET['fixture']); */\n")
    before = sample.read_bytes()
    result = run(site)
    assert result.returncode == 0 and "1 high" in result.stdout
    assert "fixture.php" not in result.stdout and not result.stderr
    result = run(site, "--fail-on=high", "--json")
    assert result.returncode == 1, result
    report = json.loads(result.stdout)
    assert "hashes" not in report and "scope" not in report
    assert any(f["id"] == "M003" and f["file"] == "fixture.php" for f in report["findings"])
    assert sample.read_bytes() == before and sorted(p.name for p in site.iterdir()) == ["fixture.php", "index.php"]
    sample.unlink()
    (site / ".env").write_text("API_KEY=demoNOTasecret123\n")
    assert run(site, "--fail-on=high").returncode == 0
    assert run(site, "--fail-on=medium").returncode == 1
    result = run(site, "--json")
    assert "demoNOTasecret123" not in result.stdout
    assert run(site, "--fail-on=unexpected").returncode == 2
    assert run(site / "missing").returncode == 2
    assert run(site, "--json", "--json").returncode == 2
    assert run("--help").returncode == 0
print("Public consumer CLI: 14 assertions passed")
