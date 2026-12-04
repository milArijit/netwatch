NetWatch: a small monitoring tool and lab
NetWatch is a Python collector that does two jobs for the project Monitoring vs Visualisation:
Service checks. Is each service up, and how long does it take to answer? (HTTP and TCP)
Unexpected-port detection. An asynchronous TCP connect scan of a target, comparing open ports against an allow-list.
It publishes the results as Prometheus metrics. Prometheus stores them, Grafana draws them and shows alerts.
A Blackbox Exporter probes the same services independently, so you can compare your tool with a standard one.
Safety. NetWatch refuses any target that is not a private, loopback or link-local address, at start-up and again on every cycle. There is no switch to turn this off. Only scan machines you own.
---
Option A: quick demo, no Docker (about 3 minutes)
Needs Python 3.10+ (check with `python --version` in PowerShell).
```powershell
cd netwatch\\\\collector
python -m venv .venv
.\\\\.venv\\\\Scripts\\\\Activate.ps1
pip install -r requirements.txt
```
If PowerShell blocks the activate script, run `Set-ExecutionPolicy -Scope Process Bypass` once and try again.
Window 1 (a pretend web service on port 8000):
```powershell
cd netwatch\\\\collector
python -m http.server 8000 --bind 127.0.0.1
```
Window 2 (run NetWatch once):
```powershell
cd netwatch\\\\collector
.\\\\.venv\\\\Scripts\\\\Activate.ps1
python collector.py --config config.local.yml --once
```
Expected: `demo-web` UP, one open port (8000), "No unexpected open ports".
Plant a rogue service. In a third window run `python -m http.server 8081 --bind 127.0.0.1`, then run NetWatch again. Port 8081 is now reported as unexpected. Press Ctrl+C in the 8000 window and run it again to see the service reported DOWN.
For continuous mode, drop `--once`. Metrics are then at http://localhost:9101/metrics.
Run the unit tests from the `netwatch` folder: `python -m unittest discover -s tests -v`
---
Option B: full lab with Prometheus and Grafana (Docker Desktop)
Install and start Docker Desktop (WSL 2 backend is the default).
In PowerShell:
```powershell
cd netwatch
docker compose up -d --build
docker compose ps
```
The first start downloads images, so allow a few minutes.
Open:
Grafana: http://localhost:3000 (login `admin` / `admin`; skip the password change). Dashboard: NetWatch / NetWatch overview.
Prometheus: http://localhost:9090. Check Status > Targets (all should be UP) and Alerts.
NetWatch metrics are not published to your computer, only to Prometheus. This is deliberate.
Stop everything with `docker compose down`.
What is running
Container	Role
web, ssh, db	The "machines" being monitored: nginx (80), OpenSSH (2222), PostgreSQL (5432)
collector	NetWatch (your tool)
blackbox	Blackbox Exporter, independent probes
prometheus	Scrapes and stores metrics, evaluates alert rules
grafana	Dashboards
The services, collector and blackbox sit on an internal Docker network with no route to the internet or your home network. Only Prometheus and Grafana are reachable from your browser.
---
Evaluation tests (fault injection)
With the lab running, use `tools\\\\fault.py` (needs Python on Windows; Docker Desktop must be running). Give Prometheus about 30 to 45 seconds after each fault.
Test	Inject	What you should see	Undo
Outage	`python tools/fault.py stop web`	Service goes DOWN in both NetWatch and blackbox panels; `ServiceDown` fires	`python tools/fault.py start web`
Unexpected port	`python tools/fault.py open-port 8081`	"Unexpected open ports" goes to 1, table lists 8081; `UnexpectedOpenPort` fires	`python tools/fault.py close-port 8081`
Slow service	`python tools/fault.py slow 800`	Response-time graphs rise to about 0.8 s; `ServiceSlow` fires	`python tools/fault.py fast`
Hung service	`python tools/fault.py hang web`	Checks time out and the service shows DOWN	`python tools/fault.py unhang web`
Everything			`python tools/fault.py reset`
For your write-up, record for each test: time of injection, time NetWatch noticed, time blackbox noticed, time the alert fired. That gives you detection-delay data to compare.
Notes:
`slow` needs the NET_ADMIN capability, which the compose file grants. If your Docker kernel lacks the `netem` module the command will error. Use `hang` instead.
`open-port` uses the BusyBox `nc` in the web container. If it errors, tell me and I will switch it to another method.
---
Configuration
Edit `collector/config.yml` (Docker) or `collector/config.local.yml` (no Docker):
```yaml
targets:
  - name: web
    host: web
    services:
      - {name: http, port: 80, kind: http, path: /}
    allowed\\\_ports: \\\[80]        # ports that SHOULD be open; service ports are added automatically
    scan\\\_ports: "1-1024,3306,5432,8000-8100"
```
After editing `config.yml` rebuild the collector: `docker compose up -d --build collector`.
Alert rules are in `prometheus/alerts.yml`. The thresholds are 30 s down, 0.5 s slow, 15 s for an unexpected port.
Layout
```
collector/    NetWatch (collector.py, configs, Dockerfile)
tests/        unit tests
prometheus/   prometheus.yml, alerts.yml
blackbox/     blackbox.yml
grafana/      provisioned datasource + dashboard
lab/web/      nginx image with tc installed
tools/        fault.py
docker-compose.yml
```
Ethics and scope
Everything runs on your own computer inside an isolated Docker network. NetWatch only connects (a normal TCP handshake); it sends no exploit or intrusion traffic. Do not point it at university, home, or any third-party network.
