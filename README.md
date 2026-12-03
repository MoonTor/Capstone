# Centralized Monitoring Architecture for Multiple Network Intrusion Detection Sensors

**Senior Computer Science Capstone Project**

## 1. Project Overview

This project implements a centralized monitoring architecture for multiple network intrusion detection sensors (NIDS). Suricata produces intrusion detection alerts on Linux sensors, Python agents extract and forward selected EVE JSON alert fields over authenticated HTTPS, and a central FastAPI server stores received alerts in SQLite and presents them through a web dashboard.

The project evaluates alert aggregation, forwarding latency, resource utilization, delivery completeness, and recovery from temporary server and agent disruptions. It does not evaluate intrusion detection accuracy or implement intrusion prevention.

## 2. System Architecture

> **Diagram note:** Sensor 1 doesn't feed into Sensor 2; they both report to the server independently of each other.

```
Sensor 1: Suricata -> EVE JSON -> Python agent -> SQLite queue --+
                                                               |
                                                        HTTPS REST
                                                               |
Sensor 2: Suricata -> EVE JSON -> Python agent -> SQLite queue --+
                                                               |
                                         FastAPI / Uvicorn server
                                                               |
                                               SQLite alert database
                                                               |
                                                   Web dashboard

```

Each agent assigns a UUID to an alert and stores it in a persistent queue together with the reader checkpoint in one transaction. A background sender attempts delivery and removes queued alerts after successful HTTP responses. The server uses the alert UUID as a primary key to prevent duplicate storage. Heartbeats communicate sensor availability independently of alert forwarding. The dashboard polls for updates every two seconds. The default heartbeat interval is 30 seconds; a sensor with a recorded heartbeat becomes offline after more than 90 seconds without another heartbeat.

## 3. Repository Structure

```
Capstone/
├── README.md                     # GitHub documentation
├── README.txt                    # Plain-text submission documentation
├── .gitignore                    # Excludes runtime files and sensitive configuration
├── sensor/
│   ├── agent.py                  # EVE reader, forwarding, and heartbeat logic
│   ├── alert_queue.py            # Persistent queue and reader checkpoint storage
│   └── config.example.json       # Sensor configuration template
├── server/
│   ├── server.py                 # API endpoints, authentication, dashboard routes
│   ├── database.py               # SQLite initialization, storage, and queries
│   ├── templates/
│   │   └── dashboard.html        # Dashboard layout and refresh logic
│   └── static/
│       └── dashboard.css         # Dashboard styling
├── experiments/
│   ├── capstone-test.rules       # Original experimental Suricata rules
│   └── capstone-test-v2.rules    # Expanded experimental Suricata rules
└── tools/
    ├── extract_alert_dataset.py      # Extracts and summarizes EVE alert templates
    ├── replay_alerts.py              # Generates controlled EVE alert workloads
    ├── process_monitor.py            # Shared restart-aware process monitoring
    ├── collect_sensor_metrics.py     # Sensor CPU, memory, and queue measurements
    ├── collect_server_metrics.py     # Server CPU, memory, and receipt measurements
    ├── record_event.py               # Records timestamped experimental milestones
    ├── control_disruption.py         # Controls server process outages
    ├── control_sensor_disruption.py  # Controls agent process outages
    ├── verify_delivery.py            # Checks expected versus stored alerts
    ├── analyze_latency.py            # Analyzes latency within a receipt-time window
    └── analyze_recovery.py           # Analyzes disruption recovery and queue samples

```

## 4. Requirements

* Linux hosts for the server and sensors; Ubuntu Server was used in the project.

* Python 3.10 or newer for the source language features (this project was created on Python 3.14.4).

* Git, OpenSSL, Python virtual environment support, and network connectivity between sensors and server.

* Suricata installed on each sensor, with rules installed and EVE JSON alert logging enabled.

* **Python packages:** `fastapi`, `uvicorn`, `jinja2`, `pydantic` (server); `requests` (sensor); `psutil` (measurement and controller tools). SQLite is included in Python's standard library.

* Read access to the sensor's EVE file and write access to the local application directory. Synchronized clocks are required for meaningful cross-host latency and recovery measurements.

The evaluation used a Raspberry Pi 5 (4 GB), a laptop with Ryzen 5 5625U and 8 GB RAM, and a desktop with an Intel Core i7-7700 and 16 GB RAM. The formal experiments used wired connectivity. These are the evaluated devices, not mandatory minimum hardware specifications. Any device that has sufficient RAM/storage and can run Ubuntu should be fine.

The recorded server package versions include FastAPI 0.142.3, Uvicorn 0.54.0, Jinja2 3.1.6, Pydantic 2.13.5, Requests 2.34.2, and Psutil 7.2.2. Suricata 8.0.3 was used.

## 5. Obtain the Source and Install Dependencies

The commands in this README assume a new deployment with the repository cloned into `~/Capstone` on each Linux host. The original experimental deployment used separate application directories; adjust paths when needed for your implementation. Windows can be used to edit the repository or view the dashboard, but the Linux-specific tools should run on Linux.

**On each host:**

```
sudo apt update
sudo apt install git python3 python3-venv openssl
cd ~
git clone https://github.com/MoonTor/Capstone.git
cd ~/Capstone
python3 -m venv .venv
source .venv/bin/activate

```

**On the central server**, install the application and monitoring dependencies:

```
python -m pip install fastapi uvicorn jinja2 pydantic psutil

```

**On each sensor**, install the agent and monitoring dependencies:

```
python -m pip install requests psutil
sudo apt install suricata
sudo suricata-update

```

> *Note:* These installation commands will install the latest version by default.

## 6. Central Server Setup

### 6.1 Authentication Tokens

The server is configured for two sensor identifiers: `sensor1-pi` and `sensor2-laptop`. It reads three separate token files from `~/nids-secrets` at startup. Both sensor token files must exist even if only one sensor is connected.

On the server, generate **NEW** credentials for a fresh deployment. Do not overwrite credentials from an existing installation:

```
mkdir -m 700 ~/nids-secrets
umask 077
openssl rand -hex 32 > ~/nids-secrets/sensor1.token
openssl rand -hex 32 > ~/nids-secrets/sensor2.token
openssl rand -hex 32 > ~/nids-secrets/monitor.token

```

Securely copy `sensor1.token` only to the Pi (or first sensor), and `sensor2.token` only to the laptop (or second sensor), into each sensor user's private `~/nids-secrets` directory. Keep `monitor.token` on the server and provide it only to authorized dashboard users. The sensor token contents must match the server's corresponding file.

Additional sensor IDs require a corresponding entry in the `SENSOR_TOKENS` mapping in `server/server.py`. The supplied implementation is configured for the two evaluated sensors.

### 6.2 TLS Certificate Setup

HTTPS requires a server certificate and private key. The sensors must trust the certificate authority (CA) that signs the server certificate. The following is an example of creating a private CA and a server certificate for a **NEW** local laboratory installation; it is not a copy of the original experiment's credentials or certificate-generation commands.

On the server, replace the example address below with the server's reachable IPv4 address. The certificate subject alternative name (SAN) must match the address used in the sensor configuration and browser. Use a new TLS directory and do not overwrite an existing deployment's keys or errors may occur:

```
cd ~/Capstone/server
mkdir -m 700 tls
umask 077
SERVER_IP=192.168.1.100

openssl req -x509 -newkey rsa:3072 -nodes -days 365 \
  -keyout tls/ca.key -out tls/ca.crt \
  -subj '/CN=Capstone Local CA' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign'

openssl req -new -newkey rsa:2048 -nodes \
  -keyout tls/server.key -out tls/server.csr \
  -subj "/CN=$SERVER_IP"

cat > tls/server.ext <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:$SERVER_IP
EOF

openssl x509 -req -in tls/server.csr \
  -CA tls/ca.crt -CAkey tls/ca.key -CAcreateserial \
  -out tls/server.crt -days 365 -sha256 -extfile tls/server.ext

openssl verify -CAfile tls/ca.crt tls/server.crt

```

Securely copy **ONLY** `tls/ca.crt` to each sensor (for example, `~/nids-certs/ca.crt`) and to an authorized monitoring computer. Never distribute `ca.key` or `server.key`. Keep TLS verification enabled.

### 6.3 Initialize and Start the Server

On the server:

```
cd ~/Capstone/server
source ../.venv/bin/activate
python database.py
python -m uvicorn server:app --host 0.0.0.0 --port 8443 \
  --ssl-keyfile tls/server.key --ssl-certfile tls/server.crt \
  --workers 1

```

The database initialization creates `server/data/alerts.db` and the required tables if they do not exist. It does not clear existing alerts. Run one server process. If a firewall is enabled, allow TCP port 8443 only from the authorized sensors and monitoring clients. Do not expose the development service directly to the public internet.

If you want to verify whether the server is running, in another server terminal (using the actual certificate IP):

```
cd ~/Capstone/server
curl --cacert tls/ca.crt https://192.168.1.100:8443/

```

**Expected response:** `{"status":"NIDS server running"}`

## 7. Sensor Setup and Execution

### 7.1 Suricata Configuration

On each sensor, verify the actual capture interface (`ip link`), configure Suricata's capture interface and EVE alert output in `/etc/suricata/suricata.yaml`, and validate the configuration:

```
sudo suricata -T -c /etc/suricata/suricata.yaml
sudo systemctl restart suricata
sudo systemctl status suricata

```

Confirm that `/var/log/suricata/eve.json` exists and that the normal agent user can read it. Configure appropriate log permissions through the local administrator. Do not make logs world-readable or run the Python agent as root merely to bypass permissions. Capture visibility depends on the network interface and switch configuration.

### 7.2 Agent Configuration

On each sensor:

```
cd ~/Capstone/sensor
cp config.example.json config.json

```

Edit `config.json`. The following is an example for the first sensor; replace `USER` and the example IP with actual values:

```
{
  "sensor_id": "sensor1-pi",
  "eve_file": "/var/log/suricata/eve.json",
  "server_base_url": "https://192.168.1.100:8443",
  "ca_cert": "/home/USER/nids-certs/ca.crt",
  "token_path": "/home/USER/nids-secrets/sensor1.token",
  "heartbeat_interval": 30,
  "retry_interval": 5,
  "max_retry_batch": 20,
  "checkpoint_interval": 5
}

```

For the second sensor, use `sensor2-laptop` and its `sensor2.token` file. Use the actual absolute EVE and CA certificate paths. Keep `config.json` private and do not commit it. The `max_retry_batch` setting limits how many pending alerts are retrieved per batch, not the maximum capacity of the persistent queue.

### 7.3 Start the Agent

On each sensor:

```
cd ~/Capstone/sensor
source ../.venv/bin/activate
python agent.py

```

The agent initializes `sensor/alert_queue.db` automatically. Expected startup output includes a successful heartbeat acknowledgment and the message `"Watching for new Suricata events..."`. A new reader starts at the end of the existing EVE file; it does not forward the entire historical log. When a valid checkpoint exists, the agent resumes from that saved byte offset. Keep the queue database and EVE file intact when testing restart recovery.

## 8. Monitoring and Basic Verification

On an authorized monitoring computer, visit `https://192.168.1.100:8443/dashboard` using the actual server address. Trust the project's CA certificate through an appropriate browser or OS trust mechanism for this controlled environment. Verify the certificate rather than ignoring browser security warnings.

* **Username:** `monitor`

* **Password:** the contents of the server's `monitor.token` file

The dashboard displays total alerts, available sensors, severity-1 alerts, sensor heartbeat status, and the ten most recent stored alerts. You can verify that both configured sensors appear online after successful heartbeats and that newly generated Suricata alerts reach the database and dashboard. Stop an agent with `Ctrl+C` to observe its status becoming offline after the heartbeat threshold; restart it to restore operation. A lack of alerts by itself does not establish a failed sensor, because alert generation depends on observed traffic and active Suricata rules.

### API Endpoints

* `GET /`: basic server readiness response (no application token required).

* `POST /alerts`: accepts alert payloads with the corresponding sensor Bearer token.

* `POST /heartbeat`: accepts sensor heartbeat with its sensor Bearer token.

* `GET /sensors/{sensor_id}/status`: requires the monitoring Bearer token.

* `GET /dashboard` and `GET /dashboard/data`: require HTTP Basic monitoring credentials.

## 9. Experimental Tools

The tools are optional for normal system operation. Run them on the relevant Linux host with its virtual environment activated. For all commands below, the working directory is the repository root (`~/Capstone`). Use a fresh output file or directory for each run. Do not overwrite earlier evidence.

### 9.1 Metric Collection

To start the **server metric collector** on the server, in a separate terminal while the server is running:

```
cd ~/Capstone
source .venv/bin/activate
mkdir -p ~/nids-results/demo
python tools/collect_server_metrics.py --server-dir "$PWD/server" \
  --db server/data/alerts.db --output ~/nids-results/demo/server.csv \
  --interval 1

```

To start the **sensor metric collector** on the first sensor, in a separate terminal while the agent is running:

```
cd ~/Capstone
source .venv/bin/activate
mkdir -p ~/nids-results/demo
python tools/collect_sensor_metrics.py --sensor-id sensor1-pi \
  --agent-dir "$PWD/sensor" --db sensor/alert_queue.db \
  --output ~/nids-results/demo/sensor1.csv --interval 1

```

Use `sensor2-laptop` and a distinct output filename on the second sensor. Stop collectors using `Ctrl+C`. Missing measurements are distinct from zero values. Inspect the process and database/queue status columns. The optional Suricata PID is fixed, while agent and server processes can be rediscovered after restarts.

### 9.2 Controlled Alert Replay and Delivery Verification

Formal experiments used genuine Suricata alert templates obtained from offline processing of a benign packet capture. Controlled replay writes alert records to a separate experimental EVE file at a requested rate, without generating network packets or measuring detection performance.

To prepare a template dataset from an authorized EVE log, on a sensor:

```
python tools/extract_alert_dataset.py \
  --input /var/log/suricata/eve.json \
  --output ~/nids-results/demo/templates.jsonl

```

For an isolated demonstration, first drain the existing queue, stop the agent, and preserve its normal configuration and database. Create a new empty EVE file in a fresh run directory. Change only the `eve_file` setting in the private sensor configuration to its absolute path. Start the agent and confirm reader initialization **BEFORE** replay. Do not rotate, truncate, or replace the experimental EVE file during the run. Stop Suricata for controlled replay if it is not needed; do not replay into the live Suricata log.

Example on `sensor1-pi`, with a fresh demo replay directory:

```
mkdir ~/nids-results/demo/replay
touch ~/nids-results/demo/replay/eve.jsonl

```

After configuring and starting the agent on that empty file, in a separate sensor terminal at the repository root:

```
python tools/replay_alerts.py \
  --dataset ~/nids-results/demo/templates.jsonl \
  --output ~/nids-results/demo/replay/eve.jsonl \
  --manifest ~/nids-results/demo/replay/manifest.csv \
  --run-id DEMO01 --sensor-id sensor1-pi --rate 5 --count 200

```

Use a unique run ID for each attempt. Once delivery has completed, securely copy the replay EVE file and manifest to a server-side run directory (for example `~/nids-results/demo/replay`). Run on the server from the repository root:

```
python tools/verify_delivery.py --db server/data/alerts.db \
  --run-id DEMO01 --manifest ~/nids-results/demo/replay/manifest.csv \
  --eve ~/nids-results/demo/replay/eve.jsonl --expected-total 200 \
  --output ~/nids-results/demo/verification

```

The verifier produces `delivery_details.csv` and `delivery_summary.json`. For multiple sensors, pass one manifest and corresponding EVE file per sensor in matching order and use the combined expected total. Wait for the queue to drain before restoring the normal configuration and restarting normal Suricata monitoring.

### 9.3 Disruption and Recovery Analysis

* `control_disruption.py` launches and interrupts an owned Uvicorn process using `SIGTERM` or `SIGKILL`; it records confirmed termination, restart initiation, and certificate-verified readiness. Stop any manually launched server first. Supply the actual server IP and port, and use a new output directory.

* `control_sensor_disruption.py` launches and interrupts an owned sensor agent using `SIGKILL` while the central server remains available. It requires an empty experimental EVE file, an initialized empty queue database, and matching sensor configuration before initial launch.

* `record_event.py` records experimental milestones on one Linux reference host and boot.

* `analyze_recovery.py` combines event logs, manifests, paired EVE files, database receipts, and optional sensor metrics to calculate recovery statistics within the observation window.

* `analyze_latency.py` calculates latency from EVE timestamps to database receipt timestamps within a specified receipt-time window. It does not independently filter by run ID.

For easier use and live configuration, each script supports `--help` for its command-line arguments. For example:

```
python tools/control_disruption.py --help
python tools/control_sensor_disruption.py --help
python tools/analyze_recovery.py --help
python tools/analyze_latency.py --help
python tools/record_event.py --help

```

Run interruptions only on dedicated authorized experimental systems. The controllers launch their own application processes and should not be used to interrupt unrelated services. Use synchronized clocks and record event/receipt hosts for cross-host analysis. The original formal tests used 40-second generated workloads, a planned stop request at 10 seconds, a 20-second confirmed outage, and a 60-second post-restart observation for disruption runs; explicitly configure these values rather than assuming all controller defaults match.

## 10. Limitations and Security Considerations

* The system forwards Suricata alerts, not every network packet. Its visibility depends on sensor capture configuration and network topology.

* Persistent queues require available storage. Sustained overload can increase queue depth and forwarding latency. No hard queue capacity limit is implemented.

* Restart recovery depends on retained queue data and valid EVE checkpoints. Continuous log rotation handling, complete disk failure, and whole-host power-loss tolerance were not established by the formal experiments.

* Heartbeat status measures recent communication, not full intrusion detection coverage or proof that all alerts were forwarded.

* Forwarding latency includes agent processing, queue waiting, transmission, and server receipt timing. It is not packet-to-detection latency.

* This is a research prototype for a controlled environment. Restrict access to the server and use trusted TLS certificates and separate authentication tokens.

* Never publish private keys, token files, real sensor configuration, runtime databases, or logs containing sensitive network information. Keep secrets outside the repository. Use `.gitignore` to protect private info.

For the experimental results, design rationale, and evaluation methodology, refer to the accompanying capstone thesis and supplementary materials.