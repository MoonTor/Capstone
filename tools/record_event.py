#This tool was originally created to record experiemental milestones or "events"
"""Record observed experimental milestones on one Linux reference host."""
import argparse
import fcntl
import json
import os
import re
import socket
import ssl
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

#Labels for different experiment events
EVENTS = ('experiment_started', 'disruption_started', 'restart_initiated',
          'service_ready', 'backlog_cleared', 'experiment_finished', 'note')

# Generates timestamps for experimental event logging.
# Outputs: Returns a dictionary containing the current UTC timestamp and monotonic time in ns
def stamp():
    return dict(timestamp=datetime.now(timezone.utc).isoformat(timespec='microseconds'),
                monotonic_ns=time.monotonic_ns())

# Records a timestamped experimental milestone in
# a JSONL event log after validating the event sequence.
#has an optional HTTPS readiness verification.
# Inputs: None as function parameters.
# Accepts the log path, run ID, event type, note, and optional probe settings
#Through the command-line arguements
# Outputs: Returns 0 when the event is successfully recorded
# Exits with status 2 if validation or recording fails.
def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--log', type=Path, required=True)
    p.add_argument('--run-id', required=True)
    p.add_argument('--event', choices=EVENTS, required=True)
    p.add_argument('--note', required=True, help='Observed action or evidence; never include secrets')
    p.add_argument('--probe-url', help='Optional HTTPS root endpoint readiness check')
    p.add_argument('--ca-cert', type=Path)
    p.add_argument('--timeout', type=float, default=5)
    a = p.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9_-]+', a.run_id) or not a.note.strip():
        p.error('Invalid run ID or empty note')
    if bool(a.probe_url) != bool(a.ca_cert) or (a.probe_url and a.event != 'service_ready'):
        p.error('Use --probe-url and --ca-cert together, only for service_ready')
    if a.timeout <= 0:
        p.error('Timeout must be positive')
    probe = None
    try:
        if a.probe_url:
            if not a.probe_url.startswith('https://'):
                raise ValueError('Readiness probe requires HTTPS')
            context = ssl.create_default_context(cafile=str(a.ca_cert))
            # Do not use environment proxies for local service checks.
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                                urllib.request.HTTPSHandler(context=context))
            begin = stamp()
            with opener.open(a.probe_url, timeout=a.timeout) as response:
                body = json.loads(response.read(65536))
                if response.geturl() != a.probe_url or response.status != 200 or body.get('status') != 'NIDS server running':
                    raise ValueError('Unexpected readiness response')
            probe = dict(url=a.probe_url, started=begin, http_status=200)
        entry = dict(run_id=a.run_id, event=a.event, host=socket.gethostname(),
                     boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                     **stamp(), note=a.note, probe=probe)
        a.log.parent.mkdir(parents=True, exist_ok=True)
        mode = 'x' if a.event == 'experiment_started' else 'r+'
        with a.log.open(mode, encoding='utf-8') as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            previous = [json.loads(line) for line in f if line.strip()] if mode == 'r+' else []
            if previous:
                if any(row[k] != entry[k] for row in previous for k in ('run_id','host','boot_id')):
                    raise ValueError('Use one run, reference host and boot per event log')
                if previous[-1]['event'] == 'experiment_finished':
                    raise ValueError('Run already finished')
                if entry['monotonic_ns'] <= previous[-1]['monotonic_ns']:
                    raise ValueError('Non-increasing event time; retry')
                seen = {row['event'] for row in previous}
                if a.event != 'note' and a.event in seen:
                    raise ValueError('Milestone already recorded')
                prerequisites = {'disruption_started':'experiment_started', 'restart_initiated':'disruption_started',
                                 'service_ready':'restart_initiated', 'backlog_cleared':'service_ready',
                                 'experiment_finished':'disruption_started'}
                if a.event in prerequisites and prerequisites[a.event] not in seen:
                    raise ValueError('Required preceding milestone missing')
            elif a.event != 'experiment_started':
                raise ValueError('Start a new event log with experiment_started')
            f.seek(0, os.SEEK_END)
            f.write(json.dumps(entry) + '\n')
            f.flush()
            os.fsync(f.fileno())
        print(f"{entry['timestamp']}  {a.event}  {a.note}")
        return 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        p.exit(2, f'Event not recorded: {exc}\n')


if __name__ == '__main__':
    raise SystemExit(main())
