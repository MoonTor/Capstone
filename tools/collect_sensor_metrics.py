#This tool is used to collect metrics about the sensors duing testing. 

"""Collect sensor metrics continuously across Python agent restarts."""
import argparse
import csv
import math
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

import psutil
from process_monitor import ProcessMonitor, FixedProcessMonitor

#Queries the current queue depth of the sensor
#Inputs: db_path - Path to the local sqlite database
#Outputs: Returns the number of alerts queued
def get_queue_depth(db_path):
    uri = db_path.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=0.2)) as conn:
        return conn.execute("SELECT COUNT(*) FROM pending_alerts").fetchone()[0]

#Continuously collects sensor resource utilization, process status, and queue measurements
#Automatically discovers replacement processes now thanks to the process monitor tool
#Inputs:
#   sensor_id - Identifier of the monitored sensor.
#   agent_pid - Optional initial agent PID validation.
#   suricata_pid - Optional fixed Suricata process ID.
#   db_path - Path to the persistent queue database.
#   output_path - Destination CSV file.
#   interval - Requested sampling interval in seconds.
#   agent_dir - Expected agent working directory.
# Outputs: None. Creates a CSV containing timestamped
# sensor metrics until interrupted by the user.
# Unavailable queue measurements are recorded without
# terminating metric collection.
def collect_metrics(sensor_id, agent_pid, suricata_pid, db_path,
                    output_path, interval, agent_dir):
    agent = ProcessMonitor("agent", agent_dir, agent_pid)
    suricata = FixedProcessMonitor(suricata_pid)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "x", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow([
            "timestamp", "sensor_id", "system_cpu_percent",
            "system_memory_percent", "agent_cpu_percent", "agent_memory_mib",
            "agent_status", "suricata_cpu_percent", "suricata_memory_mib",
            "suricata_status", "queue_depth", "interval_seconds",
            "agent_pid", "agent_process_start_time", "suricata_pid",
            "suricata_process_start_time", "queue_status"
        ])
        file.flush()
        psutil.cpu_percent()
        agent.sample()  # prime CPU measurement if already running
        suricata.sample()
        previous_time = time.monotonic()
        print(f"Monitoring {sensor_id} in {agent_dir}\nSaving to {output_path}\nPress Ctrl+C to stop.", flush=True)
        previous_identity = None
        try:
            while True:
                time.sleep(interval)
                system_cpu = psutil.cpu_percent()
                system_memory = psutil.virtual_memory().percent
                a = agent.sample()
                s = suricata.sample()
                try:
                    queue_depth = get_queue_depth(db_path)
                    queue_status = "ok"
                except sqlite3.Error as error:
                    print(f"Queue measurement failed: {error}", flush=True)
                    queue_depth = None
                    queue_status = "unavailable"
                now = time.monotonic()
                timestamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
                writer.writerow([
                    timestamp, sensor_id, system_cpu, system_memory, a.cpu,
                    a.memory_mib, a.status, s.cpu, s.memory_mib, s.status,
                    queue_depth, round(now - previous_time, 3), a.pid,
                    a.start_time, s.pid, s.start_time, queue_status
                ])
                file.flush()
                previous_time = now
                identity = (a.status, a.pid, a.start_time)
                if identity != previous_identity:
                    print(f"Agent: {a.status}; PID: {a.pid}", flush=True)
                    previous_identity = identity
        except KeyboardInterrupt:
            print("\nMetrics collection stopped.")

# Provides the command-line interface for sensor
# metrics collection and validates its configuration.
# Inputs: None as function parameters. Accepts the
# sensor ID, optional process IDs, agent directory,
# database path, output path, and sampling interval
# through command-line arguments.
# Outputs: None. Starts collect_metrics() using the
# validated configuration.
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sensor-id", required=True)
    parser.add_argument("--agent-pid", type=int, help="Optional initial PID check; replacements are discovered automatically")
    parser.add_argument("--agent-dir", type=Path, default=Path.cwd(), help="Agent working directory (default: current directory)")
    parser.add_argument("--suricata-pid", type=int, help="Optional fixed PID; Suricata is not rediscovered")
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--interval", type=float, default=1)
    args = parser.parse_args()
    if not math.isfinite(args.interval) or args.interval <= 0:
        parser.error("Interval must be finite and greater than zero")
    if not args.agent_dir.is_dir():
        parser.error("Agent directory does not exist")
    collect_metrics(args.sensor_id, args.agent_pid, args.suricata_pid,
                    args.db, args.output, args.interval, args.agent_dir)


if __name__ == "__main__":
    main()
