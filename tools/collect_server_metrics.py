#This tool was created to continually collect metrics on the server during experiments

"""Collect server metrics continuously across Uvicorn process restarts."""
import argparse
import csv
import math
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

import psutil
from process_monitor import ProcessMonitor

#Queries the database to retrieve the total number of alerts
#Uses read-only to avoid modifying entries
# Inputs:
#   db_path - Path to the central SQLite database.
# Outputs: Returns the total number of records
# stored in the alerts table.
def get_alert_count(db_path):
    uri = db_path.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=0.2)) as conn:
        return conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]


class AlertCounter:
    """Use the interval between successful DB reads for throughput."""
    # Initializes the alert counter used to measure
    # changes in the central database's alert count.
    # Inputs:
    #   self - Current AlertCounter instance
    #   db_path - Path to the central SQLite database
    # Outputs: None. Initializes the previous count,
    # measurement timestamp, and gap tracking attributes.
    def __init__(self, db_path):
        self.db_path = db_path
        self.previous_count = None
        self.previous_time = None
        self.gap = False
        


    # Samples the central database alert count and calculates
    #the number of newly stored alerts and their receipt rate.
    # Uses the elapsed time between successful measurements
    # to account for  temporary database unavailability.
    # Resets the baseline if the database count decreases.
    #Inputs - self
    # Outputs: Returns a tuple containing the total alert
    # count, count increase, alerts per second, elapsed
    # database measurement interval, and measurement status.
    # Returns unavailable values when a database query fails.

    def sample(self):
        try:
            count = get_alert_count(self.db_path)
        except sqlite3.Error as error:
            print(f"Database measurement failed: {error}", flush=True)
            self.gap = True
            return None, None, None, None, "unavailable"
        now = time.monotonic()
        delta = elapsed = rate = None
        status = "baseline"
        if self.previous_count is not None:
            elapsed = now - self.previous_time
            if count < self.previous_count:
                status = "count_decreased"
                print("Warning: database count decreased; resetting throughput baseline.", flush=True)
            else:
                delta = count - self.previous_count
                rate = delta / elapsed if elapsed > 0 else None
                status = "ok_after_gap" if self.gap else "ok"
        self.previous_count = count
        self.previous_time = now
        self.gap = False
        return count, delta, rate, elapsed, status

#Continuosusly collect central server metrics
#Automatically detects new Uvicorn process thanks to Process monitor tool
# Inputs
# Inputs:
#   pid - Optional initial server PID validation.
#   db_path - Path to the central SQLite database.
#   output_path - Destination CSV file.
#   interval - Requested sampling interval in seconds.
#   server_dir - Expected Uvicorn working directory.
# Outputs: None. Creates a CSV containing timestamped
# server resource and alert receipt measurements until
# interrupted by the user.
def collect_metrics(pid, db_path, output_path, interval, server_dir):
    monitor = ProcessMonitor("server", server_dir, pid)
    counter = AlertCounter(db_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "x", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow([
            "timestamp", "system_cpu_percent", "system_memory_percent",
            "server_cpu_percent", "server_memory_mib", "total_alerts",
            "new_alerts", "interval_seconds", "alerts_per_second",
            "server_pid", "server_status", "server_process_start_time",
            "database_status", "database_interval_seconds"
        ])
        file.flush()
        psutil.cpu_percent()
        monitor.sample()  # prime CPU measurement for an already-running process
        counter.sample()  # establish database baseline (if available)
        previous_time = time.monotonic()
        print(f"Monitoring server in {server_dir}\nSaving to {output_path}\nPress Ctrl+C to stop.", flush=True)
        previous_identity = None
        try:
            while True:
                time.sleep(interval)
                system_cpu = psutil.cpu_percent()
                system_memory = psutil.virtual_memory().percent
                process = monitor.sample()
                count, delta, rate, db_elapsed, db_status = counter.sample()
                now = time.monotonic()
                timestamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
                writer.writerow([
                    timestamp, system_cpu, system_memory, process.cpu,
                    process.memory_mib, count, delta, round(now - previous_time, 3),
                    None if rate is None else round(rate, 3), process.pid,
                    process.status, process.start_time, db_status,
                    None if db_elapsed is None else round(db_elapsed, 3)
                ])
                file.flush()
                previous_time = now
                identity = (process.status, process.pid, process.start_time)
                if identity != previous_identity:
                    print(f"Server: {process.status}; PID: {process.pid}", flush=True)
                    previous_identity = identity
        except KeyboardInterrupt:
            print("\nMetrics collection stopped.")

#Provides command line interface for the metric collector
#Inputs: None
#Outputs: None
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", type=int, help="Optional initial PID check; replacements are discovered automatically")
    parser.add_argument("--server-dir", type=Path, default=Path.cwd(), help="Uvicorn working directory (default: current directory)")
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--interval", type=float, default=1)
    args = parser.parse_args()
    if not math.isfinite(args.interval) or args.interval <= 0:
        parser.error("Interval must be finite and greater than zero")
    if not args.server_dir.is_dir():
        parser.error("Server directory does not exist")
    collect_metrics(args.pid, args.db, args.output, args.interval, args.server_dir)


if __name__ == "__main__":
    main()
