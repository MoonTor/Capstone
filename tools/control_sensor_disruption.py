#This tool was designed to help control sensor disrupts for the final testing
#Very similar to the server controller disruptor
"""Automate an abrupt agent-only interruption (B02) on one Linux sensor.
The central server must remain available. Run as the agent's normal user.
Owns only children launched by this controller; never signals external PIDs.
"""
import argparse
import json
import math
import os
from pathlib import Path
import re
import signal
import socket
import sqlite3
import subprocess
import sys
import time
from contextlib import closing

from process_monitor import ProcessMonitor
from record_event import stamp

# Appends an experimental record to a JSONL log file
# and synchronizes the written data with storage.
# Inputs:
#   path - Path to the destination log file.
#   row - JSON-serializable record to append.
# Outputs: None. Writes one JSON record to the log.
def append(path, row):
    with path.open('a', encoding='utf-8') as f:
        f.write(json.dumps(row) + '\n')
        f.flush()
        os.fsync(f.fileno())


class Controller:
    # Initializes the sensor disruption controller and
    # loads the sensor's local configuration.
    # Validates the sensor identity and EVE file path
    # and prepares the process monitor and log locations.
    # Inputs:
    #   self - Current Controller instance.
    #   a - Parsed command-line experimental settings
    # Outputs: None.
    def __init__(self, a):
        self.a = a
        self.root = a.agent_dir.resolve()
        self.out = a.output.resolve()
        self.monitor = ProcessMonitor('agent', self.root)
        self.config = json.loads((self.root/'config.json').read_text())
        if self.config['sensor_id'] != a.sensor_id:
            raise ValueError('Configured sensor ID does not match --sensor-id')
        self.eve = Path(self.config['eve_file'])
        if not self.eve.is_absolute() or not self.eve.is_file():
            raise ValueError('Configured EVE path must be an existing absolute file')
        self.db = self.root/'alert_queue.db'
        self.identity = dict(run_id=a.run_id, host=socket.gethostname(),
                             boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip())
        self.child = None
        self.started = False
        self.generation = 0

    # Records a timestamped sensor disruption milestone
    # Inputs: self
    #   event - Type of experimental milestone.
    #   note - Description of the observed event.
    #   when - Optional previously captured timestamps.
    #   extra - Additional event-specific information.
    # Outputs: Returns the recorded event dictionary
    def event(self, event, note, when=None, **extra):
        row = dict(**self.identity, event=event, **(when or stamp()), note=note, probe=None, **extra)
        append(self.out/'events.jsonl', row)
        print(f"{row['timestamp']} {event}: {note}", flush=True)
        return row

    # Verifies that no matching sensor agent is running
    # Prevents the controller from launching an additional agent
    #Inputs: seldf
    #Outputs: None if no agent is found
    def ensure_absent(self):
        _, status = self.monitor.discover()
        if status != 'stopped':
            raise RuntimeError(f'Existing agent or uncertain discovery ({status}); stop it manually first')

    #Used to get a snapshot of the reader checpoint and persistant queue
    # Validates the saved checkpoint against the current file size 
    #Inputs: self
    #Outputs: Returns a dictionary containing timestamps, alert count
    #    checkpoint offset, validity, and eve file size
    def snapshot(self):
        with closing(sqlite3.connect(self.db.as_uri()+'?mode=ro', uri=True, timeout=.2)) as conn:
            conn.execute('BEGIN')
            count = conn.execute('SELECT COUNT(*) FROM pending_alerts').fetchone()[0]
            state = conn.execute('SELECT device,inode,offset FROM reader_state WHERE source_path=?', (str(self.eve),)).fetchone()
        info = self.eve.stat()
        valid = state is not None and state[:2] == (info.st_dev, info.st_ino) and 0 <= state[2] <= info.st_size
        return dict(**stamp(), pending=count, checkpoint_offset=state[2] if state else None,
                    checkpoint_valid=valid, eve_size=info.st_size)

    #Launches a controller owned sensor agent
    #Creates a separate log for each process
    #Inputs: self
    #Outputs None
    def launch(self):
        self.ensure_absent()
        self.generation += 1
        self.agent_log = self.out/f'agent_{self.generation}.log'
        with self.agent_log.open('xb') as f:
            self.child = subprocess.Popen([sys.executable, 'agent.py'], cwd=self.root,
                                          env=dict(os.environ, PYTHONUNBUFFERED='1'),
                                          stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT,
                                          start_new_session=True)
        print(f'Started owned agent PID {self.child.pid}', flush=True)

    #Verifies that the agent is still running
    def alive(self):
        if self.child is None or self.child.poll() is not None:
            raise RuntimeError('Owned agent exited unexpectedly; inspect its log')

    #Waits until the specified deadline, can also verify expected state
    #INputs: self
    #   deadline - Monotonic time at which waiting ends.
    #   alive - Whether to verify continued agent operation.
    #   absent - Whether to verify that the agent remains stopped.
    # Outputs: None. Completes when the deadline is reached.
    # Raises an exception if a requested state check fails.
    def hold(self, deadline, alive=False, absent=False):
        while time.monotonic() < deadline:
            if alive: self.alive()
            if absent: self.ensure_absent()
            time.sleep(min(.1, max(0, deadline-time.monotonic())))
        if alive: self.alive()
        if absent: self.ensure_absent()

    # Monitors the current agent's output log for evidence
    # of a successful heartbeat and EVE reader initialization.
    #Also validates reader checkpoint and readiness
    #Inputs: self
    #   phase - Experimental phase being monitored.
    #   deadline - Monotonic readiness verification deadline.
    # Outputs: Returns a tuple containing the readiness timstamps and checkpoint snapshot
    def wait_ready(self, phase, deadline):
        # New log per child; never accept a previous process's acknowledgement.
        heartbeat = reader = False
        with self.agent_log.open('rb') as f:
            while time.monotonic() < deadline:
                self.alive()
                while time.monotonic() < deadline:
                    offset = f.tell()
                    line = f.readline()
                    if not line.endswith(b'\n'):
                        f.seek(offset)
                        break
                    line = line.strip()
                    if re.fullmatch(rb'Heartbeat acknowledged: HTTP 2\d\d', line): heartbeat = True
                    if line == b'Watching for new Suricata events...': reader = True
                if heartbeat and reader:
                    try: state = self.snapshot()
                    except sqlite3.Error: state = None
                    if state and state['checkpoint_valid']:
                        candidate, status = self.monitor.discover()
                        if status != 'running' or candidate.pid != self.child.pid:
                            raise RuntimeError('Cannot attribute readiness to the owned agent')
                        self.alive()
                        when = stamp()
                        if when['monotonic_ns']/1e9 <= deadline:
                            return when, state
                time.sleep(min(self.a.poll_interval, max(0, deadline-time.monotonic())))
        raise TimeoutError(f'{phase}: fresh heartbeat and reader readiness not observed')

    #Main controller for the disruption event
    #1. Validates initial queue and EVE file
    #2. Launches the agent and verifies readiness
    #3. Waits until scheduled disruption
    #4. Terminates agent with SIGKILL
    #5. Confirm termination and record checkpoint snapshot
    #6. Maintin the outage period
    #7. Verify checkpoint validity before restart
    #8. Launch the replacement agent and verify
    #9. COmplete the observation perios and record the result
    #Input: self
    #Output Returns 0 if successful or 2 if aborted. 
    #Records in log files
    def run(self):
        self.ensure_absent()
        state = self.snapshot()
        if state['pending'] != 0 or state['eve_size'] != 0:
            raise ValueError('B02 requires a fresh empty EVE file and empty queue before initial launch')
        self.out.mkdir(parents=True, exist_ok=False)
        try:
            self.launch()
            _, initial = self.wait_ready('initial', time.monotonic()+self.a.ready_timeout)
            if initial['checkpoint_offset'] != 0 or initial['eve_size'] != 0:
                raise RuntimeError('Initial reader must be initialized before replay begins')
            if self.a.start_epoch is not None and self.a.start_epoch <= time.time():
                raise ValueError('Scheduled workload start passed during setup')
            self.event('experiment_started', 'Fresh authenticated heartbeat and reader initialized',
                       initial_pid=self.child.pid, sensor_id=self.a.sensor_id, shutdown_mode='sigkill',
                       scheduled_workload_epoch=self.a.start_epoch, planned_before_seconds=self.a.before,
                       planned_outage_seconds=self.a.outage, planned_observation_seconds=self.a.observe)
            self.started = True
            start = time.monotonic() + (self.a.start_epoch-time.time() if self.a.start_epoch is not None else 0)
            self.hold(start+self.a.before, alive=True)
            self.event('note','SIGKILL requested for owned agent',action='stop_requested',pid=self.child.pid)
            old = self.child.pid
            self.child.kill()
            code = self.child.wait(timeout=self.a.stop_timeout)
            if code != -signal.SIGKILL:
                raise RuntimeError(f'Unexpected agent exit code {code}')
            self.ensure_absent()
            down = self.event('disruption_started','Owned agent terminated; no matching agent remains',old_pid=old,exit_code=code)
            append(self.out/'checkpoint_observations.jsonl',dict(phase='down',**self.snapshot()))
            self.hold(down['monotonic_ns']/1e9+self.a.outage, absent=True)
            before = self.snapshot()
            append(self.out/'checkpoint_observations.jsonl',dict(phase='before_restart',**before))
            if not before['checkpoint_valid']:
                raise RuntimeError('Checkpoint identity invalid before restart')
            restart = self.event('restart_initiated','Launching replacement agent')
            self.launch()
            cutoff = restart['monotonic_ns']/1e9+self.a.observe
            when, state = self.wait_ready('restart',min(cutoff,time.monotonic()+self.a.ready_timeout))
            self.event('service_ready','Fresh agent heartbeat acknowledged and EVE reader initialized',when=when,
                       pid=self.child.pid, readiness_evidence='agent_stdout_and_checkpoint',checkpoint=state)
            self.hold(cutoff, alive=True)
            self.event('experiment_finished','Fixed post-restart observation ended; backlog not asserted')
            append(self.out/'controller_status.jsonl',dict(status='completed',active_pid=self.child.pid,**stamp()))
            print(f'Controller complete; agent remains running as PID {self.child.pid}.',flush=True)
            return 0
        except (Exception, KeyboardInterrupt) as exc:
            print(f'Controller aborted: {exc}',file=sys.stderr,flush=True)
            if self.started:
                self.event('note',f'Controller aborted: {type(exc).__name__}: {exc}',action='aborted')
            # Only restore when a child we own has actually exited. Never signal an unrelated process.
            if self.child is not None and self.child.poll() is not None:
                try:
                    self.launch()
                    self.wait_ready('abort_restore',time.monotonic()+self.a.ready_timeout)
                except (Exception,KeyboardInterrupt) as err:
                    print(f'Automatic restoration failed: {err}',file=sys.stderr)
            pid = self.child.pid if self.child is not None and self.child.poll() is None else None
            append(self.out/'controller_status.jsonl',dict(status='aborted',active_pid=pid,error=str(exc),**stamp()))
            print(f'Run incomplete; verify agent manually. Active owned PID: {pid}',file=sys.stderr)
            return 2

#Provides command line interface and support --help
#Validates setting before run.
#INputs: None as function parameters. Accepts
# run ID, sensor ID, agent directory, output directory,
# and experimental timing settings through arguments
# Outputs: Returns the controller's experiment exit code.
def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run-id',required=True)
    p.add_argument('--sensor-id',required=True)
    p.add_argument('--agent-dir',type=Path,default=Path.cwd())
    p.add_argument('--output',type=Path,required=True,help='New directory only')
    p.add_argument('--start-epoch',type=float)
    p.add_argument('--before',type=float,default=10)
    p.add_argument('--outage',type=float,default=20)
    p.add_argument('--observe',type=float,default=60)
    p.add_argument('--poll-interval',type=float,default=.1)
    p.add_argument('--ready-timeout',type=float,default=40)
    p.add_argument('--stop-timeout',type=float,default=5)
    a = p.parse_args()
    if not all(re.fullmatch(r'[A-Za-z0-9_-]+',x) for x in (a.run_id,a.sensor_id)): p.error('Invalid ID')
    if any(not math.isfinite(v) or v<=0 for v in (a.before,a.outage,a.observe,a.poll_interval,a.ready_timeout,a.stop_timeout)): p.error('Durations must be finite and positive')
    if a.start_epoch is not None and (not math.isfinite(a.start_epoch) or a.start_epoch<=time.time()): p.error('Start epoch must be in the future')
    # Converts a termination signal into KeyboardInterrupt
    def interrupt(signum,frame): raise KeyboardInterrupt(f'Signal {signum}')
    signal.signal(signal.SIGTERM,interrupt)
    try: return Controller(a).run()
    except (OSError,ValueError,RuntimeError,KeyError,sqlite3.Error) as exc: p.exit(2,f'Controller preflight failed: {exc}\n')


if __name__=='__main__': raise SystemExit(main())
