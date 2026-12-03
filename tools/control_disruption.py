#This is the server controller tool that is used to control a simulated server
    #outage with multiple arguments for configuration. 


"""Automate a single central-server process outage in the experiments.
Run as the normal server user, with the existing manually started server stopped.
The controller owns its Uvicorn children; it never signals an external PID.
"""
import argparse
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import signal
import socket
import ssl
import subprocess
import sys
import time
import urllib.request

import psutil
from process_monitor import ProcessMonitor
from record_event import stamp

#Overrides the default HTTP redirect behavior so probes dont follow redirects
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

# Appends an experimental record to a JSONL file
# and synchronizes the written data with storage.
# Inputs:path - Path to the destination log file.
#   row - JSON-serializable record to append.
# Outputs: None. Writes one JSON record to the log.
def append(path, row):
    with path.open('a', encoding='utf-8') as f:
        f.write(json.dumps(row) + '\n')
        f.flush()
        os.fsync(f.fileno())

#Contains the main logic for handling server disruptions
class Controller:
    # Initializes the server disruption controller and
    # prepares the experimental configuration, log paths,
    # HTTPS readiness probes, and Uvicorn launch command.
    # Inputs:
    #   self - Current Controller instance.
    #   args - Parsed command-line experimental settings.
    # Outputs: None. 
    def __init__(self, args):
        self.a = args
        self.root = args.server_dir.resolve()
        self.out = args.output.resolve()
        self.child = None
        self.log = self.out / 'events.jsonl'
        self.probes = self.out / 'readiness_probes.jsonl'
        self.started = False
        self.identity = dict(run_id=args.run_id, host=socket.gethostname(),
                             boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip())
        self.url = f'https://{args.server_ip}:{args.port}/'
        context = ssl.create_default_context(cafile=str(self.root / 'tls/ca.crt'))
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                         NoRedirect(), urllib.request.HTTPSHandler(context=context))
        self.monitor = ProcessMonitor('server', self.root)
        self.command = [sys.executable, '-m', 'uvicorn', 'server:app', '--host', '0.0.0.0',
                        '--port', str(args.port), '--ssl-keyfile', 'tls/server.key',
                        '--ssl-certfile', 'tls/server.crt', '--workers', '1', '--timeout-graceful-shutdown', '5']
        
    # Records an experimental milestone with its timestamps,
    # run identity, description, and supporting evidence
    # Inputs:
    #   self - Current Controller instance.
    #   event - Type of experimental milestone.
    #   note - Description of the observed event.
    #probe - Optional readiness probe information
    #   when - Optional previously captured timestamps
    #   extra - Additional event-specific information.
    # Outputs: Returns the recorded event dictionary
    def event(self, event, note, probe=None, when=None, **extra):
        row = dict(**self.identity, event=event, **(when or stamp()), note=note, probe=probe, **extra)
        append(self.log, row)
        print(f"{row['timestamp']} {event}: {note}", flush=True)
        return row

    #Verifies no matching server process exists and the port is available
    #inputs: self -current controller instance
    #Outputs:  None if successful
    def free_port(self):
        candidate, status = self.monitor.discover()
        if status != 'stopped':
            raise RuntimeError(f'Existing server process or uncertain discovery ({status}); stop it manually first')
        # Refuse a port occupied by anything, even if not a matching Uvicorn process.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(('0.0.0.0', self.a.port))

    #Launches a Uvicorn server process
    #Redirects server output to a log file
    #Inputs: self
    #Ouputs: Returns the PID of the new server and stores its subprocess ref in the controller
    def launch(self):
        self.free_port()
        with (self.out / 'uvicorn.log').open('a', encoding='utf-8') as log:
            self.child = subprocess.Popen(self.command, cwd=self.root, stdin=subprocess.DEVNULL,
                                          stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        print(f'Started owned Uvicorn PID {self.child.pid}', flush=True)
        return self.child.pid

    #CHecks if the process is still running
    #Inputs: self
    #Outputs: none if process is going
    def alive(self):
        if self.child is None or self.child.poll() is not None:
            raise RuntimeError('Owned Uvicorn exited unexpectedly; inspect uvicorn.log')

    #Performs an HTTPS request to the server root and tracks the results
    # Inputs: self
    #   phase - Experimental phase associated with the probe.
    # Outputs: Returns a dictionary containing probe timing, HTTP status, success status, and error information
    def probe(self, phase):
        begin = stamp()
        result = dict(url=self.url, started=begin, phase=phase, http_status=None, success=False)
        try:
            with self.opener.open(self.url, timeout=self.a.probe_timeout) as response:
                result['http_status'] = response.status
                body = json.loads(response.read(65536))
                if response.status != 200 or response.geturl() != self.url or body.get('status') != 'NIDS server running':
                    raise ValueError('Unexpected readiness response')
            result['success'] = True
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            result['error'] = f'{type(exc).__name__}: {exc}'
        result['completed'] = stamp()
        append(self.probes, result)
        return result

    #Repeatedly sends probes until intended server responds or deadline is reached
    # INputs: self
    #   phase - Experimental phase being monitored.
    #   deadline - Monotonic time at which waiting must end.
    # Outputs: Returns a tuple containing the successful probe and recent failed probe if needed
    def wait_ready(self, phase, deadline):
        last_failure = None
        while time.monotonic() < deadline:
            self.alive()
            result = self.probe(phase)
            if result['success'] and time.monotonic() <= deadline:
                self.alive()
                # Ensure the monitored service is our only matching server.
                candidate, status = self.monitor.discover()
                if status != 'running' or candidate.pid != self.child.pid:
                    raise RuntimeError('Readiness response could not be attributed to the owned server')
                return result, last_failure
            if not result['success']:
                last_failure = result
            time.sleep(min(self.a.poll_interval, max(0, deadline-time.monotonic())))
        raise TimeoutError(f'{phase}: verified readiness not observed before deadline')

    # Waits until a specified monotonic deadline while
    # optionally verifying continued server operation.
    #Inputs: self
    #   deadline - Monotonic time at which waiting ends.
    #   check_alive - Whether to verify that the owned server is running
    #Outputs none
    def hold(self, deadline, check_alive=False):
        while time.monotonic() < deadline:
            if check_alive:
                self.alive()
            time.sleep(min(.1, max(0, deadline-time.monotonic())))
        if check_alive:
            self.alive()

    #Confirms that the server has stopped.
    #Input: self
    #Output: Returns timestamps of server unavailability
    def confirm_down(self):
        # A terminated owned process plus a free listen port and refused TCP
        # connection is stronger evidence than a failed TLS check alone.
        if self.child is None or self.child.poll() is None:
            raise RuntimeError('Owned process has not terminated')
        self.free_port()
        try:
            with socket.create_connection((self.a.server_ip, self.a.port), timeout=self.a.probe_timeout):
                raise RuntimeError('TCP port still accepts connections')
        except ConnectionRefusedError:
            return stamp()

    #Main disruption controller method
    #It basically checks port availability
    #Launches Uvicorn and verifies readiness
    #Send the configured termination signal
    #COnfirm the termination and record the event with the event recorder tool
    #Wait for the configured time
    #Record the restart initiation
    #Observes the recovery
    #Record the experiment completion and leaves the server running
    #Input: self
    # Output: Return 0 if successful, 2 if the run is aborted. 
    def run(self):
        self.free_port()
        self.out.mkdir(parents=True, exist_ok=False)
        try:
            self.launch()
            self.wait_ready('initial', time.monotonic()+self.a.ready_timeout)
            first_pid = self.child.pid
            if self.a.start_epoch is not None and self.a.start_epoch <= time.time():
                raise ValueError('Scheduled workload start passed during setup')
            self.event('experiment_started', 'Initial verified HTTPS readiness; controller observation begins',
                       initial_pid=first_pid, scheduled_workload_epoch=self.a.start_epoch,
                       planned_before_seconds=self.a.before, planned_outage_seconds=self.a.outage,
                       planned_observation_seconds=self.a.observe, shutdown_mode=self.a.shutdown_mode)
            self.started = True
            workload_start = time.monotonic() + (self.a.start_epoch-time.time() if self.a.start_epoch is not None else 0)
            self.hold(workload_start+self.a.before, check_alive=True)

            requested_signal = (
                signal.SIGTERM
                if self.a.shutdown_mode == 'sigterm'
                else signal.SIGKILL
            )

            self.event(
                'note',
                f'{requested_signal.name} requested for owned Uvicorn',
                action='stop_requested',
                pid=first_pid,
                shutdown_mode=self.a.shutdown_mode,
                signal_number=int(requested_signal)
            )

            self.child.send_signal(requested_signal)

            try:
                exit_code = self.child.wait(
                    timeout=self.a.stop_timeout
                )

            except subprocess.TimeoutExpired:
                if requested_signal == signal.SIGTERM:
                    self.event(
                        'note',
                        'Graceful shutdown exceeded controller timeout; '
                        'forcing cleanup of owned process',
                        action='forced_shutdown',
                        pid=self.child.pid,
                        shutdown_mode=self.a.shutdown_mode
                    )

                    self.child.kill()
                    self.child.wait(timeout=5)

                    raise RuntimeError(
                        'Graceful shutdown failed; run invalidated'
                    )

                raise RuntimeError(
                    'SIGKILL termination not confirmed; run invalidated'
                )

            if requested_signal == signal.SIGKILL:
                if exit_code != -int(signal.SIGKILL):
                    raise RuntimeError(
                        f'Unexpected SIGKILL exit code: {exit_code}; '
                        'run invalidated'
                    )


            down = self.confirm_down()
            self.event('disruption_started', 'Owned process exited; TCP port confirmed closed', when=down, old_pid=first_pid,
                shutdown_mode=self.a.shutdown_mode, signal_number=int(requested_signal), process_exit_code=exit_code)
            self.hold(down['monotonic_ns']/1e9+self.a.outage)
            self.confirm_down()
            restart = self.event('restart_initiated', 'Starting replacement Uvicorn process')
            self.launch()
            cutoff = restart['monotonic_ns']/1e9+self.a.observe
            probe, last_failure = self.wait_ready('restart', min(cutoff, time.monotonic()+self.a.ready_timeout))
            self.event('service_ready', 'First successful certificate-verified HTTPS root response',
                       probe=probe, when=probe['completed'], pid=self.child.pid,
                       last_failed_probe=last_failure)
            self.hold(cutoff, check_alive=True)
            self.event('experiment_finished', 'Fixed post-restart observation period ended; backlog not asserted')
            append(self.out/'controller_status.jsonl', dict(status='completed', active_pid=self.child.pid, **stamp()))
            print(f'Controller complete; Uvicorn remains running as PID {self.child.pid}.', flush=True)
            print(f'Server log: {self.out / "uvicorn.log"}', flush=True)
        except (Exception, KeyboardInterrupt) as exc:
            print(f'Controller aborted: {exc}', file=sys.stderr, flush=True)
            if self.started:
                self.event('note', f'Controller aborted: {type(exc).__name__}: {exc}', action='aborted')
            # Best-effort restore only after an owned child existed and exited.
            # Never terminate or replace a process belonging to another launcher.
            if self.child is not None and self.child.poll() is not None:
                try:
                    self.launch()
                    self.wait_ready('abort_restore', time.monotonic()+self.a.ready_timeout)
                except (Exception, KeyboardInterrupt) as restore_exc:
                    print(f'Automatic restoration failed: {restore_exc}', file=sys.stderr)
            pid = self.child.pid if self.child is not None and self.child.poll() is None else None
            append(self.out/'controller_status.jsonl', dict(status='aborted', active_pid=pid, error=str(exc), **stamp()))
            print(f'Run is incomplete; inspect logs and verify service manually. Active owned PID: {pid}', file=sys.stderr)
            return 2
        return 0

#Provides the command line interface for the server disruption experiments
#Theres a lot which is why --help has been configured
# Validates experimental identifiers, timing settings,
# local network configuration, and required server files.
# Inputs: None as function parameters. Accepts the
# server configuration, run ID, output directory,
# shutdown mode, and timing settings through arguments.
# Outputs: Returns the experiment controller's exit code.
def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run-id', required=True)
    p.add_argument('--server-dir', type=Path, default=Path.cwd())
    p.add_argument('--server-ip', default='192.168.1.33')
    p.add_argument('--port', type=int, default=8443)
    p.add_argument('--output', type=Path, required=True, help='New directory only')
    p.add_argument('--before', type=float, default=10, help='Seconds of normal operation before stop request, relative to scheduled workload start if provided')
    p.add_argument('--outage', type=float, default=20, help='Seconds from confirmed down to restart initiation')
    p.add_argument('--observe', type=float, default=30, help='Seconds from restart initiation to observation cutoff (includes readiness)')
    p.add_argument('--start-epoch', type=float, help='Optional future shared Unix workload start time')
    p.add_argument('--poll-interval', type=float, default=.1)
    p.add_argument('--probe-timeout', type=float, default=.5)
    p.add_argument('--ready-timeout', type=float, default=15)
    p.add_argument('--stop-timeout', type=float, default=15)
    p.add_argument('--shutdown-mode', choices=('sigterm', 'sigkill'), default='sigterm', help='Planned server interruption signal')
    a = p.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9_-]+', a.run_id): p.error('Invalid run ID')
    if not 1 <= a.port <= 65535: p.error('Invalid port')
    if any(not math.isfinite(v) or v <= 0 for v in (a.before,a.outage,a.observe,a.poll_interval,a.probe_timeout,a.ready_timeout,a.stop_timeout)):
        p.error('Durations must be finite and positive')
    if a.start_epoch is not None and (not math.isfinite(a.start_epoch) or a.start_epoch <= time.time()): p.error('Start epoch must be in the future')
    try:
        ipaddress.IPv4Address(a.server_ip)
        local = {addr.address for group in psutil.net_if_addrs().values() for addr in group if addr.family == socket.AF_INET}
        if a.server_ip not in local: raise ValueError('Server IP must belong to this machine')
        for file in ('server.py','tls/ca.crt','tls/server.crt','tls/server.key'):
            if not (a.server_dir/file).is_file(): raise FileNotFoundError(a.server_dir/file)
                
        # Convert an ordinary SIGTERM to the same abort/restoration path as Ctrl+C.
        #Inputs: signum - signal number
        # Frame - current execution frame
        #Ouputs: keyboard interrupt
        def interrupted(signum, frame): raise KeyboardInterrupt(f'Signal {signum}')
        signal.signal(signal.SIGTERM, interrupted)
        return Controller(a).run()
    except (OSError, ValueError, RuntimeError) as exc:
        p.exit(2, f'Controller preflight failed: {exc}\n')


if __name__ == '__main__':
    raise SystemExit(main())
