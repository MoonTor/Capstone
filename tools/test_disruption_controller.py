"""Integration tests: isolated HTTPS Uvicorn server, no real NIDS data."""
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

import psutil

TOOLS = Path(__file__).resolve().parent


def read_rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


class TestController(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root/'tls').mkdir()
        (self.root/'server.py').write_text('from fastapi import FastAPI\napp = FastAPI()\n@app.get("/")\ndef root(): return {"status":"NIDS server running"}\n')
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                        '-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1',
                        '-keyout','tls/server.key','-out','tls/server.crt'],cwd=self.root,
                        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
        (self.root/'tls/ca.crt').write_bytes((self.root/'tls/server.crt').read_bytes())
        with socket.socket() as s:
            s.bind(('127.0.0.1',0)); self.port=s.getsockname()[1]
        self.out=self.root/'run'
        self.cmd=[sys.executable,str(TOOLS/'control_disruption.py'),'--server-dir',str(self.root),
                  '--server-ip','127.0.0.1','--port',str(self.port),'--run-id','TEST01',
                  '--output',str(self.out),'--before','.4','--outage','.8','--observe','2.5',
                  '--ready-timeout','5','--poll-interval','.05']
        self.addCleanup(self.cleanup_children)

    def cleanup_children(self):
        for p in psutil.process_iter(['cmdline']):
            try:
                if p.cwd()==str(self.root) and 'server:app' in (p.info['cmdline'] or []):
                    p.terminate()
                    try: p.wait(3)
                    except psutil.TimeoutExpired: p.kill()
            except (psutil.NoSuchProcess,psutil.AccessDenied): pass

    def check_https(self):
        ctx=ssl.create_default_context(cafile=str(self.root/'tls/ca.crt'))
        with urllib.request.urlopen(f'https://127.0.0.1:{self.port}/',context=ctx,timeout=2) as r:
            self.assertEqual(json.load(r),{'status':'NIDS server running'})

    def test_complete(self):
        self.check_complete('sigterm')

    def test_sigkill_complete(self):
        self.cmd.extend(['--shutdown-mode', 'sigkill'])
        self.check_complete('sigkill')

    def check_complete(self, shutdown_mode):
        r=subprocess.run(self.cmd,capture_output=True,text=True,timeout=20)
        self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        rows=read_rows(self.out/'events.jsonl')
        by={x['event']:x for x in rows if x['event']!='note'}
        expected_signal = (
            signal.SIGKILL
            if shutdown_mode == 'sigkill'
            else signal.SIGTERM
        )

        stop_requests = [
            row for row in rows
            if row.get('action') == 'stop_requested'
        ]

        self.assertEqual(len(stop_requests), 1)

        self.assertEqual(
            by['experiment_started']['shutdown_mode'],
            shutdown_mode
        )

        self.assertEqual(
            stop_requests[0]['signal_number'],
            int(expected_signal)
        )

        self.assertEqual(
            by['disruption_started']['shutdown_mode'],
            shutdown_mode
        )

        self.assertEqual(
            by['disruption_started']['signal_number'],
            int(expected_signal)
        )

        self.assertIn(
            'process_exit_code',
            by['disruption_started']
        )

        if shutdown_mode == 'sigkill':
            self.assertEqual(
                by['disruption_started']['process_exit_code'],
                -int(signal.SIGKILL)
            )

        self.assertFalse(
            any(row.get('action') == 'forced_shutdown'
                for row in rows)
        )
        self.assertEqual(list(by),['experiment_started','disruption_started','restart_initiated','service_ready','experiment_finished'])
        self.assertTrue(all(a['monotonic_ns']<b['monotonic_ns'] for a,b in zip(rows,rows[1:])))
        outage=(by['restart_initiated']['monotonic_ns']-by['disruption_started']['monotonic_ns'])/1e9
        self.assertGreaterEqual(outage,.8)
        self.assertLess(outage,1.5)
        self.assertNotEqual(by['experiment_started']['initial_pid'],by['service_ready']['pid'])
        self.assertTrue(by['service_ready']['probe']['success'])
        self.assertTrue(any(not p['success'] for p in read_rows(self.out/'readiness_probes.jsonl') if p['phase']=='restart'))
        self.assertEqual(read_rows(self.out/'controller_status.jsonl')[-1]['status'],'completed')
        self.check_https()
        old=(self.out/'events.jsonl').read_bytes()
        r=subprocess.run(self.cmd,capture_output=True,text=True,timeout=10)
        self.assertNotEqual(r.returncode,0)
        self.assertEqual((self.out/'events.jsonl').read_bytes(),old)
        self.check_https()

    def test_occupied_port(self):
        with socket.socket() as s:
            s.bind(('0.0.0.0',self.port));s.listen()
            r=subprocess.run(self.cmd,capture_output=True,text=True,timeout=10)
            self.assertNotEqual(r.returncode,0)
            self.assertFalse(self.out.exists())
            self.assertEqual(s.getsockname()[1],self.port)

    def test_abort_during_outage_restores(self):
        cmd=self.cmd.copy();cmd[cmd.index('--outage')+1]='10'
        with subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True) as proc:
            try:
                deadline=time.monotonic()+10
                while time.monotonic()<deadline:
                    if proc.poll() is not None: self.fail('Controller exited early: '+proc.stdout.read())
                    log=self.out/'events.jsonl'
                    if log.exists() and '"event": "disruption_started"' in log.read_text(): break
                    time.sleep(.025)
                else: self.fail('No disruption marker')
                proc.send_signal(signal.SIGINT)
                output,_=proc.communicate(timeout=12)
                self.assertNotEqual(proc.returncode,0,output)
                self.assertEqual(read_rows(self.out/'controller_status.jsonl')[-1]['status'],'aborted')
                self.assertNotIn('experiment_finished',[r['event'] for r in read_rows(log)])
                self.check_https()
            finally:
                if proc.poll() is None: proc.kill();proc.wait()


if __name__=='__main__': unittest.main(verbosity=2)
