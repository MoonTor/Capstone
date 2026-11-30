"""Isolated lifecycle tests; the substitute agent does not send network traffic."""
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

import psutil

HERE=Path(__file__).resolve().parent
FAKE_AGENT='''import json, sqlite3, time
from pathlib import Path
p=Path(json.loads(Path('config.json').read_text())['eve_file'])
with sqlite3.connect('alert_queue.db') as c:
    c.execute('INSERT OR IGNORE INTO reader_state VALUES (?,?,?,?)',(str(p),p.stat().st_dev,p.stat().st_ino,0))
print('Watching for new Suricata events...',flush=True)
print('Heartbeat acknowledged: HTTP 200',flush=True)
while True:
    with sqlite3.connect('alert_queue.db') as c:
        c.execute('UPDATE reader_state SET offset=? WHERE source_path=?',(p.stat().st_size,str(p)))
    time.sleep(.05)
'''

class Tests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name); self.eve=self.root/'eve.json'; self.eve.touch()
        (self.root/'agent.py').write_text(FAKE_AGENT)
        (self.root/'config.json').write_text(json.dumps(dict(sensor_id='test',eve_file=str(self.eve))))
        with sqlite3.connect(self.root/'alert_queue.db') as c:
            c.execute('CREATE TABLE pending_alerts(alert_id TEXT)')
            c.execute('CREATE TABLE reader_state(source_path TEXT PRIMARY KEY,device INTEGER,inode INTEGER,offset INTEGER)')
        self.out=self.root/'out'
        self.addCleanup(self.cleanup_agents)

    def cleanup_agents(self):
        for p in psutil.process_iter():
            try:
                if Path(p.cwd())==self.root and p.cmdline()[1:2]==['agent.py']:
                    p.kill(); p.wait(timeout=3)
            except (psutil.Error, OSError): pass

    def start(self):
        p=subprocess.Popen([sys.executable,str(HERE/'control_sensor_disruption.py'),'--run-id','TEST','--sensor-id','test','--agent-dir',str(self.root),'--output',str(self.out),'--before','.3','--outage','.8','--observe','3','--ready-timeout','3'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        self.addCleanup(lambda: (p.kill(),p.wait()) if p.poll() is None else None)
        return p

    def rows(self,name):
        path=self.out/name
        return [json.loads(l) for l in path.read_text().splitlines() if l.strip()] if path.exists() else []

    def wait_down(self,p):
        end=time.monotonic()+5
        while time.monotonic()<end and p.poll() is None:
            if any(r['event']=='disruption_started' for r in self.rows('events.jsonl')): return
            time.sleep(.025)
        self.fail('No disruption observed')

    def test_lifecycle_and_checkpoint(self):
        p=self.start(); self.wait_down(p)
        self.eve.write_text('{}\n')
        out,_=p.communicate(timeout=8); self.assertEqual(p.returncode,0,out+'\n'+(self.out/'agent_2.log').read_text())
        events={r['event']:r for r in self.rows('events.jsonl') if r['event']!='note'}
        self.assertEqual(events['disruption_started']['exit_code'],-9)
        self.assertNotEqual(events['experiment_started']['initial_pid'],events['service_ready']['pid'])
        elapsed=(events['restart_initiated']['monotonic_ns']-events['disruption_started']['monotonic_ns'])/1e9
        self.assertGreaterEqual(elapsed,.8); self.assertLess(elapsed,1.5)
        before=self.rows('checkpoint_observations.jsonl')[-1]
        self.assertEqual(before['checkpoint_offset'],0); self.assertEqual(before['eve_size'],3)
        with sqlite3.connect(self.root/'alert_queue.db') as c:
            self.assertEqual(c.execute('SELECT offset FROM reader_state').fetchone()[0],3)
        self.assertEqual(self.rows('controller_status.jsonl')[-1]['status'],'completed')
        self.assertTrue(psutil.pid_exists(events['service_ready']['pid']))

    def test_abort_restores(self):
        p=self.start(); self.wait_down(p); p.send_signal(signal.SIGTERM)
        out,_=p.communicate(timeout=8); self.assertEqual(p.returncode,2,out)
        status=self.rows('controller_status.jsonl')[-1]
        self.assertEqual(status['status'],'aborted'); self.assertTrue(psutil.pid_exists(status['active_pid']))

    def test_refuse_existing_agent(self):
        other=subprocess.Popen([sys.executable,'agent.py'],cwd=self.root,stdout=subprocess.DEVNULL)
        self.addCleanup(lambda: (other.kill(),other.wait()) if other.poll() is None else None)
        time.sleep(.1)
        p=self.start(); out,_=p.communicate(timeout=8)
        self.assertNotEqual(p.returncode,0,out); self.assertIsNone(other.poll()); self.assertFalse(self.out.exists())

if __name__=='__main__': unittest.main(verbosity=2)
