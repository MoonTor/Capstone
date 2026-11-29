"""Synthetic regression tests. Run beside recovery tools and verify_delivery.py."""
import csv
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE=Path(__file__).resolve().parent
BASE=datetime(2026,11,29,20,tzinfo=timezone.utc)
def stamp(s): return (BASE+timedelta(seconds=s)).isoformat()

class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.d=Path(self.tmp.name)
        self.env=dict(os.environ,PYTHONPATH=os.pathsep.join([str(HERE),str(HERE.parent),os.environ.get('PYTHONPATH','')]))
    def run_tool(self,tool,*args,success=True):
        r=subprocess.run([sys.executable,str(HERE/tool),*map(str,args)],env=self.env,capture_output=True,text=True)
        if success: self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        else: self.assertNotEqual(r.returncode,0,r.stdout+r.stderr)
        return r
    def test_recorder(self):
        p=self.d/'events.jsonl'
        def log(event,success=True): return self.run_tool('record_event.py','--log',p,'--run-id','T','--event',event,'--note','test',success=success)
        log('experiment_started'); log('experiment_started',False); log('service_ready',False)
        log('disruption_started'); log('restart_initiated'); log('service_ready');log('backlog_cleared');log('experiment_finished');log('note',False)
        rows=[json.loads(l) for l in p.read_text().splitlines()]
        self.assertEqual(len(rows),6); self.assertTrue(all(a['monotonic_ns']<b['monotonic_ns'] for a,b in zip(rows,rows[1:])))
    def fixture(self,problem=False,empty=False):
        d=self.d; marks=[('experiment_started',0),('disruption_started',10),('restart_initiated',20),('service_ready',22),('backlog_cleared',36),('experiment_finished',40)]
        if problem: marks=[m for m in marks if m[0]!='backlog_cleared']
        (d/'events.jsonl').write_text(''.join(json.dumps(dict(event=e,timestamp=stamp(t),monotonic_ns=int(t*1e9),run_id='T',host='server',boot_id='b'))+'\n' for e,t in marks))
        with sqlite3.connect(d/'db') as conn:
            conn.execute('CREATE TABLE alerts (alert_id TEXT PRIMARY KEY, received_at TEXT, sensor_id TEXT, timestamp TEXT, src_ip TEXT, src_port INTEGER, dest_ip TEXT, dest_port INTEGER, proto TEXT, signature TEXT, category TEXT, severity INTEGER)')
            for sensor in ('pi','laptop'):
                with (d/f'{sensor}.csv').open('w',newline='') as mf,(d/f'{sensor}.jsonl').open('w') as ef:
                    w=csv.DictWriter(mf,fieldnames=['test_id','sensor_id','timestamp','original_signature','expected_json']);w.writeheader()
                    for i,(emitted,receipt) in enumerate([(5,6),(12,21),(18,25),(30,31)] if not empty else [(5,6),(6,7),(7,8),(30,31)],1):
                        key=f'EXP:T:{sensor}:{i:06d}'; sig=f'Test [{key}]'; rec=dict(sensor_id=sensor,timestamp=stamp(emitted),src_ip=None,src_port=None,dest_ip=None,dest_port=None,proto=None,signature=sig,category='test',severity=3)
                        w.writerow(dict(test_id=key,sensor_id=sensor,timestamp=rec['timestamp'],original_signature='Test',expected_json=json.dumps(rec)))
                        e=dict(event_type='alert',timestamp=rec['timestamp'],alert=dict(signature=sig,category='test',severity=3));ef.write(json.dumps(e)+'\n')
                        if sensor=='laptop' and i in (2,3): receipt=emitted+1
                        if problem and sensor=='pi' and i==3: receipt=45
                        row=list(rec.values())
                        conn.execute('INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',[key,stamp(receipt),*row])
                        if problem and sensor=='pi' and i==2:
                            row[-1]=1
                            conn.execute('INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',[key+'dup',stamp(24),*row])
        with (d/'queue.csv').open('w',newline='') as f:
            w=csv.writer(f);w.writerow(['timestamp','sensor_id','queue_depth','queue_status']);w.writerows([(stamp(11),'pi',2,'ok'),(stamp(19),'pi',8,'ok'),(stamp(21),'pi','','unavailable'),(stamp(35),'pi',0,'ok')])
    def analysis(self):
        d=self.d
        self.run_tool('analyze_recovery.py','--run-id','T','--db',d/'db','--events',d/'events.jsonl','--manifest',d/'pi.csv',d/'laptop.csv','--eve',d/'pi.jsonl',d/'laptop.jsonl','--expected-total',8,'--affected-sensor','pi','--sensor-metrics',d/'queue.csv','--clock-uncertainty-ms',90,'--output',d/'report')
        return json.loads((d/'report/recovery_summary.json').read_text())
    def test_success(self):
        self.fixture();r=self.analysis();c=r['combined_affected']
        self.assertEqual(c['outage_generated'],2);self.assertEqual(c['outage_correctly_recovered'],2);self.assertEqual(c['outage_recovery_seconds_from_restart'],5);self.assertEqual(c['first_receipt_relative_to_ready_seconds'],-1);self.assertEqual(r['observed_backlog_clearance_seconds'],16);self.assertEqual(r['queue_metrics']['pi']['peak_sampled_outage_queue'],8);self.assertEqual(r['by_sensor']['laptop']['outage_received_before_restart'],2)
    def test_incomplete(self):
        self.fixture(problem=True);r=self.analysis();c=r['combined_affected'];self.assertEqual(c['outage_correct_recovery_percent'],50);self.assertIsNone(c['outage_recovery_seconds_from_restart']);self.assertEqual(c['outage_exactly_once_correct'],0);self.assertEqual(r['rows_after_cutoff'],1);self.assertIsNone(r['observed_backlog_clearance_seconds'])
    def test_empty_cohort(self):
        self.fixture(empty=True);r=self.analysis();self.assertIsNone(r['combined_affected']['outage_correct_recovery_percent']);self.assertIsNone(r['combined_affected']['outage_recovery_seconds_from_restart'])

if __name__=='__main__': unittest.main(verbosity=2)
