#This tool is used for analyzing disruption and recovery behavior
"""Analyze one disruption run using validated EVE/manifest input and SQLite receipts."""
import argparse
import csv
import json
import math
import re
import sqlite3
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from verify_delivery import load_manifest, check_eve, load_received, get_id, differences

#Converts an ISO-formatted timestamp t oa UTC datetime
#Inputs: value- timestamp string
#Outputs: returns the partsed datetime in UTC
def dt(value):
    t = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if t.tzinfo is None:
        raise ValueError('Timezone required: ' + value)
    return t.astimezone(timezone.utc)

#Calculates elapsed time between two datetime objects
# Inputs:
#   end - Ending datetime of the measured interval.
#   start - Starting datetime of the measured interval.
# Outputs: Returns the elapsed time in seconds rounded
# to six decimal places, or None if either timestamp
# is unavailable.
def seconds(end, start):
    return round((end-start).total_seconds(), 6) if end is not None and start is not None else None

# Loads and validates the experimental event log.
# Checks run identity, reference host, system boot,
# timestamp ordering, duplicate milestones, and
# required milestone prerequisites.
# Inputs:
#   path - Path to the JSONL experimental event log.
#   run - Expected experimental run identifier.
# Outputs: Returns a dictionary mapping milestone
# names to their recorded event information.
# Excludes note events from the returned dictionary.
def events(path, run):
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    if not rows or rows[0]['event'] != 'experiment_started' or rows[-1]['event'] != 'experiment_finished':
        raise ValueError('Event log must begin with experiment_started and end with experiment_finished')
    if any(r['run_id'] != run or r['host'] != rows[0]['host'] or r['boot_id'] != rows[0]['boot_id'] for r in rows):
        raise ValueError('Event log must use one run, host and boot')
    for before, after in zip(rows, rows[1:]):
        if after['monotonic_ns'] <= before['monotonic_ns'] or dt(after['timestamp']) < dt(before['timestamp']):
            raise ValueError('Non-monotonic event sequence or UTC clock step')
    by = {}
    for r in rows:
        if r['event'] == 'note':
            continue
        if r['event'] in by:
            raise ValueError('Duplicate event: ' + r['event'])
        by[r['event']] = r
    order = ['experiment_started','disruption_started','restart_initiated','service_ready','backlog_cleared','experiment_finished']
    if list(by) != [k for k in order if k in by] or 'disruption_started' not in by:
        raise ValueError('Invalid milestone order')
    if ('service_ready' in by and 'restart_initiated' not in by) or ('backlog_cleared' in by and 'service_ready' not in by):
        raise ValueError('Missing prerequisite milestone')
    return by

# Retrieves the UTC timestamp of a specified
# experimental milestone.
# Inputs:
#   by - Dictionary containing validated event milestones.
#   key - Name of the requested milestone.
# Outputs: Returns the milestone timestamp as a UTC
# datetime object, or None if the milestone is absent.
def event_time(by, key):
    return dt(by[key]['timestamp']) if key in by else None

# Calculates the elapsed time between two experimental
# milestones using their monotonic nanosecond timestamps.
# Inputs:
#   by - Dictionary containing validated event milestones.
#   end - Name of the ending milestone.
#   start - Name of the starting milestone.
# Outputs: Returns elapsed seconds rounded to six
# decimal places, or None if either milestone is absent.
def elapsed(by, end, start):
    return round((by[end]['monotonic_ns']-by[start]['monotonic_ns'])/1e9, 6) if end in by and start in by else None

# Performs recovery analysis for a controlled
# disruption experiment using validated experimental data.
# Classifies generated alerts by disruption phase,
# verifies received records, calculates recovery metrics,
# identifies timing uncertainty, and summarizes queue depth.
# Inputs:
#   a - Parsed command-line arguments containing the
#       experimental run ID, database, event log,
#       manifests, EVE files, affected sensors,
#       optional sensor metrics, timing uncertainty,
#       receipt host, expected total, and output directory.
# Outputs: None. Creates detailed CSV and summary JSON
# recovery reports and prints the analysis results.
# Records warnings for timing or delivery inconsistencies.
def analyze(a):
    if len(a.manifest) != len(a.eve):
        raise ValueError('Supply one EVE per manifest in corresponding order')
    by = events(a.events, a.run_id)
    start, down, restart, ready, cleared, finish = [event_time(by,k) for k in
        ('experiment_started','disruption_started','restart_initiated','service_ready','backlog_cleared','experiment_finished')]
    cohort_end = restart or finish
    expected = {}
    sensor_set = set()
    for manifest, eve in zip(a.manifest,a.eve):
        data = load_manifest(manifest,a.run_id)
        check_eve(eve,data)
        sensor = next(iter(data.values()))['sensor_id']
        if sensor in sensor_set or expected.keys() & data.keys():
            raise ValueError('Duplicate sensor manifest or experimental IDs')
        sensor_set.add(sensor)
        expected.update(data)
    if len(expected) != a.expected_total:
        raise ValueError(f'Expected {a.expected_total} generated alerts, found {len(expected)}')
    affected = set(a.affected_sensor or sensor_set)
    if not affected <= sensor_set:
        raise ValueError('Affected sensor missing from manifests')
    # Cross-host receipt timing is explicitly identified when --receipt-host is supplied.
    received = defaultdict(list)
    unexpected = late = cutoff_near = 0
    for row in load_received(a.db,a.run_id):
        receipt = dt(row['received_at'])
        if a.clock_uncertainty_ms is not None and abs((receipt-finish).total_seconds())*1000 <= a.clock_uncertainty_ms:
            cutoff_near += 1
        if receipt > finish:
            late += 1
            continue
        key = get_id(row['signature'])
        if key not in expected:
            unexpected += 1
            continue
        received[key].append((receipt,row))
    records = []
    for key, exp in expected.items():
        emitted = dt(exp['timestamp'])
        rows = received[key]
        correct = sorted(t for t,r in rows if not differences(exp,r))
        first = correct[0] if correct else None
        near = (a.clock_uncertainty_ms is not None and any(abs((emitted-b).total_seconds())*1000 <= a.clock_uncertainty_ms for b in (down,cohort_end)))
        phase = 'before_outage' if emitted < down else 'confirmed_outage' if emitted < cohort_end else 'after_restart_initiation'
        records.append(dict(test_id=key,sensor_id=exp['sensor_id'],emitted=emitted,phase=phase,
                            affected=exp['sensor_id'] in affected,near_boundary=near,
                            rows=len(rows),correct_rows=len(correct),first_correct=first,
                            first_after_restart=next((t for t in correct if restart and t >= restart),None),
                            before_restart=bool(first and first < cohort_end and phase=='confirmed_outage'),
                            exactly_once_correct=len(rows)==len(correct)==1))
    warnings=[]
    reference_host=by['experiment_started']['host']
    cross_host=bool(a.receipt_host and a.receipt_host!=reference_host)
    if cross_host:
        if a.clock_uncertainty_ms is None:
            raise ValueError('Cross-host receipt analysis requires --clock-uncertainty-ms')
        warnings.append('Event and receipt hosts differ: UTC receipt durations and cutoff classification are subject to cross-host clock uncertainty; monotonic event durations remain local')
    if a.clock_uncertainty_ms is None: warnings.append('Cross-host cohort boundary uncertainty not quantified')
    if any(r['emitted'] < start or r['emitted'] > finish for r in records):
        warnings.append('Some emission timestamps fall outside event-log window; check clock and procedure')
    if any(r['first_correct'] and r['first_correct'] < start for r in records):
        warnings.append('Some receipts predate experiment start; check unique run ID and clocks')
    if any(r['affected'] and r['before_restart'] for r in records):
        warnings.append('Correct outage-cohort receipts before restart initiation: check disruption scope, event timing and clock error')
    if abs(seconds(finish,start)-elapsed(by,'experiment_finished','experiment_started')) > 0.1:
        warnings.append('Event UTC elapsed time differs from monotonic elapsed time by more than 100 ms; check clock changes')
    if not restart: warnings.append('No restart recorded; outage duration is a lower bound through observation cutoff')
    if unexpected: warnings.append('Unexpected run rows present; inspect delivery verifier')
    if late: warnings.append('Rows received after observation cutoff excluded from recovery results')
    # Calculates delivery and recovery statistics for
    # a specified collection of experimental alert records.
    # Identifies the outage-generated cohort and measures
    # its recovery completeness, delivery resumption time,
    # and complete outage recovery duration when valid.
    # Inputs:
    #   group - Collection of analyzed experimental records.
    # Uses restart, readiness, and uncertainty information
    # from the enclosing analyze() function.
    # Outputs: Returns a dictionary containing delivery
    # counts, error counts, outage recovery percentages,
    # recovery durations, and boundary uncertainty counts.
    def summary(group):
        cohort=[r for r in group if r['phase']=='confirmed_outage']
        complete=bool(cohort) and all(r['first_correct'] is not None for r in cohort)
        last=max((r['first_correct'] for r in cohort),default=None) if complete else None
        first=min((r['first_after_restart'] for r in group if r['first_after_restart'] is not None),default=None)
        n=len(cohort); recovered=sum(r['first_correct'] is not None for r in cohort)
        return dict(total_expected=len(group),unique_delivered=sum(r['rows']>0 for r in group),
                    exactly_once_correct=sum(r['exactly_once_correct'] for r in group),
                    missing=sum(r['rows']==0 for r in group),
                    extra_duplicate_rows=sum(max(0,r['rows']-1) for r in group),
                    field_mismatch_rows=sum(r['rows']-r['correct_rows'] for r in group),
                    outage_generated=n,outage_unique_delivered=sum(r['rows']>0 for r in cohort),
                    outage_correctly_recovered=recovered,outage_not_correctly_recovered=n-recovered,
                    outage_exactly_once_correct=sum(r['exactly_once_correct'] for r in cohort),
                    outage_correct_recovery_percent=100*recovered/n if n else None,
                    outage_boundary_uncertain=sum(r['near_boundary'] for r in cohort) if a.clock_uncertainty_ms is not None else None,
                    outage_received_before_restart=sum(r['before_restart'] for r in cohort),
                    first_correct_receipt_after_restart=first.isoformat() if first else None,
                    delivery_resumption_seconds=seconds(first,restart),
                    first_receipt_relative_to_ready_seconds=seconds(first,ready),
                    last_correct_outage_receipt=last.isoformat() if last else None,
                    outage_recovery_seconds_from_restart=seconds(last,restart) if complete and restart and last>=restart and not any(r['before_restart'] for r in cohort) else None)
    combined=summary([r for r in records if r['affected']])
    queue={}
    for path in a.sensor_metrics or []:
        with path.open(newline='') as f:
            reader=csv.DictReader(f)
            if not {'timestamp','sensor_id','queue_depth','queue_status'}.issubset(reader.fieldnames or []):
                raise ValueError(f'{path}: updated sensor CSV columns required')
            data=list(reader)
        ids={r['sensor_id'] for r in data}
        if len(ids)!=1 or not ids <= sensor_set or ids & queue.keys():
            raise ValueError(f'{path}: unexpected or duplicate sensor metrics')
        sensor=next(iter(ids))
        samples=[(dt(r['timestamp']),int(r['queue_depth'])) for r in data if r['queue_status']=='ok' and r['queue_depth']!='' and start<=dt(r['timestamp'])<=finish]
        if any(n<0 for _,n in samples): raise ValueError('Negative queue depth')
        qout=[n for t,n in samples if down<=t<cohort_end]
        queue[sensor]=dict(valid_samples=len(samples),peak_sampled_queue=max((n for _,n in samples),default=None),
                           peak_sampled_outage_queue=max(qout,default=None),
                           final_sampled_queue=max(samples,key=lambda s:s[0])[1] if samples else None)
    clearance_conflict = bool(cleared and (any(r['first_correct'] is None for r in records if r['affected']) or any(v['final_sampled_queue'] not in (None,0) for k,v in queue.items() if k in affected)))
    if clearance_conflict:
        warnings.append('Recorded backlog clearance conflicts with final delivery or sampled queue; investigate')
    if cleared and any(r['first_correct'] and r['first_correct']>cleared for r in records if r['affected']):
        clearance_conflict = True
        warnings.append('Some affected alerts were first correctly received after backlog clearance marker')
    report=dict(run_id=a.run_id,reference_host=reference_host, receipt_host=a.receipt_host or reference_host, cross_host_receipt_timing=cross_host, receipt_cutoff_boundary_uncertain_rows=cutoff_near if cross_host else None, affected_sensors=sorted(affected),
                planned_total=a.expected_total,observation_end=finish.isoformat(),
                cohort_definition='emitted >= disruption_started and < restart_initiated (or experiment_finished if no restart)',
                clock_uncertainty_ms=a.clock_uncertainty_ms,
                boundary_uncertain_affected_alerts=sum(r['near_boundary'] for r in records if r['affected']) if a.clock_uncertainty_ms is not None else None,
                confirmed_outage_seconds=elapsed(by,'restart_initiated' if restart else 'experiment_finished','disruption_started'),
                service_readiness_seconds=elapsed(by,'service_ready','restart_initiated'),
                observed_backlog_clearance_seconds=elapsed(by,'backlog_cleared','restart_initiated') if not clearance_conflict else None,
                backlog_marker_conflict=clearance_conflict, outage_observation_censored=restart is None,
                combined_affected=combined,by_sensor={s:summary([r for r in records if r['sensor_id']==s]) for s in sorted(sensor_set)},
                unexpected_rows_by_cutoff=unexpected,rows_after_cutoff=late,queue_metrics=queue,warnings=warnings,
                event_markers=by)
    a.output.mkdir(parents=True,exist_ok=False)
    with (a.output/'recovery_summary.json').open('x') as f: json.dump(report,f,indent=2); f.write('\n')
    with (a.output/'recovery_details.csv').open('x',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=list(records[0]));writer.writeheader()
        for row in records: writer.writerow({k:v.isoformat() if isinstance(v,datetime) else v for k,v in row.items()})
    print(json.dumps({k:v for k,v in report.items() if k!='event_markers'},indent=2))
    print('Reports:',a.output)

# Provides the command-line interface for recovery
# analysis and validates its experimental configuration.
# Inputs: None as function parameters. Accepts the
# run ID, database, event log, manifests, EVE files,
# expected total, affected sensors, optional metrics,
# timing uncertainty, receipt host, and output directory.
# Outputs: None on successful completion.
# Calls analyze() using the validated arguments.
# Exits with status 2 if validation or analysis fails.
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run-id',required=True);p.add_argument('--db',type=Path,required=True)
    p.add_argument('--events',type=Path,required=True);p.add_argument('--manifest',type=Path,nargs='+',required=True)
    p.add_argument('--eve',type=Path,nargs='+',required=True);p.add_argument('--expected-total',type=int,required=True)
    p.add_argument('--affected-sensor',nargs='+');p.add_argument('--sensor-metrics',type=Path,nargs='+')
    p.add_argument('--clock-uncertainty-ms',type=float,help='Conservative cross-host bound for cohort classification')
    p.add_argument('--receipt-host', help='Host that recorded database receipt timestamps; required by procedure for sensor-host event logs')
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9_-]+',a.run_id) or a.expected_total<=0 or (a.clock_uncertainty_ms is not None and (not math.isfinite(a.clock_uncertainty_ms) or a.clock_uncertainty_ms<0)):
        p.error('Invalid run ID, count or uncertainty')
    try: analyze(a)
    except (OSError,ValueError,KeyError,TypeError,AttributeError,sqlite3.Error) as exc: p.exit(2,f'Analysis error: {exc}\n')


if __name__=='__main__': main()
