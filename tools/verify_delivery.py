#This tool is used to verify that the delivered alerts are correct and delivered
"""Verify controlled EVE replay delivery against a read-only SQLite database."""
import argparse
import csv
import json
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from pathlib import Path

FIELDS = ('sensor_id', 'timestamp', 'src_ip', 'src_port', 'dest_ip',
          'dest_port', 'proto', 'signature', 'category', 'severity')
ID_PATTERN = re.compile(r'\[(EXP:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+:[0-9]{6,})\]$')

# Extracts the experimental identifier appended to
# an alert's signature during controlled replay.
# Inputs:
#   signature - Alert signature string.
# Outputs: Returns the experimental identifier or none
def get_id(signature):
    match = ID_PATTERN.search(signature or '')
    return match.group(1) if match else None

#Compares the values and datatypes of expected alerts against actual alerts
#INputs: expected - dictionary of expected alert info
#          actual - dictionary of actual alert info
# Outputs: Return a list of field names containing mismatched data
def differences(expected, actual):
    return [field for field in FIELDS
            if type(expected[field]) is not type(actual[field])
            or expected[field] != actual[field]]

# Loads and validates an experimental replay manifest.
# Checks required fields, experimental identifiers,
# sensor information, timestamps, and signatures.
# Inputs:
#   path - Path to the CSV replay manifest.
#   run_id - Expected experimental run identifier.
# Outputs: Returns a dictionary mapping experimental
# identifiers to their expected alert information.
# Raises an exception if the manifest is invalid.
def load_manifest(path, run_id):
    records = {}
    with path.open(encoding='utf-8', newline='') as file:
        reader = csv.DictReader(file)
        required = {'test_id', 'sensor_id', 'timestamp', 'original_signature', 'expected_json'}
        if not required.issubset(reader.fieldnames or []):
            raise ValueError(f'{path}: missing manifest columns')
        for number, row in enumerate(reader, 2):
            test_id = row['test_id']
            expected = json.loads(row['expected_json'])
            if not isinstance(expected, dict) or set(expected) != set(FIELDS):
                raise ValueError(f'{path}:{number}: invalid expected fields')
            prefix = f'EXP:{run_id}:{row["sensor_id"]}:'
            if (not isinstance(test_id, str) or not test_id.startswith(prefix)
                    or get_id(expected['signature']) != test_id
                    or expected['sensor_id'] != row['sensor_id']
                    or expected['timestamp'] != row['timestamp']
                    or expected['signature'] != f'{row["original_signature"]} [{test_id}]'):
                raise ValueError(f'{path}:{number}: inconsistent ID, signature or metadata')
            if test_id in records:
                raise ValueError(f'{path}:{number}: duplicate manifest ID {test_id}')
            records[test_id] = expected
    if not records:
        raise ValueError(f'{path}: no generated alerts')
    if len({record['sensor_id'] for record in records.values()}) != 1:
        raise ValueError(f'{path}: expected one sensor per manifest')
    return records

# Verifies that an experimental EVE file contains
# the exact alert records described in its manifest.
# Checks for missing, duplicate, unexpected, or
# mismatched records.
# Inputs:
#   path - Path to the experimental EVE file.
#   expected - Dictionary of expected manifest records
#              indexed by experimental identifier.
# Outputs: None if all records match successfully.
# Raises ValueError when inconsistencies are detected.
def check_eve(path, expected):
    """Check that the paired EVE file contains exactly the manifest records."""
    seen = set()
    sensor_id = next(iter(expected.values()))['sensor_id']
    with path.open(encoding='utf-8') as file:
        for number, line in enumerate(file, 1):
            event = json.loads(line)
            if event.get('event_type') != 'alert':
                raise ValueError(f'{path}:{number}: unexpected non-alert record')
            alert = event['alert']
            test_id = get_id(alert['signature'])
            if test_id not in expected or test_id in seen:
                raise ValueError(f'{path}:{number}: unknown or duplicate EVE ID {test_id}')
            actual = {field: event.get(field) for field in
                      ('timestamp', 'src_ip', 'src_port', 'dest_ip', 'dest_port', 'proto')}
            actual.update(sensor_id=sensor_id, signature=alert['signature'],
                          category=alert.get('category'), severity=alert.get('severity'))
            mismatches = differences(expected[test_id], actual)
            if mismatches:
                raise ValueError(f'{path}:{number}: EVE/manifest mismatch: {mismatches}')
            seen.add(test_id)
    if seen != set(expected):
        raise ValueError(f'{path}: {len(set(expected) - seen)} manifest records absent from EVE')

# Retrieves central database alert records associated
# with a specified experimental run identifier.
# Uses a read-only connection to preserve stored data.
# Inputs:
#   db_path - Path to the central SQLite database.
#   run_id - Experimental run identifier to search for.
# Outputs: Returns a list of matching alert dictionaries
# ordered by receipt timestamp and alert ID.
def load_received(db_path, run_id):
    # mode=ro prevents creation or modification of the database.
    uri = db_path.resolve().as_uri() + '?mode=ro'
    with sqlite3.connect(uri, uri=True, timeout=10) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA query_only = ON')
        columns = ', '.join(('alert_id', 'received_at', *FIELDS))
        rows = conn.execute(f'''SELECT {columns} FROM alerts
            WHERE instr(signature, ?) > 0
            ORDER BY received_at, alert_id''', (f'[EXP:{run_id}:',)).fetchall()
    return [dict(row) for row in rows]

# Calculates delivery verification statistics for
# a specified collection of experimental alerts.
# Identifies missing alerts, duplicate records,
# field mismatches, and exactly-once correct storage.
# Inputs:
#   ids - Collection of expected experimental identifiers.
#   expected - Dictionary of expected alert records.
#   received - Dictionary mapping identifiers to lists
#                       of received database records.
# Outputs: Returns a dictionary containing delivery
# counts, error counts, and delivery percentages.
def summarize(ids, expected, received):
    counts = Counter()
    counts['expected'] = len(ids)
    for test_id in ids:
        rows = received.get(test_id, [])
        if not rows:
            counts['missing'] += 1
            continue
        counts['unique_delivered'] += 1
        counts['matched_database_rows'] += len(rows)
        counts['duplicate_ids'] += len(rows) > 1
        counts['extra_duplicate_rows'] += len(rows) - 1
        bad = sum(bool(differences(expected[test_id], row)) for row in rows)
        counts['field_mismatch_rows'] += bad
        counts['field_mismatch_ids'] += bad > 0
        counts['exactly_once_correct'] += len(rows) == 1 and bad == 0
    keys = ('expected', 'unique_delivered', 'missing', 'matched_database_rows',
            'duplicate_ids', 'extra_duplicate_rows', 'field_mismatch_rows',
            'field_mismatch_ids', 'exactly_once_correct')
    result = {key: counts[key] for key in keys}
    result['delivery_percent'] = 100 * counts['unique_delivered'] / len(ids)
    result['exactly_once_correct_percent'] = 100 * counts['exactly_once_correct'] / len(ids)
    return result


#Performs a complete delivery verification for a run using replay manifests
#eve files, and central database.
#Calculates overall sensor delivery stats and identifies errors.
#Inputs: args - Parsed arguments containing databse, run id, manifest paths,
#          optional eve paths, expected alert total, and report directory
#Outputs: Return 0 if verification passes or 1 if failed
#Creates a detailed CSV and summary JSON 
def verify(args):
    if args.eve and len(args.eve) != len(args.manifest):
        raise ValueError('Provide one --eve file per --manifest, in the same order.')
    expected = {}
    for i, path in enumerate(args.manifest):
        records = load_manifest(path, args.run_id)
        if set(expected).intersection(records):
            raise ValueError('Duplicate experimental IDs across manifests.')
        if args.eve:
            check_eve(args.eve[i], records)
        expected.update(records)
    if args.expected_total is not None and len(expected) != args.expected_total:
        raise ValueError(f'Planned {args.expected_total} alerts, but manifests contain {len(expected)}.')

    received = defaultdict(list)
    unexpected = []
    for row in load_received(args.db, args.run_id):
        test_id = get_id(row['signature'])
        if test_id in expected:
            received[test_id].append(row)
        else:
            unexpected.append((test_id, row))

    overall = summarize(list(expected), expected, received)
    overall['unexpected_rows'] = len(unexpected)
    overall['unexpected_by_reported_sensor'] = dict(Counter(row['sensor_id'] for _, row in unexpected))
    overall['total_run_database_rows'] = overall['matched_database_rows'] + len(unexpected)
    sensors = sorted({record['sensor_id'] for record in expected.values()})
    by_sensor = {sensor: summarize([key for key, record in expected.items()
                                    if record['sensor_id'] == sensor], expected, received)
                 for sensor in sensors}
    passed = overall['exactly_once_correct'] == len(expected) and not unexpected
    report = {'run_id': args.run_id, 'database': str(args.db.resolve()),
              'manifests': [str(p.resolve()) for p in args.manifest],
              'eve_files': [str(p.resolve()) for p in args.eve or []],
              'eve_manifest_consistency_checked': bool(args.eve),
              'planned_total': args.expected_total, 'overall': overall,
              'by_expected_sensor': by_sensor, 'passed': passed}


    # New directory only: preserve earlier observations and reports.
    args.output.mkdir(parents=True, exist_ok=False)
    with (args.output / 'delivery_details.csv').open('x', encoding='utf-8', newline='') as file:
        columns = ['test_id', 'expected_sensor', 'actual_sensor', 'alert_id', 'received_at',
                   'status', 'matching_rows', 'mismatch_fields', 'expected_json', 'actual_json']
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        for test_id, record in expected.items():
            rows = received.get(test_id, [])
            if not rows:
                writer.writerow(dict(test_id=test_id, expected_sensor=record['sensor_id'],
                                     status='missing', matching_rows=0, expected_json=json.dumps(record)))
            for row in rows:
                bad = differences(record, row)
                status = ('duplicate_and_field_mismatch' if len(rows) > 1 and bad else
                          'duplicate' if len(rows) > 1 else 'field_mismatch' if bad else 'delivered')
                writer.writerow(dict(test_id=test_id, expected_sensor=record['sensor_id'],
                                     actual_sensor=row['sensor_id'], alert_id=row['alert_id'],
                                     received_at=row['received_at'], status=status,
                                     matching_rows=len(rows), mismatch_fields=';'.join(bad),
                                     expected_json=json.dumps(record), actual_json=json.dumps(row)))
        for test_id, row in unexpected:
            writer.writerow(dict(test_id=test_id or '', actual_sensor=row['sensor_id'],
                                 alert_id=row['alert_id'], received_at=row['received_at'],
                                 status='unexpected', actual_json=json.dumps(row)))
    with (args.output / 'delivery_summary.json').open('x', encoding='utf-8') as file:
        json.dump(report, file, indent=2)
        file.write('\n')
    #Print squick summaries to the console
    print('\n========== DELIVERY VERIFICATION ==========')
    print('Run:', args.run_id)
    print('EVE/manifest check:', 'PASSED' if args.eve else 'NOT REQUESTED')
    for label, summary in [('ALL SENSORS', overall), *by_sensor.items()]:
        print(f'\n--- {label} ---')
        for key, value in summary.items():
            print(f'{key.replace("_", " ").capitalize()}: ' +
                  (f'{value:.3f}%' if key.endswith('_percent') else str(value)))
    print('\nDelivery verification:', 'PASSED' if passed else 'FAILED')
    print('Reports:', args.output)
    return 0 if passed else 1

#Provides command line interface for experimental verification and validates config
#supports --help
#Inputs: None as function params. Accepts
# database path, run ID, manifest paths, optional EVE
# paths, expected total, and report directory.
# Outputs: Returns the verification exit code,
# or 2 if an input or processing error occurs.
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db', required=True, type=Path)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--manifest', required=True, type=Path, nargs='+')
    parser.add_argument('--eve', type=Path, nargs='+', help='Paired EVE files in manifest order')
    parser.add_argument('--expected-total', type=int, help='Planned total for all supplied manifests')
    parser.add_argument('--output', required=True, type=Path, help='New report directory')
    args = parser.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9_-]+', args.run_id):
        parser.error('Invalid run ID.')
    if args.expected_total is not None and args.expected_total <= 0:
        parser.error('Expected total must be positive.')
    try:
        return verify(args)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, sqlite3.Error) as exc:
        print(f'Verification input/error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
