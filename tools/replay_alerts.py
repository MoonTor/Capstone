# This file is the main alert generator for the final testing
#Its purpose to replay alerts at in a controlled way

import argparse
import csv
import json
import math
import re
import time
from collections import Counter, defaultdict
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path


NETWORK_FIELDS = ("src_ip", "src_port", "dest_ip", "dest_port", "proto")

# Loads and validates alert templates from the
#extracted EVE alert dataset.
# Groups alerts by signature and interleaves them
# to distribute different alert types throughout replay.
# Inputs:
#   path - Path to the alert template dataset.
# Outputs: Returns a list of validated and interleaved
# alert dictionaries.
# Raises an exception if the dataset is invalid or empty.
def load_templates(path):
    groups = defaultdict(list)

    with path.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            if not line.strip():
                continue
            event = json.loads(line)
            if (not isinstance(event, dict)
                    or event.get("event_type") != "alert"
                    or not isinstance(event.get("alert"), dict)
                    or not isinstance(event["alert"].get("signature"), str)
                    or not event["alert"]["signature"].strip()):
                raise ValueError(f"Invalid alert template on line {line_number}")
            groups[event["alert"]["signature"]].append(event)

    if not groups:
        raise ValueError("The dataset contains no alert templates.")

    # Interleave signatures instead of replaying each type in a block.
    templates = []
    for index in range(max(map(len, groups.values()))):
        for signature in sorted(groups):
            if index < len(groups[signature]):
                templates.append(groups[signature][index])
    return templates

#This is the main generator function
# Generates a controlled workload by replaying validated
# EVE alert templates at a specified generation rate.
# Assigns fresh timestamps and unique experimental
# identifiers while preserving the original templates.
# Inputs:
#   args - Parsed command-line arguments containing the
#          dataset path, EVE output path, manifest path,
#          run ID, sensor ID, generation rate, and count.
# Outputs: None. Writes generated alerts to the experimental
# EVE file and creates a CSV manifest containing the
# expected alert information for delivery verification.
# Prints generation statistics and the observed alert rate.
def replay(args):
    paths = [args.dataset.resolve(), args.output.resolve(), args.manifest.resolve()]
    if len(set(paths)) != 3:
        raise ValueError("Dataset, output and manifest must be separate files.")
    if not args.output.is_file() or args.output.stat().st_size != 0:
        raise ValueError("Create a new, empty experimental EVE file first.")
    if args.manifest.exists():
        raise FileExistsError("Manifest already exists. Use a new run directory.")

    templates = load_templates(args.dataset)
    interval = 1 / args.rate
    counts = Counter()
    first_emission = last_emission = None
    emitted = 0

    print(f"Loaded {len(templates)} alert templates")
    print(f"Run: {args.run_id}; sensor: {args.sensor_id}")
    print(f"Target: {args.count} alerts at {args.rate:g} alerts/sec")

    with args.manifest.open("x", newline="", encoding="utf-8") as manifest, \
            args.output.open("a", encoding="utf-8") as eve:
        writer = csv.DictWriter(manifest, fieldnames=[
            "test_id", "sensor_id", "timestamp", "original_signature", "expected_json"
        ])
        writer.writeheader()
        manifest.flush()
        next_due = time.monotonic()

        for sequence in range(1, args.count + 1):
            event = deepcopy(templates[(sequence - 1) % len(templates)])
            original = event["alert"]["signature"]
            test_id = f"EXP:{args.run_id}:{args.sensor_id}:{sequence:06d}"
            event["alert"]["signature"] = f"{original} [{test_id}]"

            time.sleep(max(0, next_due - time.monotonic()))
            emission_time = time.monotonic()
            # Do not issue catch-up bursts if the generator falls behind.
            next_due = emission_time + interval
            event["timestamp"] = datetime.now(timezone.utc).isoformat(timespec="microseconds")

            expected = {field: event.get(field) for field in NETWORK_FIELDS}
            expected.update({
                "sensor_id": args.sensor_id,
                "timestamp": event["timestamp"],
                "signature": event["alert"]["signature"],
                "category": event["alert"].get("category"),
                "severity": event["alert"].get("severity"),
            })

            #Flush both EVE file and amnifest after each write
            eve.write(json.dumps(event) + "\n")
            eve.flush()
            writer.writerow({
                "test_id": test_id,
                "sensor_id": args.sensor_id,
                "timestamp": event["timestamp"],
                "original_signature": original,
                "expected_json": json.dumps(expected),
            })
            manifest.flush()

            if first_emission is None:
                first_emission = emission_time
            last_emission = emission_time
            emitted += 1
            counts[original] += 1

            if emitted % 100 == 0 or emitted == args.count:
                print(f"Generated {emitted}/{args.count} alerts", flush=True)

    #PRint stuff to terminal for review
    print("\n========== REPLAY COMPLETE ==========")
    print("Alerts emitted:", emitted)
    if emitted > 1:
        elapsed = last_emission - first_emission
        print(f"First-to-last emission duration: {elapsed:.3f} seconds")
        print(f"Observed emission rate: {(emitted - 1) / elapsed:.3f} alerts/sec")
    for signature, count in counts.items():
        print(f"{count:>6}  {signature}")
    print("EVE output:", args.output)
    print("Manifest:", args.manifest)

# Provides the command-line interface for controlled
# alert replay and validates the supplied arguments.
# Ensures the generation rate and alert count are valid
# and that experimental identifiers use permitted characters.
# Inputs: None as function parameters. Accepts dataset,
# output, manifest, run ID, sensor ID, rate, and count
# through command-line arguments.
# Outputs: None. Calls replay() with the validated
# experimental configuration.
def main():
    parser = argparse.ArgumentParser(description="Replay controlled EVE alert workloads.")
    parser.add_argument("--dataset", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--sensor-id", required=True)
    parser.add_argument("--rate", required=True, type=float)
    parser.add_argument("--count", required=True, type=int)
    args = parser.parse_args()

    if not math.isfinite(args.rate) or args.rate <= 0 or args.count <= 0:
        parser.error("Rate and count must be positive, and rate must be finite.")
    for value in (args.run_id, args.sensor_id):
        if not re.fullmatch(r"[A-Za-z0-9_-]+", value):
            parser.error("Run and sensor IDs may contain letters, digits, _ and - only.")
    replay(args)


if __name__ == "__main__":
    main()
