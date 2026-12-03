#This tool was created to help prepare the custom dataset in testing
#Its purpose is to extract Suricata Alerts from the EVE file 

import argparse
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

# Extracts alert records from a Suricata EVE JSON file
# while excluding non-alert events.
# Sorts the extracted alerts chronologically and writes
# them to a separate dataset file.
# Inputs:input_path - Path to the original EVE JSON file.
#   output_path - Destination path for the alert dataset.
# Outputs: None. Creates the extracted dataset and prints
# statistics regarding its contents.
# Prevents overwriting an existing output file.
def extract_alerts(input_path, output_path):
    alerts = []
    total_events = 0

    with open(input_path, "r", encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):

            if not line.strip():
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                raise ValueError(
                    f"Invalid JSON on line {line_number}"
                )

            total_events += 1

            if event.get("event_type") == "alert":
                alerts.append(event)

    if not alerts:
        raise ValueError("No alert records found.")

    alerts.sort(
        key=lambda event: datetime.fromisoformat(
            event["timestamp"]
        )
    )

    with open(output_path, "x", encoding="utf-8") as output:
        for alert in alerts:
            output.write(json.dumps(alert) + "\n")

    signatures = Counter(
        alert["alert"]["signature"] for alert in alerts
    )

    protocols = Counter(
        alert.get("proto", "Missing") for alert in alerts
    )

    categories = Counter(
        alert["alert"].get("category", "Missing")
        for alert in alerts
    )

    severities = Counter(
        alert["alert"].get("severity", "Missing")
        for alert in alerts
    )

    #Terminal print to review stuff
    print("\n========== DATASET EXTRACTION ==========")
    print("Total EVE events:", total_events)
    print("Extracted alerts:", len(alerts))
    print("Excluded events:", total_events - len(alerts))

    for heading, counts in [
        ("Signatures", signatures),
        ("Protocols", protocols),
        ("Categories", categories),
        ("Severities", severities)
    ]:
        print(f"\n{heading}:")
        for value, count in counts.most_common():
            print(f"{count:>6}  {value}")

    print("\nDataset saved to:", output_path)

# Provides the command-line interface for the dataset extraction tool and 
#parses the required file paths.
# Inputs: None as function parameters. Accepts the
# --input and --output command-line arguments.
# Outputs: None. Calls extract_alerts() using the
#supplied input and output paths.
def main():
    parser = argparse.ArgumentParser(
        description="Extract alert records from Suricata EVE JSON."
    )

    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)

    args = parser.parse_args()

    extract_alerts(args.input, args.output)


if __name__ == "__main__":
    main()
