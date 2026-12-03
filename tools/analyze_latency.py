#This tool is used to analyze alert forwarding latency by comparing the original EVE timestamps
#    against the central server's receipt timestamp
import sqlite3
import csv
import argparse
import statistics
import math

from datetime import datetime, timezone
from pathlib import Path
from contextlib import closing


# Convert a timestamp into a timezone-aware UTC datetime
#Input: value - timestamp
#OUtput: the UTC time
def parse_timestamp(value):

    parsed = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if parsed.tzinfo is None:
        raise ValueError("Timestamp has no timezone")

    return parsed.astimezone(timezone.utc)


# Format timestamps to match the server database
#Input: value - timestamps
#Output: server formatted timestamp
def database_timestamp(value):

    return value.isoformat(
        timespec="milliseconds"
    ).replace("+00:00", "Z")


# Retrieve alerts received during an experiment
# Inputs:
#   db_path - Path to the central SQLite database.
#   start - Inclusive beginning of the observation window.
#   end - Exclusive end of the observation window.
# Outputs: Returns a list of database rows containing
# alert IDs, sensor IDs, generation timestamps,
# and receipt timestamps ordered by receipt time.
def get_alerts(db_path, start, end):

    database_uri = db_path.resolve().as_uri() + "?mode=ro"

    with closing(sqlite3.connect(
        database_uri, uri=True
    )) as conn:

        rows = conn.execute("""
            SELECT
                alert_id,
                sensor_id,
                timestamp,
                received_at
            FROM alerts
            WHERE received_at >= ?
                AND received_at < ?
            ORDER BY received_at
        """, (
            database_timestamp(start),
            database_timestamp(end)
        )).fetchall()

    return rows


# Calculate a percentile using the nearest-rank method
#USed to calculate the P95 nad P99 forwarding latency
# Inputs:
#   values - Nonempty collection of numerical measurements.
#   percent - Desired percentile between 0 exclusive
#             and 100 inclusive.
# Outputs: Returns the measurement at the calculated
# percentile rank.
def percentile(values, percent):

    ordered = sorted(values)

    index = math.ceil(
        (percent / 100) * len(ordered)
    ) - 1

    return ordered[index]


# Print readable statistics to the window
# Inputs:
#   label - Name identifying the measurement group.
#   values - Collection of latency measurements in ms.
# Outputs: None.
def print_summary(label, values):

    print(f"\n--- {label} ---")

    if not values:
        print("No valid latency measurements")
        return

    print(f"Alert count:        {len(values)}")
    print(f"Minimum latency:    {min(values):.3f} ms")
    print(f"Average latency:    {statistics.mean(values):.3f} ms")
    print(f"Median latency:     {statistics.median(values):.3f} ms")
    print(f"P95 latency:        {percentile(values, 95):.3f} ms")
    print(f"P99 latency:        {percentile(values, 99):.3f} ms")
    print(f"Maximum latency:    {max(values):.3f} ms")

    if len(values) > 1:
        print(
            f"Standard deviation: "
            f"{statistics.stdev(values):.3f} ms"
        )
    else:
        print("Standard deviation: N/A")


# Main latency analysis function
#Calculates alert forwarding latency for records in the experiemntal window
#Identifies invalid or negative latenct and previous alerts
# Inputs:
#   db_path - Path to the central SQLite database.
#   output_path - Destination CSV file.
#   start - Beginning of the observation window.
#   end - End of the observation window.
# Outputs: None. Creates a CSV containing individual
# latency measurements and measurement statuses.
# Prints overall and per-sensor descriptive statistics
# using valid latency measurements.
def analyze_latency(db_path, output_path, start, end):

    alerts = get_alerts(db_path, start, end)

    all_latencies = []
    sensor_latencies = {}

    negative_count = 0
    invalid_count = 0
    pre_experiment_count = 0

    output_path.parent.mkdir(
        parents=True, exist_ok=True
    )

    with open(output_path, "x", newline="") as file:

        writer = csv.writer(file)

        writer.writerow([
            "alert_id",
            "sensor_id",
            "alert_timestamp",
            "received_at",
            "latency_ms",
            "measurement_status"
        ])

        for alert_id, sensor_id, timestamp, received_at in alerts:

            latency_ms = None
            status = "valid"

            try:

                alert_time = parse_timestamp(timestamp)
                server_time = parse_timestamp(received_at)

                latency_ms = (
                    server_time - alert_time
                ).total_seconds() * 1000

                if latency_ms < 0:

                    status = "negative_latency"
                    negative_count += 1

                elif alert_time < start:

                    status = "pre_experiment"
                    pre_experiment_count += 1

                else:

                    all_latencies.append(latency_ms)

                    sensor_latencies.setdefault(
                        sensor_id, []
                    ).append(latency_ms)

            except (ValueError, TypeError, AttributeError):

                status = "invalid_timestamp"
                invalid_count += 1

            writer.writerow([
                alert_id,
                sensor_id,
                timestamp,
                received_at,
                round(latency_ms, 3)
                if latency_ms is not None else None,
                status
            ])

    print("\n========== LATENCY ANALYSIS ==========")

    print(f"Experiment start: {start}")
    print(f"Experiment end:   {end}")

    print(f"Total alerts retrieved: {len(alerts)}")
    print(f"Valid measurements:     {len(all_latencies)}")
    print(f"Negative latencies:     {negative_count}")
    print(f"Invalid timestamps:     {invalid_count}")
    print(f"Pre-experiment alerts:   {pre_experiment_count}")

    # Overall performance
    print_summary("ALL SENSORS", all_latencies)

    # Individual sensor performance
    for sensor_id, values in sorted(sensor_latencies.items()):

        print_summary(sensor_id, values)

    print(f"\nResults saved to: {output_path}")


# Command-line configuration
# Accepts the database path, output path, and observation
# window timestamps before invoking analyze_latency().
if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="Analyze NIDS alert latency"
    )

    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--start", required=True)
    parser.add_argument("--end", required=True)

    args = parser.parse_args()

    try:
        start = parse_timestamp(args.start)
        end = parse_timestamp(args.end)

    except ValueError as error:
        parser.error(str(error))

    if end <= start:
        parser.error("End time must be after start time")

    analyze_latency(
        args.db,
        args.output,
        start,
        end
    )
