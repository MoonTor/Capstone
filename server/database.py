#This is the main database script to handles permanent alert storage,
#PRevents duplicates, heartbeat records, and sensor availability
import sqlite3
from pathlib import Path
from contextlib import closing
from datetime import datetime, timezone

#Store the database next to the server code inside /data
DB_PATH = Path(__file__).resolve().parent / "data" / "alerts.db"


# Initializes the central SQLite database by creating
# the data directory, alerts table, heartbeat table,
# and sensor/timestamp index if they do not exist.
# Inputs:None. Uses DB_PATH for the database location.
# Outputs: None. Initializes database structures
# without overwriting existing records.
def initialize_database():
	# Create the data directory if it doesn't exist
	DB_PATH.parent.mkdir(parents=True, exist_ok=True)

	# Connect to SQLite to make the alerts table
	with closing(sqlite3.connect(DB_PATH)) as conn:
		with conn:
			conn.execute("""
				CREATE TABLE IF NOT EXISTS alerts (
					alert_id TEXT PRIMARY KEY NOT NULL,
					sensor_id TEXT NOT NULL,
					timestamp TEXT NOT NULL,
					src_ip TEXT,
					src_port INTEGER,
					dest_ip TEXT,
					dest_port INTEGER,
					proto TEXT,
					signature TEXT NOT NULL,
					category TEXT,
					severity INTEGER,
					received_at TEXT NOT NULL DEFAULT (
						strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
					)
				)
			""")
			
			# Create an index for filtering
			conn.execute("""
				CREATE INDEX IF NOT EXISTS idx_alerts_sensor_timestamp
				ON alerts (sensor_id, timestamp)
			""")

			# Create heartbeats table
			conn.execute("""
				CREATE TABLE IF NOT EXISTS sensor_heartbeats (
					sensor_id TEXT PRIMARY KEY,
					last_seen_at TEXT NOT NULL,
					heartbeat_count INTEGER NOT NULL DEFAULT 0
				)
			""")

# Stores an incoming alert in the central database.
# Uses the alert ID as the primary key to prevent
# duplicate records from being inserted.
# Inputs:
#   alert - Dictionary containing the alert details
#           and its assigned unique identifier.
# Outputs: Returns True if the alert was inserted,
# or False if the alert ID already exists.
# Existing alert records remain unchanged.
def save_alert(alert:dict):
	with closing(sqlite3.connect(DB_PATH)) as conn:
		with conn:
			cursor = conn.execute("""
				INSERT INTO alerts (
					alert_id, sensor_id, timestamp,
					src_ip, src_port, dest_ip, dest_port,
					proto, signature, category, severity
				)
				VALUES (
					:alert_id, :sensor_id, :timestamp,
					:src_ip, :src_port, :dest_ip, :dest_port,
					:proto, :signature, :category, :severity
				)
				ON CONFLICT(alert_id) DO NOTHING
			""", alert)

			# Return boolean for if alert was successfully inserted
			return cursor.rowcount == 1



#This function saves incoming heartbeat pulses from the sensors
#USes the central servers UTC timestamp
#INputs: sensor_id- Unique identifier of the reporting sensors.
#Outputs: Returns the timestamp of the heartbeat
def save_heartbeat(sensor_id: str) -> str:
	#Record the time the server received heartbeat
	received_at = datetime.now(timezone.utc).isoformat(
		timespec="milliseconds"
	).replace("+00:00", "Z")

	with closing(sqlite3.connect(DB_PATH)) as conn:
		with conn:
			conn.execute("""
				INSERT INTO sensor_heartbeats (
					sensor_id, last_seen_at, heartbeat_count
				)
				VALUES (?, ?, 1)
				ON CONFLICT(sensor_id) DO UPDATE SET
					last_seen_at = excluded.last_seen_at,
					heartbeat_count = heartbeat_count + 1
			""", (sensor_id, received_at))

	return received_at


#This function gets the sensor status by querying the last known heartbeat
#Based of the assigned time interval the sensor status may be deemed "offline"
# Inputs:
#   sensor_id - Identifier of the sensor being queried.
# Outputs: Returns a dictionary containing the sensor's
# status, latest heartbeat timestamp, elapsed time,
# and heartbeat count when available.
#Returns an unknown status if no heartbeat record exists.
def get_sensor_status(sensor_id: str):
	with closing(sqlite3.connect(DB_PATH)) as conn:
		row = conn.execute("""
			SELECT last_seen_at, heartbeat_count
			FROM sensor_heartbeats
			WHERE sensor_id = ?
		""", (sensor_id,)).fetchone()

	if row is None:
		return {
			"sensor_id": sensor_id,
			"status": "unknown",
			"last_seen_at": None
		}

	last_seen_at, heartbeat_count = row

	#Convert stored timestamp into datetime object
	last_seen = datetime.fromisoformat(
		last_seen_at.replace("Z", "+00:00")
	)

	#Calculate time from last heartbeat
	now = datetime.now(timezone.utc)
	elapsed = (now - last_seen).total_seconds()

	#Determine status (currently 90 seconds to be considered offline)
	status = "online" if elapsed <= 90 else "offline"

	return {
		"sensor_id": sensor_id,
		"status": status,
		"last_seen_at": last_seen_at,
		"seconds_since_heartbeat": round(elapsed, 2),
		"heartbeat_count": heartbeat_count
	}

#Retrieve alert stats for dashboard
#Inputs: none
# OUtputs: Returns a dictionary containing the total alert and severity count
def get_alert_statistics():
	with closing(sqlite3.connect(DB_PATH)) as conn:
		row = conn.execute("""
			SELECT
				COUNT(*) as total_alerts,
				COUNT(CASE WHEN severity = 1 THEN 1 END)
					AS high_severity_alerts
			FROM alerts
		""").fetchone()

	return {
		"total_alerts": row[0],
		"high_severity_alerts": row[1]
		}

#Retrive the most recent alerts
# Orders alerts by receipt timestamp and converts
# the selected database records into dictionaries.
#Inputs: limit - Max number of alert to retrieve. Default 10
# Output: Returns a list of recent alert dictionaries. 
def get_recent_alerts(limit=10):
	with closing(sqlite3.connect(DB_PATH)) as conn:
		rows = conn.execute("""
			SELECT
				alert_id,
				sensor_id,
				timestamp,
				received_at,
				signature,
				category,
				severity
			FROM alerts
			ORDER BY received_at DESC, rowid DESC
			LIMIT ?
		""", (limit,)).fetchall()

	alerts = []

	for row in rows:
		alerts.append({
			"alert_id": row[0],
			"sensor_id": row[1],
			"timestamp": row[2],
			"received_at": row[3],
			"signature": row[4],
			"category": row[5],
			"severity": row[6]
		})

	return alerts



# Main
if __name__ == "__main__":
	initialize_database()
	print(f"Database initialized at: {DB_PATH}")
