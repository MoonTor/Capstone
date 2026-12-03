# THis file is responsible for managing the sensors local SQLite database.
# Provides database functions to be used by the agent

import sqlite3
import json
from pathlib import Path
from contextlib import closing

DB_PATH = Path(__file__).resolve().parent / "alert_queue.db"

#Function to initialize the queue system
# Initializes the local SQLite database used for
# persistent alert storage and reader checkpoints.
# Creates both tables if they do not already exist.
# Inputs: None. Uses the configured DB_PATH.
# Outputs: None. Initializes the database without
# overwriting existing records
def initialize_queue():
	with sqlite3.connect(DB_PATH) as conn:
		conn.execute("""
			CREATE TABLE IF NOT EXISTS pending_alerts (
				alert_id TEXT PRIMARY KEY,
				payload_json TEXT NOT NULL,
				queued_at TEXT DEFAULT CURRENT_TIMESTAMP
			)
		""")

		#Store the last processed position in the EVE JSON file
		conn.execute("""
			CREATE TABLE IF NOT EXISTS reader_state (
				source_path TEXT PRIMARY KEY,
				device INTEGER NOT NULL,
				inode INTEGER NOT NULL,
				offset INTEGER NOT NULL
			)
		""")

# Retrieve the last saved EVE JSON reader position
# Inputs:
#   source_path - Path of the source EVE file.
# Outputs: Returns a tuple containing the device ID,
# inode number, and saved byte offset, or None if
# no checkpoint exists for the source file.
def get_reader_state(source_path):
	with closing(sqlite3.connect(DB_PATH)) as conn:
		row = conn.execute("""
			SELECT device, inode, offset
			FROM reader_state
			WHERE source_path = ?
		""", (str(source_path),)).fetchone()

	return row

# Update the reader last saved position into a checkpoint
# Internal helper function that inserts or updates
# the saved reader checkpoint for an EVE file.
# Uses an existing database connection so the update
# can participate in the caller's transaction.
# Inputs:
#   conn - Active SQLite database connection.
#   source_path - Path of the source EVE file.
#   device - Device identifier of the file.
#   inode - Inode number identifying the file.
#   offset - Current byte position in the file.
# Output: None. Updates the reader_state table
# without independently committing the transaction.
def _update_reader_state(conn, source_path, device, inode, offset):
	conn.execute("""
		INSERT INTO reader_state (source_path, device, inode, offset)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(source_path) DO UPDATE SET
			device = excluded.device,
			inode = excluded.inode,
			offset = excluded.offset
	""", (str(source_path), device, inode, offset))

#Save a reader checkpoint
# Saves a standalone reader checkpoint using a
# dedicated SQLite connection and transaction.
# Used when reader progress needs to be saved
# without inserting a new alert.
# Inputs: source_path - Path of the source EVE file.
#   device - Device identifier of the file.
#   inode - Inode number identifying the file.
#   offset - Current byte position in the file.
# Outputs: None. Persists the reader checkpoint
# in the local database.
def save_reader_state(source_path, device, inode, offset):
	with closing(sqlite3.connect(DB_PATH, timeout=10)) as conn:
		with conn:
			_update_reader_state(
				conn, source_path, device, inode, offset
			)


#New function that stores an alert and checkpoint in the same transaction
# Prevents inconsistencies between alert storage and
# reader progress during an interrupted transaction.
# Inputs:
#   alert - Dictionary containing the alert and its UUID.
#   source_path - Path of the source EVE file.
#   device - Device identifier of the file.
#   inode - Inode number identifying the file.
#   offset - Byte position following the processed alert.
# Outputs: Returns True if a new alert was inserted,
# or False if its UUID already exists in the queue.
# The reader checkpoint is updated in either case
# when the transaction succeeds.
def enqueue_alert_and_checkpoint(alert, source_path, device, inode, offset):
	alert_id = alert["alert_id"]
	payload = json.dumps(alert)

	with closing(sqlite3.connect(DB_PATH, timeout=10)) as conn:
		with conn:
		
			#Insert the alert into the local queue
			cursor = conn.execute("""
				INSERT OR IGNORE INTO pending_alerts
				(alert_id, payload_json)
				VALUES (?, ?)
			""", (alert_id, payload))

			#Update the reader position in the same process
			_update_reader_state(conn, source_path, device, inode, offset)

			inserted = cursor.rowcount == 1

		return inserted


#Function to enqueue alerts into the buffer (old and not used rn)
def enqueue_alert(alert):
	alert_id = alert["alert_id"]
	payload = json.dumps(alert)

	with closing(sqlite3.connect(DB_PATH)) as conn:
		with conn:
			cursor = conn.execute("""
				INSERT OR IGNORE INTO pending_alerts
				(alert_id, payload_json)
				VALUES (?, ?)
			""", (alert_id, payload))
			
			return cursor.rowcount == 1

#Function to query the alerts in the queue
# Retrieves pending alerts from the persistent queue
# in oldest-first order for attempted transmission.
# Converts stored JSON payloads into Python dictionaries.
# Inputs: limit - Optional maximum number of alerts to retrieve.
#           If None, all pending alerts are retrieved.
# Outputs: Returns a list of pending alert dictionaries,
#or an empty list if no alerts are queued.
#Does not remove alerts from the database
def get_pending_alerts(limit=None):
	with closing(sqlite3.connect(DB_PATH)) as conn:

		if limit is None:
			rows = conn.execute("""
				SELECT payload_json
				FROM pending_alerts
				ORDER BY queued_at ASC, rowid ASC
			""").fetchall()

		else:
			rows = conn.execute("""
				SELECT payload_json
				FROM pending_alerts
				ORDER BY queued_at ASC, rowid ASC
				LIMIT ?
			""", (limit,)).fetchall()

	return [json.loads(row[0]) for row in rows]

#Function to dequeue alerts
# Removes a specified alert from the persistent queue.
# Called by the background sender following successful
# acknowledgment from the central server.
# Input: alert_id - Unique identifier of the alert to remove.
# Outputs: Returns True if the alert was removed,
# or false if the alert ID was not found.
def remove_alert(alert_id):
	with closing(sqlite3.connect(DB_PATH)) as conn:
		with conn:
			cursor = conn.execute("""
				DELETE FROM pending_alerts
				WHERE alert_id = ?
			""", (alert_id,))
			
			return cursor.rowcount == 1


if __name__ == "__main__":
	initialize_queue()
	print("Local alert queue initialized.")
