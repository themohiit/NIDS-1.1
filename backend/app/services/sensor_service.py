from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from typing import Any
import hashlib
import ipaddress
import json
import os
import secrets
import sqlite3
import uuid

import pandas as pd


class SensorStore:
    """Small SQLite-backed sensor registry and event store for the MVP."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        # Lock serialises all write operations so that the SQLite WAL mode
        # handles concurrent reads safely without connection-thread conflicts.
        self.lock = Lock()
        self._init_db()

    def _connect(self):
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        # WAL mode allows concurrent reads alongside a single write.
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_db(self):
        with self.lock, self._connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS sensors (
                    sensor_id TEXT PRIMARY KEY, site_name TEXT NOT NULL,
                    hostname TEXT, api_key_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'offline',
                    created_at TEXT NOT NULL, last_seen TEXT, flows_seen INTEGER NOT NULL DEFAULT 0,
                    operating_system TEXT, local_ips_json TEXT, interfaces_json TEXT
                );
                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY, sensor_id TEXT NOT NULL, site_name TEXT NOT NULL,
                    observed_at TEXT NOT NULL, source_ip TEXT, destination_ip TEXT,
                    source_port INTEGER, destination_port INTEGER, protocol TEXT,
                    prediction TEXT NOT NULL, confidence REAL NOT NULL, is_attack INTEGER NOT NULL,
                    features_json TEXT NOT NULL,
                    FOREIGN KEY(sensor_id) REFERENCES sensors(sensor_id)
                );
                CREATE INDEX IF NOT EXISTS idx_events_observed ON events(observed_at DESC);
                CREATE INDEX IF NOT EXISTS idx_events_sensor ON events(sensor_id);
            ''')
            sensor_columns = {row['name'] for row in db.execute('PRAGMA table_info(sensors)')}
            for name in ('operating_system', 'local_ips_json', 'interfaces_json'):
                if name not in sensor_columns:
                    db.execute(f'ALTER TABLE sensors ADD COLUMN {name} TEXT')
            db.execute('''
                CREATE TABLE IF NOT EXISTS devices (
                    device_id TEXT PRIMARY KEY, device_name TEXT NOT NULL,
                    ip_address TEXT UNIQUE, hostname TEXT,
                    operating_system TEXT, description TEXT, sensor_id TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL, legacy_site_name TEXT,
                    FOREIGN KEY(sensor_id) REFERENCES sensors(sensor_id)
                )
            ''')
            device_columns = {row['name'] for row in db.execute('PRAGMA table_info(devices)')}
            if 'legacy_site_name' not in device_columns:
                db.execute('ALTER TABLE devices ADD COLUMN legacy_site_name TEXT')
            # Preserve existing sensor identities and event relationships while
            # making legacy registrations visible in the device workspace.
            legacy_sensors = db.execute(
                'SELECT sensor_id, site_name, hostname, created_at FROM sensors '
                "WHERE status != 'removed' AND sensor_id NOT IN "
                '(SELECT sensor_id FROM devices)'
            ).fetchall()
            for sensor in legacy_sensors:
                db.execute(
                    'INSERT INTO devices(device_id, device_name, ip_address, hostname, '
                    'sensor_id, created_at, legacy_site_name) VALUES (?, ?, ?, ?, ?, ?, ?)',
                    (
                        'dev_' + uuid.uuid4().hex,
                        sensor['hostname'] or sensor['site_name'],
                        None,
                        sensor['hostname'],
                        sensor['sensor_id'],
                        sensor['created_at'],
                        sensor['site_name'],
                    ),
                )
            # Existing rows may already have been backfilled by an earlier
            # version of this migration; prefer their observed hostname once.
            db.execute('''
                UPDATE devices
                SET device_name=COALESCE(
                        NULLIF((SELECT hostname FROM sensors WHERE sensor_id=devices.sensor_id), ''),
                        device_name
                    ),
                    legacy_site_name=(
                        SELECT site_name FROM sensors WHERE sensor_id=devices.sensor_id
                    )
                WHERE ip_address IS NULL AND legacy_site_name IS NULL
            ''')

    @staticmethod
    def _hash(key: str) -> str:
        return hashlib.sha256(key.encode()).hexdigest()

    def register(self, site_name: str, hostname: str | None):
        sensor_id = 'sns_' + secrets.token_urlsafe(12)
        api_key = 'nids_' + secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc).isoformat()
        with self.lock, self._connect() as db:
            db.execute(
                'INSERT INTO sensors(sensor_id, site_name, hostname, api_key_hash, status, created_at) '
                'VALUES (?, ?, ?, ?, ?, ?)',
                (sensor_id, site_name, hostname, self._hash(api_key), 'offline', now),
            )
        return {'sensor_id': sensor_id, 'api_key': api_key, 'site_name': site_name, 'created_at': now}

    def create_device(
        self,
        device_name: str,
        ip_address: str,
        hostname: str | None,
        operating_system: str,
        description: str | None,
    ):
        address = str(ipaddress.ip_address(ip_address))
        sensor_id = 'sns_' + secrets.token_urlsafe(12)
        api_key = 'nids_' + secrets.token_urlsafe(32)
        device_id = 'dev_' + uuid.uuid4().hex
        now = datetime.now(timezone.utc).isoformat()
        try:
            with self.lock, self._connect() as db:
                db.execute(
                    'INSERT INTO sensors(sensor_id, site_name, hostname, api_key_hash, '
                    'status, created_at, operating_system) VALUES (?, ?, ?, ?, ?, ?, ?)',
                    (
                        sensor_id, device_name, hostname, self._hash(api_key),
                        'offline', now, operating_system,
                    ),
                )
                db.execute(
                    'INSERT INTO devices(device_id, device_name, ip_address, hostname, '
                    'operating_system, description, sensor_id, created_at) '
                    'VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                    (
                        device_id, device_name, address, hostname, operating_system,
                        description, sensor_id, now,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            if 'devices.ip_address' in str(exc):
                raise ValueError('A device with this IP address already exists.') from exc
            raise
        return {
            'device': self.get_device(device_id),
            'api_key': api_key,
        }

    def authenticate(self, api_key: str):
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM sensors WHERE api_key_hash=? AND status != 'removed'",
                (self._hash(api_key),),
            ).fetchone()
        return dict(row) if row else None

    def heartbeat(
        self,
        sensor_id: str,
        hostname: str | None = None,
        operating_system: str | None = None,
        local_ips: list[str] | None = None,
        interfaces: list[dict[str, Any]] | None = None,
    ):
        now = datetime.now(timezone.utc).isoformat()
        with self.lock, self._connect() as db:
            db.execute(
                "UPDATE sensors SET status='online', last_seen=?, "
                "hostname=COALESCE(?, hostname), "
                "operating_system=COALESCE(?, operating_system), "
                "local_ips_json=COALESCE(?, local_ips_json), "
                "interfaces_json=COALESCE(?, interfaces_json) "
                "WHERE sensor_id=?",
                (
                    now, hostname, operating_system,
                    json.dumps(local_ips) if local_ips is not None else None,
                    json.dumps(interfaces) if interfaces is not None else None,
                    sensor_id,
                ),
            )
            db.execute(
                'UPDATE devices SET hostname=COALESCE(?, hostname), '
                'operating_system=COALESCE(?, operating_system) WHERE sensor_id=?',
                (hostname, operating_system, sensor_id),
            )
        return now

    def save_events(
        self,
        sensor: dict[str, Any],
        rows: list[dict[str, Any]],
        predictions: list[str],
        confidences: list[float],
    ):
        now = datetime.now(timezone.utc).isoformat()
        saved = []
        with self.lock, self._connect() as db:
            for row, prediction, confidence in zip(rows, predictions, confidences):
                event_id = 'evt_' + secrets.token_urlsafe(10)
                event = {
                    'event_id': event_id,
                    'sensor_id': sensor['sensor_id'],
                    'site_name': sensor['site_name'],
                    'observed_at': str(row.get('Timestamp') or now),
                    'source_ip': row.get('Source IP'),
                    'destination_ip': row.get('Destination IP'),
                    'source_port': _int_or_none(row.get('Source Port')),
                    'destination_port': _int_or_none(row.get('Destination Port')),
                    'protocol': str(row.get('Protocol', 'unknown')),
                    'prediction': prediction,
                    'confidence': float(confidence),
                    'is_attack': int(prediction.lower() != 'benign'),
                    'features_json': json.dumps(row, default=str),
                }
                # Use an explicit named-column INSERT to be robust against any
                # future change in dict key ordering or schema evolution.
                db.execute(
                    '''INSERT INTO events (
                        event_id, sensor_id, site_name, observed_at,
                        source_ip, destination_ip, source_port, destination_port,
                        protocol, prediction, confidence, is_attack, features_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                    (
                        event['event_id'], event['sensor_id'], event['site_name'],
                        event['observed_at'], event['source_ip'], event['destination_ip'],
                        event['source_port'], event['destination_port'], event['protocol'],
                        event['prediction'], event['confidence'], event['is_attack'],
                        event['features_json'],
                    ),
                )
                saved.append({k: v for k, v in event.items() if k != 'features_json'})
            db.execute(
                'UPDATE sensors SET status=?, last_seen=?, flows_seen=flows_seen+? WHERE sensor_id=?',
                ('online', now, len(rows), sensor['sensor_id']),
            )
        return saved

    def dashboard(self):
        with self._connect() as db:
            sensors = [
                dict(r) for r in db.execute(
                    'SELECT sensor_id, site_name, hostname, status, created_at, last_seen, flows_seen '
                    "FROM sensors WHERE status != 'removed' ORDER BY created_at DESC"
                )
            ]
            events = [
                dict(r) for r in db.execute(
                    'SELECT event_id, sensor_id, site_name, observed_at, source_ip, destination_ip, '
                    'source_port, destination_port, protocol, prediction, confidence, is_attack '
                    'FROM events ORDER BY rowid DESC LIMIT 100'
                )
            ]
            totals = db.execute(
                'SELECT COUNT(*) total, SUM(is_attack) attacks FROM events'
            ).fetchone()
        for sensor in sensors:
            last = sensor.get('last_seen')
            sensor['status'] = 'online' if self._online_status(last) == 'online' else 'offline'
        return {
            'sensors': sensors,
            'events': events,
            'summary': {
                'registered_sensors': len(sensors),
                'online_sensors': sum(s['status'] == 'online' for s in sensors),
                'flows_analyzed': int(totals['total'] or 0),
                'attacks_detected': int(totals['attacks'] or 0),
            },
        }

    @staticmethod
    def _online_status(last_seen: str | None) -> str:
        if not last_seen:
            return 'pending'
        try:
            seen_at = datetime.fromisoformat(last_seen)
            if seen_at.tzinfo is None:
                seen_at = seen_at.replace(tzinfo=timezone.utc)
            return 'online' if (datetime.now(timezone.utc) - seen_at).total_seconds() < 90 else 'offline'
        except (TypeError, ValueError):
            return 'offline'

    @staticmethod
    def _device_from_row(row: sqlite3.Row) -> dict[str, Any]:
        device = dict(row)
        device['hostname'] = device.get('sensor_hostname') or device.get('hostname')
        device['operating_system'] = device.get('sensor_operating_system') or device.get('operating_system')
        device['status'] = SensorStore._online_status(device.get('last_seen'))
        device['local_ips'] = json.loads(device.pop('local_ips_json') or '[]')
        device['interfaces'] = json.loads(device.pop('interfaces_json') or '[]')
        device.pop('sensor_hostname', None)
        device.pop('sensor_operating_system', None)
        return device

    @staticmethod
    def _device_select(db: sqlite3.Connection, device_id: str | None = None):
        query = '''
            SELECT d.device_id, d.device_name, d.ip_address, d.hostname,
                   d.operating_system, d.description, d.sensor_id, d.created_at,
                   s.hostname AS sensor_hostname, s.operating_system AS sensor_operating_system,
                   s.status AS sensor_status, s.last_seen, s.flows_seen,
                   s.local_ips_json, s.interfaces_json
            FROM devices d JOIN sensors s ON s.sensor_id=d.sensor_id
        '''
        if device_id is not None:
            return db.execute(query + ' WHERE d.device_id=?', (device_id,)).fetchone()
        return db.execute(query + ' ORDER BY d.created_at DESC').fetchall()

    @staticmethod
    def _device_event_stats(db: sqlite3.Connection, device: dict[str, Any]):
        row = db.execute(
            '''SELECT COUNT(*) AS total_flows,
                      COALESCE(SUM(is_attack), 0) AS threats,
                      COALESCE(SUM(UPPER(protocol) IN ('TCP', '6')), 0) AS tcp_flows,
                      COALESCE(SUM(UPPER(protocol) IN ('UDP', '17')), 0) AS udp_flows
               FROM events WHERE sensor_id=?''',
            (device['sensor_id'],),
        ).fetchone()
        has_events = int(row['total_flows']) > 0
        local_ips = sorted(set(device['local_ips'] + ([device['ip_address']] if device['ip_address'] else [])))
        incoming = outgoing = unique_remote_ips = None
        if local_ips and has_events:
            marks = ','.join('?' for _ in local_ips)
            incoming = db.execute(
                f'SELECT COUNT(*) FROM events WHERE sensor_id=? AND destination_ip IN ({marks}) '
                f'AND (source_ip IS NULL OR source_ip NOT IN ({marks}))',
                (device['sensor_id'], *local_ips, *local_ips),
            ).fetchone()[0]
            outgoing = db.execute(
                f'SELECT COUNT(*) FROM events WHERE sensor_id=? AND source_ip IN ({marks}) '
                f'AND (destination_ip IS NULL OR destination_ip NOT IN ({marks}))',
                (device['sensor_id'], *local_ips, *local_ips),
            ).fetchone()[0]
            remote_ips = db.execute(
                f'''SELECT COUNT(DISTINCT CASE
                        WHEN source_ip IN ({marks}) AND destination_ip NOT IN ({marks}) THEN destination_ip
                        WHEN destination_ip IN ({marks}) AND source_ip NOT IN ({marks}) THEN source_ip
                        ELSE NULL END)
                    FROM events WHERE sensor_id=?''',
                (*local_ips, *local_ips, *local_ips, *local_ips, device['sensor_id']),
            ).fetchone()[0]
            unique_remote_ips = int(remote_ips or 0)
        return {
            'total_flows': int(row['total_flows']),
            'threats': int(row['threats']),
            'incoming_flows': int(incoming) if incoming is not None else None,
            'outgoing_flows': int(outgoing) if outgoing is not None else None,
            'tcp_flows': int(row['tcp_flows']) if has_events else None,
            'udp_flows': int(row['udp_flows']) if has_events else None,
            'unique_remote_ips': unique_remote_ips,
        }

    def get_devices(self):
        with self._connect() as db:
            rows = self._device_select(db)
            devices = []
            for row in rows:
                device = self._device_from_row(row)
                stats = self._device_event_stats(db, device)
                device['flows_detected'] = stats['total_flows']
                device['threats'] = stats['threats']
                devices.append(device)
        return {
            'devices': devices,
            'summary': {
                'total_devices': len(devices),
                'online_devices': sum(device['status'] == 'online' for device in devices),
                'offline_devices': sum(device['status'] != 'online' for device in devices),
            },
        }

    def get_device(self, device_id: str):
        with self._connect() as db:
            row = self._device_select(db, device_id)
            if row is None:
                return None
            device = self._device_from_row(row)
            network = self._device_event_stats(db, device)
            classes = dict.fromkeys(
                ('BENIGN', 'DDoS', 'DoS', 'Port Scan', 'Brute Force', 'Bot', 'Web Attack'),
                0 if network['total_flows'] else None,
            )
            for event in db.execute(
                'SELECT prediction, COUNT(*) AS count FROM events '
                'WHERE sensor_id=? GROUP BY prediction',
                (device['sensor_id'],),
            ):
                prediction = event['prediction']
                if prediction in classes:
                    classes[prediction] += int(event['count'])
            recent_activity = [
                dict(event) for event in db.execute(
                    'SELECT observed_at AS timestamp, source_ip, destination_ip, '
                    'source_port, destination_port, protocol, prediction, confidence '
                    'FROM events WHERE sensor_id=? ORDER BY rowid DESC LIMIT 50',
                    (device['sensor_id'],),
                )
            ]
        return {
            'device': device,
            'network': network,
            'security': {
                'total_threats': network['threats'],
                'prediction_counts': classes,
            },
            'recent_activity': recent_activity,
        }

    def update_device(self, device_id: str, updates: dict[str, Any]):
        allowed = {'device_name', 'ip_address', 'hostname', 'operating_system', 'description'}
        updates = {key: value for key, value in updates.items() if key in allowed}
        if not updates:
            return self.get_device(device_id)
        if 'ip_address' in updates and updates['ip_address'] is not None:
            updates['ip_address'] = str(ipaddress.ip_address(updates['ip_address']))
        assignments = ', '.join(f'{key}=?' for key in updates)
        values = list(updates.values())
        try:
            with self.lock, self._connect() as db:
                exists = db.execute('SELECT sensor_id FROM devices WHERE device_id=?', (device_id,)).fetchone()
                if not exists:
                    return None
                db.execute(f'UPDATE devices SET {assignments} WHERE device_id=?', (*values, device_id))
                if 'device_name' in updates:
                    db.execute(
                        'UPDATE sensors SET site_name=? WHERE sensor_id=?',
                        (updates['device_name'], exists['sensor_id']),
                    )
                for field in ('hostname', 'operating_system'):
                    if field in updates:
                        db.execute(
                            f'UPDATE sensors SET {field}=? WHERE sensor_id=?',
                            (updates[field], exists['sensor_id']),
                        )
        except sqlite3.IntegrityError as exc:
            if 'devices.ip_address' in str(exc):
                raise ValueError('A device with this IP address already exists.') from exc
            raise
        return self.get_device(device_id)

    def delete_device(self, device_id: str) -> bool:
        with self.lock, self._connect() as db:
            row = db.execute('SELECT sensor_id FROM devices WHERE device_id=?', (device_id,)).fetchone()
            if row is None:
                return False
            db.execute("UPDATE sensors SET status='removed' WHERE sensor_id=?", (row['sensor_id'],))
            db.execute('DELETE FROM devices WHERE device_id=?', (device_id,))
        return True


def _int_or_none(value):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None
