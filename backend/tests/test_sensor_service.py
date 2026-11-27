import hashlib
import sqlite3
from pathlib import Path

import pytest

from app.services.sensor_service import SensorStore


def test_sensor_registration_heartbeat_and_event_storage(tmp_path: Path):
    store = SensorStore(tmp_path / 'sensors.sqlite3')
    created = store.register('authorized-demo-site', 'web-01')
    sensor = store.authenticate(created['api_key'])
    assert sensor is not None
    assert sensor['sensor_id'] == created['sensor_id']
    assert store.authenticate('wrong-key') is None

    store.heartbeat(sensor['sensor_id'], 'web-01')
    events = store.save_events(sensor, [{
        'Timestamp': '2026-11-26 12:00:00', 'Source IP': '192.0.2.10',
        'Destination IP': '198.51.100.20', 'Source Port': 12345,
        'Destination Port': 443, 'Protocol': 6,
    }], ['BENIGN'], [0.91])
    assert len(events) == 1
    assert events[0]['prediction'] == 'BENIGN'
    dashboard = store.dashboard()
    assert dashboard['summary']['registered_sensors'] == 1
    assert dashboard['summary']['flows_analyzed'] == 1
    assert dashboard['summary']['attacks_detected'] == 0


def test_device_provisioning_heartbeat_and_device_flow_stats(tmp_path: Path):
    store = SensorStore(tmp_path / 'devices.sqlite3')
    created = store.create_device(
        'Test laptop', '192.0.2.10', None, 'Windows', 'authorized test device'
    )
    device = created['device']['device']
    assert device['device_name'] == 'Test laptop'
    assert device['status'] == 'pending'
    assert 'api_key' not in device
    empty_details = store.get_device(device['device_id'])
    assert empty_details['network']['tcp_flows'] is None
    assert empty_details['network']['incoming_flows'] is None
    assert empty_details['security']['prediction_counts']['BENIGN'] is None

    sensor = store.authenticate(created['api_key'])
    assert sensor is not None
    store.heartbeat(sensor['sensor_id'], 'test-host', 'Windows', ['192.0.2.10'], [
        {'name': 'Ethernet', 'ipv4': '192.0.2.10'},
    ])
    store.save_events(sensor, [
        {
            'Timestamp': '2026-11-26T12:00:00Z', 'Source IP': '192.0.2.10',
            'Destination IP': '198.51.100.20', 'Source Port': 12345,
            'Destination Port': 443, 'Protocol': 6,
        },
        {
            'Timestamp': '2026-11-26T12:00:01Z', 'Source IP': '198.51.100.20',
            'Destination IP': '192.0.2.10', 'Source Port': 443,
            'Destination Port': 12345, 'Protocol': 17,
        },
    ], ['BENIGN', 'DDoS'], [0.91, 0.8])

    details = store.get_device(device['device_id'])
    assert details['device']['status'] == 'online'
    assert details['device']['hostname'] == 'test-host'
    assert details['device']['local_ips'] == ['192.0.2.10']
    assert details['network'] == {
        'total_flows': 2,
        'threats': 1,
        'incoming_flows': 1,
        'outgoing_flows': 1,
        'tcp_flows': 1,
        'udp_flows': 1,
        'unique_remote_ips': 1,
    }
    assert details['security']['prediction_counts']['DDoS'] == 1
    assert len(details['recent_activity']) == 2
    assert store.get_devices()['summary']['online_devices'] == 1


def test_device_ip_can_change_without_creating_a_second_device(tmp_path: Path):
    store = SensorStore(tmp_path / 'devices.sqlite3')
    created = store.create_device('Laptop', '192.0.2.10', None, 'Windows', None)
    device_id = created['device']['device']['device_id']

    updated = store.update_device(device_id, {'ip_address': '192.0.2.11'})

    assert updated['device']['ip_address'] == '192.0.2.11'
    assert store.get_devices()['summary']['total_devices'] == 1
    with pytest.raises(ValueError, match='already exists'):
        store.create_device('Duplicate', '192.0.2.11', None, 'Linux', None)
    assert store.delete_device(device_id)

    restarted = SensorStore(tmp_path / 'devices.sqlite3')
    assert restarted.get_devices()['summary']['total_devices'] == 0
    assert restarted.authenticate(created['api_key']) is None

def test_existing_sensor_records_are_migrated_without_losing_events(tmp_path: Path):
    path = tmp_path / 'legacy.sqlite3'
    with sqlite3.connect(path) as db:
        db.executescript('''
            CREATE TABLE sensors (
                sensor_id TEXT PRIMARY KEY, site_name TEXT NOT NULL, hostname TEXT,
                api_key_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'offline',
                created_at TEXT NOT NULL, last_seen TEXT, flows_seen INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE events (
                event_id TEXT PRIMARY KEY, sensor_id TEXT NOT NULL, site_name TEXT NOT NULL,
                observed_at TEXT NOT NULL, source_ip TEXT, destination_ip TEXT,
                source_port INTEGER, destination_port INTEGER, protocol TEXT,
                prediction TEXT NOT NULL, confidence REAL NOT NULL, is_attack INTEGER NOT NULL,
                features_json TEXT NOT NULL
            );
            INSERT INTO sensors VALUES (
                'sns_existing', 'old-site', 'old-host', 'unused-hash', 'offline',
                '2026-11-26T12:00:00+00:00', NULL, 1
            );
            INSERT INTO events VALUES (
                'evt_existing', 'sns_existing', 'old-site', '2026-11-26T12:00:00Z',
                '192.0.2.10', '198.51.100.20', 12345, 443, 'TCP',
                'BENIGN', 0.9, 0, '{}'
            );
        ''')

    store = SensorStore(path)

    assert store.get_devices()['summary']['total_devices'] == 1
    assert store.dashboard()['summary']['flows_analyzed'] == 1
    migrated = store.get_devices()['devices'][0]
    assert migrated['sensor_id'] == 'sns_existing'
    assert migrated['device_name'] == 'old-host'
    assert migrated['ip_address'] is None
    with sqlite3.connect(path) as db:
        assert db.execute(
            'SELECT legacy_site_name FROM devices WHERE sensor_id=?',
            ('sns_existing',),
        ).fetchone()[0] == 'old-site'
