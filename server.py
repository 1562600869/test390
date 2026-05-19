#!/usr/bin/env python3
import hashlib
import ipaddress
import json
import os
import secrets
import sqlite3
import string
import time
from collections import deque
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from datetime import datetime, timedelta

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data')
DB_FILE = os.path.join(DATA_DIR, 'api_keys.db')
LOGS_FILE = os.path.join(DATA_DIR, 'logs.json')
ALERTS_FILE = os.path.join(DATA_DIR, 'alerts.json')

os.makedirs(DATA_DIR, exist_ok=True)

for f in [LOGS_FILE, ALERTS_FILE]:
    if not os.path.exists(f):
        with open(f, 'w') as fp:
            json.dump([], fp)

ip_window = {}
key_cache = {}


def get_db_connection():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS api_keys (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            description TEXT,
            scopes TEXT,
            ip_whitelist TEXT,
            key_hash TEXT NOT NULL UNIQUE,
            key_prefix TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT,
            rotated_at TEXT,
            is_rotated INTEGER DEFAULT 0,
            rotation_grace_until TEXT,
            is_active INTEGER DEFAULT 1,
            total_requests INTEGER DEFAULT 0,
            success_requests INTEGER DEFAULT 0,
            last_used_at TEXT,
            replaces_key_id TEXT
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS key_access_log (
            key_id TEXT NOT NULL,
            ip TEXT NOT NULL,
            accessed_at TEXT NOT NULL
        )
    ''')
    
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_accessed_at ON key_access_log(accessed_at)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_key_id ON key_access_log(key_id)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_key_hash ON api_keys(key_hash)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_is_active ON api_keys(is_active)')
    
    conn.commit()
    conn.close()


def restore_ip_window():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT key_id, ip, accessed_at 
        FROM key_access_log 
        WHERE accessed_at > datetime('now', '-5 minutes')
    """)
    rows = cursor.fetchall()
    conn.close()
    
    now = datetime.now()
    for row in rows:
        key_id, ip, accessed_at_str = row
        try:
            accessed_at = datetime.fromisoformat(accessed_at_str)
            if key_id not in ip_window:
                ip_window[key_id] = deque()
            ip_window[key_id].append((accessed_at, ip))
        except (ValueError, TypeError):
            continue
    
    for key_id in ip_window:
        five_min_ago = now - timedelta(minutes=5)
        while ip_window[key_id] and ip_window[key_id][0][0] < five_min_ago:
            ip_window[key_id].popleft()


def insert_access_log(key_id, ip, accessed_at):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        'INSERT INTO key_access_log (key_id, ip, accessed_at) VALUES (?, ?, ?)',
        (key_id, ip, accessed_at.isoformat())
    )
    conn.commit()
    conn.close()


def update_key_stats(key_id, success):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        'UPDATE api_keys SET total_requests = total_requests + 1, last_used_at = ? WHERE id = ?',
        (datetime.now().isoformat(), key_id)
    )
    if success:
        cursor.execute(
            'UPDATE api_keys SET success_requests = success_requests + 1 WHERE id = ?',
            (key_id,)
        )
    conn.commit()
    conn.close()


def hash_key(key):
    return hashlib.sha256(key.encode()).hexdigest()


def load_json(filepath):
    try:
        with open(filepath, 'r') as fp:
            return json.load(fp)
    except (json.JSONDecodeError, FileNotFoundError):
        return []


def save_json(filepath, data):
    with open(filepath, 'w') as fp:
        json.dump(data, fp, indent=2, ensure_ascii=False)


def generate_key(prefix='ak'):
    chars = string.ascii_lowercase + string.digits
    random_part = ''.join(secrets.choice(chars) for _ in range(64))
    return f'{prefix}_{random_part}'


def row_to_dict(row):
    if row is None:
        return None
    key_dict = dict(row)
    if key_dict.get('scopes'):
        key_dict['scopes'] = json.loads(key_dict['scopes'])
    else:
        key_dict['scopes'] = []
    if key_dict.get('ip_whitelist'):
        key_dict['ip_whitelist'] = json.loads(key_dict['ip_whitelist'])
    else:
        key_dict['ip_whitelist'] = []
    key_dict['is_rotated'] = bool(key_dict.get('is_rotated', 0))
    key_dict['is_active'] = bool(key_dict.get('is_active', 1))
    return key_dict


def create_key(name, description, scopes, expires_in_days, ip_whitelist):
    full_key = generate_key()
    now = datetime.now()
    expires_at = None
    if expires_in_days and expires_in_days > 0:
        expires_at = (now + timedelta(days=expires_in_days)).isoformat()
    
    key_id = secrets.token_hex(8)
    key_hash = hash_key(full_key)
    key_prefix = full_key[:8]
    
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO api_keys (
            id, name, description, scopes, ip_whitelist, key_hash, key_prefix,
            created_at, expires_at, rotated_at, is_rotated, rotation_grace_until,
            is_active, total_requests, success_requests, last_used_at, replaces_key_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        key_id, name, description,
        json.dumps(scopes or []),
        json.dumps(ip_whitelist or []),
        key_hash, key_prefix,
        now.isoformat(), expires_at, None, 0, None,
        1, 0, 0, None, None
    ))
    conn.commit()
    conn.close()
    
    key_data = get_key_by_id(key_id)
    return key_data, full_key


def get_key_by_id(key_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM api_keys WHERE id = ?', (key_id,))
    row = cursor.fetchone()
    conn.close()
    return row_to_dict(row)


def get_key_by_hash(key_hash):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM api_keys WHERE key_hash = ? AND is_active = 1', (key_hash,))
    row = cursor.fetchone()
    conn.close()
    return row_to_dict(row)


def get_all_keys():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM api_keys ORDER BY created_at DESC')
    rows = cursor.fetchall()
    conn.close()
    return [row_to_dict(row) for row in rows]


def delete_key(key_id):
    key = get_key_by_id(key_id)
    if key:
        invalidate_key_cache(key['key_hash'])
    
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('DELETE FROM api_keys WHERE id = ?', (key_id,))
    conn.commit()
    conn.close()


def update_key(key_id, updates):
    key = get_key_by_id(key_id)
    if not key:
        return None
    
    invalidate_key_cache(key['key_hash'])
    
    allowed_fields = ['name', 'description', 'scopes', 'ip_whitelist', 'expires_at']
    update_fields = []
    update_values = []
    
    for field in allowed_fields:
        if field in updates:
            if field in ['scopes', 'ip_whitelist']:
                update_fields.append(f'{field} = ?')
                update_values.append(json.dumps(updates[field]))
            else:
                update_fields.append(f'{field} = ?')
                update_values.append(updates[field])
    
    if not update_fields:
        return get_key_by_id(key_id)
    
    update_values.append(key_id)
    query = f'UPDATE api_keys SET {", ".join(update_fields)} WHERE id = ?'
    
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(query, update_values)
    conn.commit()
    conn.close()
    
    return get_key_by_id(key_id)


def rotate_key(key_id):
    key = get_key_by_id(key_id)
    if not key or not key['is_active']:
        return None, None, None
    
    now = datetime.now()
    
    invalidate_key_cache(key['key_hash'])
    
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        UPDATE api_keys 
        SET is_rotated = 1, rotated_at = ?, rotation_grace_until = ?
        WHERE id = ?
    ''', (now.isoformat(), (now + timedelta(hours=24)).isoformat(), key_id))
    conn.commit()
    conn.close()
    
    new_full_key = generate_key()
    new_key_id = secrets.token_hex(8)
    new_key_hash = hash_key(new_full_key)
    new_key_prefix = new_full_key[:8]
    
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO api_keys (
            id, name, description, scopes, ip_whitelist, key_hash, key_prefix,
            created_at, expires_at, rotated_at, is_rotated, rotation_grace_until,
            is_active, total_requests, success_requests, last_used_at, replaces_key_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        new_key_id,
        key['name'] + ' (轮换)',
        key['description'],
        json.dumps(key['scopes']),
        json.dumps(key['ip_whitelist']),
        new_key_hash,
        new_key_prefix,
        now.isoformat(),
        key['expires_at'],
        None, 0, None,
        1, 0, 0, None,
        key_id
    ))
    conn.commit()
    conn.close()
    
    new_key_data = get_key_by_id(new_key_id)
    return new_key_data, new_full_key, None


def get_key_from_cache(input_hash):
    if input_hash in key_cache:
        key_info, expire_time = key_cache[input_hash]
        if datetime.now() < expire_time:
            return key_info
        else:
            del key_cache[input_hash]
    return None


def set_key_cache(key):
    now = datetime.now()
    ttl_seconds = 300
    if key.get('expires_at'):
        try:
            expires_at = datetime.fromisoformat(key['expires_at'])
            ttl = (expires_at - now).total_seconds()
            ttl_seconds = min(ttl, 300) if ttl > 0 else 0
        except (ValueError, TypeError):
            pass
    
    if key.get('rotation_grace_until'):
        try:
            grace_until = datetime.fromisoformat(key['rotation_grace_until'])
            grace_ttl = (grace_until - now).total_seconds()
            ttl_seconds = min(ttl_seconds, grace_ttl) if grace_ttl > 0 else 0
        except (ValueError, TypeError):
            pass
    
    if ttl_seconds > 0:
        expire_time = now + timedelta(seconds=ttl_seconds)
        key_cache[key['key_hash']] = (key, expire_time)


def invalidate_key_cache(key_hash):
    if key_hash in key_cache:
        del key_cache[key_hash]


def check_ip_in_whitelist(client_ip, whitelist):
    if not whitelist:
        return True
    
    try:
        client_addr = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    
    for entry in whitelist:
        try:
            if '/' in entry:
                network = ipaddress.ip_network(entry, strict=False)
                if client_addr in network:
                    return True
            else:
                if client_addr == ipaddress.ip_address(entry):
                    return True
        except ValueError:
            continue
    
    return False


def verify_key(api_key, request_ip, required_scope=None):
    now = datetime.now()
    now_iso = now.isoformat()
    input_hash = hash_key(api_key) if api_key else None
    
    key = None
    if input_hash:
        cached_key = get_key_from_cache(input_hash)
        if cached_key:
            key = cached_key
        else:
            key = get_key_by_hash(input_hash)
            if key:
                set_key_cache(key)
    
    if key:
        is_expired = False
        if key['expires_at']:
            if datetime.fromisoformat(key['expires_at']) < now:
                is_expired = True
        
        in_whitelist = check_ip_in_whitelist(request_ip, key['ip_whitelist'])
        
        scope_ok = True
        if required_scope and required_scope not in key['scopes']:
            scope_ok = False
        
        is_grace_period = False
        if key['is_rotated'] and key['rotation_grace_until']:
            if datetime.fromisoformat(key['rotation_grace_until']) > now:
                is_grace_period = True
        
        success = not is_expired and in_whitelist and scope_ok
        
        update_key_stats(key['id'], success)
        
        log_entry = {
            'id': secrets.token_hex(8),
            'key_id': key['id'],
            'key_prefix': key['key_prefix'],
            'timestamp': now_iso,
            'ip': request_ip,
            'success': success,
            'reason': 'expired' if is_expired else ('ip_not_allowed' if not in_whitelist else ('scope_mismatch' if not scope_ok else None))
        }
        logs = load_json(LOGS_FILE)
        logs.append(log_entry)
        save_json(LOGS_FILE, logs)
        
        check_alerts(key['id'], request_ip, now)
        
        result = {
            'valid': success,
            'key_id': key['id'],
            'name': key['name'],
            'scopes': key['scopes'],
            'is_rotated': key['is_rotated'],
            'is_grace_period': is_grace_period,
            'grace_until': key['rotation_grace_until'],
            'message': 'Key is valid' if success else 'Invalid key'
        }
        
        if is_grace_period:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute('SELECT id FROM api_keys WHERE replaces_key_id = ? AND is_active = 1', (key['id'],))
            new_key_row = cursor.fetchone()
            conn.close()
            if new_key_row:
                result['new_key_id'] = new_key_row['id']
        
        return result
    
    log_entry = {
        'id': secrets.token_hex(8),
        'key_id': None,
        'key_prefix': api_key[:8] if api_key else 'unknown',
        'timestamp': now_iso,
        'ip': request_ip,
        'success': False,
        'reason': 'key_not_found'
    }
    logs = load_json(LOGS_FILE)
    logs.append(log_entry)
    save_json(LOGS_FILE, logs)
    
    return {'valid': False, 'message': 'Key not found'}


def check_alerts(key_id, request_ip, now):
    five_min_ago = now - timedelta(minutes=5)
    
    if key_id not in ip_window:
        ip_window[key_id] = deque()
    
    ip_window[key_id].append((now, request_ip))
    
    try:
        insert_access_log(key_id, request_ip, now)
    except Exception:
        pass
    
    while ip_window[key_id] and ip_window[key_id][0][0] < five_min_ago:
        ip_window[key_id].popleft()
    
    unique_ips = set(ip for _, ip in ip_window[key_id])
    
    if len(unique_ips) > 3:
        alerts = load_json(ALERTS_FILE)
        existing_alert = next((
            a for a in alerts
            if a['key_id'] == key_id
            and a['type'] == 'multiple_ips'
            and datetime.fromisoformat(a['timestamp']) > five_min_ago
        ), None)
        
        if not existing_alert:
            alert = {
                'id': secrets.token_hex(8),
                'key_id': key_id,
                'type': 'multiple_ips',
                'message': f'密钥在5分钟内来自{len(unique_ips)}个不同IP',
                'ip_count': len(unique_ips),
                'ips': list(unique_ips),
                'timestamp': now.isoformat(),
                'resolved': False
            }
            alerts.append(alert)
            save_json(ALERTS_FILE, alerts)


def get_key_stats():
    keys = get_all_keys()
    stats = []
    for key in keys:
        total = key['total_requests']
        success_rate = (key['success_requests'] / total * 100) if total > 0 else 0
        stats.append({
            'id': key['id'],
            'name': key['name'],
            'key_prefix': key['key_prefix'],
            'use_count': total,
            'last_used_at': key['last_used_at'],
            'success_count': key['success_requests'],
            'fail_count': total - key['success_requests'],
            'success_rate': round(success_rate, 2),
            'is_active': key['is_active'],
            'is_rotated': key['is_rotated']
        })
    return stats


def get_logs(key_id=None, limit=100):
    logs = load_json(LOGS_FILE)
    if key_id:
        logs = [log for log in logs if log.get('key_id') == key_id]
    logs.sort(key=lambda x: x['timestamp'], reverse=True)
    return logs[:limit]


def get_alerts():
    alerts = load_json(ALERTS_FILE)
    alerts.sort(key=lambda x: x['timestamp'], reverse=True)
    return alerts


class RequestHandler(BaseHTTPRequestHandler):
    def _set_headers(self, status=200, content_type='application/json'):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type, Authorization')
        self.end_headers()
    
    def do_OPTIONS(self):
        self._set_headers()
    
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        
        if path == '/' or path == '/index.html':
            self._serve_static('index.html', 'text/html')
        elif path == '/style.css':
            self._serve_static('style.css', 'text/css')
        elif path == '/app.js':
            self._serve_static('app.js', 'application/javascript')
        elif path == '/api/keys':
            keys = get_all_keys()
            result = []
            for k in keys:
                result.append({
                    'id': k['id'],
                    'name': k['name'],
                    'description': k['description'],
                    'scopes': k['scopes'],
                    'ip_whitelist': k['ip_whitelist'],
                    'key_prefix': k['key_prefix'],
                    'created_at': k['created_at'],
                    'expires_at': k['expires_at'],
                    'is_active': k['is_active'],
                    'is_rotated': k['is_rotated'],
                    'rotation_grace_until': k['rotation_grace_until'],
                    'use_count': k['total_requests'],
                    'last_used_at': k['last_used_at']
                })
            self._set_headers()
            self.wfile.write(json.dumps(result).encode())
        elif path == '/api/stats':
            stats = get_key_stats()
            self._set_headers()
            self.wfile.write(json.dumps(stats).encode())
        elif path == '/api/logs':
            query = parse_qs(parsed.query)
            key_id = query.get('key_id', [None])[0]
            limit = int(query.get('limit', [100])[0])
            logs = get_logs(key_id, limit)
            self._set_headers()
            self.wfile.write(json.dumps(logs).encode())
        elif path == '/api/alerts':
            alerts = get_alerts()
            self._set_headers()
            self.wfile.write(json.dumps(alerts).encode())
        elif path.startswith('/api/keys/'):
            key_id = path.split('/')[3]
            key = get_key_by_id(key_id)
            if key:
                self._set_headers()
                self.wfile.write(json.dumps(key).encode())
            else:
                self._set_headers(404)
                self.wfile.write(json.dumps({'error': 'Key not found'}).encode())
        else:
            self._set_headers(404)
            self.wfile.write(json.dumps({'error': 'Not found'}).encode())
    
    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        
        content_length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_length).decode()
        data = {}
        if body:
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                pass
        
        if path == '/v1/auth/verify':
            auth_header = self.headers.get('Authorization', '')
            api_key = None
            if auth_header.startswith('Bearer '):
                api_key = auth_header[7:]
            elif data.get('api_key'):
                api_key = data.get('api_key')
            
            request_ip = self.client_address[0]
            required_scope = data.get('scope')
            
            result = verify_key(api_key, request_ip, required_scope)
            status = 200 if result['valid'] else 401
            
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.send_header('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS')
            self.send_header('Access-Control-Allow-Headers', 'Content-Type, Authorization')
            if result.get('is_rotated') and result.get('is_grace_period'):
                self.send_header('Warning', '299 - "This key has been rotated. Please update to the new key before grace period ends."')
                if result.get('new_key_id'):
                    self.send_header('Deprecated-Key-New-Id', result['new_key_id'])
            self.end_headers()
            
            self.wfile.write(json.dumps(result).encode())
        
        elif path == '/api/keys':
            name = data.get('name', '')
            description = data.get('description', '')
            scopes = data.get('scopes', [])
            expires_in_days = data.get('expires_in_days', 0)
            ip_whitelist = data.get('ip_whitelist', [])
            
            if not name:
                self._set_headers(400)
                self.wfile.write(json.dumps({'error': 'Name is required'}).encode())
                return
            
            key_data, full_key = create_key(name, description, scopes, expires_in_days, ip_whitelist)
            key_data['full_key'] = full_key
            self._set_headers(201)
            self.wfile.write(json.dumps(key_data).encode())
        
        else:
            self._set_headers(404)
            self.wfile.write(json.dumps({'error': 'Not found'}).encode())
    
    def do_PUT(self):
        parsed = urlparse(self.path)
        path = parsed.path
        
        if path.startswith('/api/keys/') and path.endswith('/rotate'):
            key_id = path.split('/')[3]
            new_key_data, new_full_key, old_key_hash = rotate_key(key_id)
            if new_key_data:
                new_key_data['full_key'] = new_full_key
                self._set_headers(200)
                self.wfile.write(json.dumps(new_key_data).encode())
            else:
                self._set_headers(404)
                self.wfile.write(json.dumps({'error': 'Key not found'}).encode())
        else:
            self._set_headers(404)
            self.wfile.write(json.dumps({'error': 'Not found'}).encode())
    
    def do_PATCH(self):
        parsed = urlparse(self.path)
        path = parsed.path
        
        content_length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_length).decode()
        data = {}
        if body:
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                pass
        
        if path.startswith('/api/keys/'):
            key_id = path.split('/')[3]
            updated_key = update_key(key_id, data)
            if updated_key:
                self._set_headers(200)
                self.wfile.write(json.dumps(updated_key).encode())
            else:
                self._set_headers(404)
                self.wfile.write(json.dumps({'error': 'Key not found'}).encode())
        else:
            self._set_headers(404)
            self.wfile.write(json.dumps({'error': 'Not found'}).encode())
    
    def do_DELETE(self):
        parsed = urlparse(self.path)
        path = parsed.path
        
        if path.startswith('/api/keys/'):
            key_id = path.split('/')[3]
            delete_key(key_id)
            self._set_headers(200)
            self.wfile.write(json.dumps({'message': 'Key deleted'}).encode())
        else:
            self._set_headers(404)
            self.wfile.write(json.dumps({'error': 'Not found'}).encode())
    
    def _serve_static(self, filename, content_type):
        static_dir = os.path.dirname(os.path.abspath(__file__))
        filepath = os.path.join(static_dir, filename)
        if os.path.exists(filepath):
            with open(filepath, 'r') as f:
                content = f.read()
            self._set_headers(content_type=content_type)
            self.wfile.write(content.encode())
        else:
            self._set_headers(404)
            self.wfile.write(b'Not found')
    
    def log_message(self, format, *args):
        pass


def main():
    init_db()
    restore_ip_window()
    print(f'Loaded {sum(len(v) for v in ip_window.values())} access records from database')
    server = HTTPServer(('0.0.0.0', 8080), RequestHandler)
    print('Server running on http://localhost:8080')
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print('\nServer stopped')
        server.server_close()


if __name__ == '__main__':
    main()
