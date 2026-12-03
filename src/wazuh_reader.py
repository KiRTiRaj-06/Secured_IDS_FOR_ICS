"""Optional, read-only Wazuh indexer alert search for the local IDS view."""
import base64
import json
import os
import re
import ssl
import threading
import time
import urllib.request
from urllib.parse import urlsplit


class WazuhReader:
    def __init__(self):
        self.url = os.getenv('WAZUH_INDEXER_URL', '').rstrip('/')
        self.user = os.getenv('WAZUH_INDEXER_USER', '')
        self.password = os.getenv('WAZUH_INDEXER_PASSWORD', '')
        self.ca = os.getenv('WAZUH_CA_FILE', '')
        self.index = os.getenv('WAZUH_ALERT_INDEX', 'wazuh-alerts-*')
        self.lock = threading.Lock()
        self.result = {'status': 'not configured', 'alerts': [], 'checked_at': None}

    def query(self):
        if not self.url:
            return {'status': 'not configured', 'alerts': [], 'checked_at': None}
        parsed = urlsplit(self.url)
        if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.path not in ('', '/') or parsed.query or parsed.fragment:
            raise ValueError('Indexer URL must be an HTTPS origin')
        if not self.user or not self.password or not self.ca or not re.fullmatch(r'[a-z0-9*_.-]+', self.index):
            raise ValueError('Incomplete indexer configuration')
        context = ssl.create_default_context(cafile=self.ca)
        credentials = base64.b64encode((self.user + ':' + self.password).encode()).decode()
        body = json.dumps({'size': 50, 'sort': [{'timestamp': {'order': 'desc'}}],
            'query': {'bool': {'filter': [{'term': {'rule.groups': 'ics_ids'}},
                {'range': {'timestamp': {'gte': 'now-24h'}}}]}}}).encode()
        request = urllib.request.Request(self.url + '/' + self.index + '/_search', data=body,
            headers={'Authorization': 'Basic ' + credentials, 'Content-Type': 'application/json'}, method='POST')
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=context))
        with opener.open(request, timeout=5) as response:
            data = json.loads(response.read(1024 * 1024))
        findings = []
        for hit in data.get('hits', {}).get('hits', []):
            source = hit.get('_source', {})
            findings.append({'id': hit.get('_id'), 'timestamp': source.get('timestamp'),
                'rule': source.get('rule', {}), 'data': source.get('data', {})})
        return {'status': 'connected', 'alerts': findings, 'checked_at': time.time()}

    def poll(self):
        try:
            result = self.query()
        except Exception:
            result = {'status': 'unavailable; check indexer settings and TLS', 'alerts': [], 'checked_at': time.time()}
        with self.lock:
            self.result = result

    def run(self):
        while True:
            self.poll()
            time.sleep(15)

    def snapshot(self):
        with self.lock:
            return dict(self.result)
