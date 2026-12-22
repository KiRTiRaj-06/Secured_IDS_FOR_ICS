"""Optional, read-only Wazuh indexer alert search for the local IDS view."""
import base64
import hashlib
import http.client
import json
import os
import re
import ssl
import threading
import time
import urllib.request
from urllib.parse import urlsplit


class PinnedIndexerConnection(http.client.HTTPSConnection):
    def __init__(self, host, *, tls_name, fingerprint, **kwargs):
        super().__init__(host, **kwargs)
        self.tls_name = tls_name
        self.fingerprint = fingerprint

    def connect(self):
        # Connect to the configured network address, but verify the explicitly
        # configured certificate name and the exact leaf certificate before HTTP.
        http.client.HTTPConnection.connect(self)
        try:
            self.sock = self._context.wrap_socket(self.sock, server_hostname=self.tls_name)
            actual = hashlib.sha256(self.sock.getpeercert(binary_form=True)).hexdigest()
            if actual != self.fingerprint:
                raise ssl.SSLCertVerificationError('Indexer certificate fingerprint mismatch')
        except Exception:
            self.close()
            raise


class PinnedIndexerHandler(urllib.request.HTTPSHandler):
    def __init__(self, context, tls_name, fingerprint):
        super().__init__(context=context)
        self.tls_name = tls_name
        self.fingerprint = fingerprint

    def https_open(self, request):
        def connection(host, **kwargs):
            return PinnedIndexerConnection(host, tls_name=self.tls_name,
                                           fingerprint=self.fingerprint, **kwargs)

        return self.do_open(connection, request, context=self._context)


class WazuhReader:
    def __init__(self, confirmations=None):
        self.confirmations = confirmations
        self.seen = set()
        self.url = os.getenv('WAZUH_INDEXER_URL', '').rstrip('/')
        self.user = os.getenv('WAZUH_INDEXER_USER', '')
        self.password = os.getenv('WAZUH_INDEXER_PASSWORD', '')
        self.ca = os.getenv('WAZUH_CA_FILE', '')
        self.tls_name = os.getenv('WAZUH_INDEXER_TLS_NAME', '')
        self.cert_sha256 = os.getenv('WAZUH_INDEXER_CERT_SHA256', '').lower()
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
        https_handler = urllib.request.HTTPSHandler(context=context)
        if self.tls_name or self.cert_sha256:
            if not self.tls_name or not re.fullmatch(r'[0-9a-f]{64}', self.cert_sha256):
                raise ValueError('Indexer TLS name and SHA-256 certificate fingerprint must be set together')
            https_handler = PinnedIndexerHandler(context, self.tls_name, self.cert_sha256)
        credentials = base64.b64encode((self.user + ':' + self.password).encode()).decode()
        body = json.dumps({'size': 50, 'sort': [{'timestamp': {'order': 'desc'}}],
            'query': {'bool': {'filter': [{'term': {'rule.groups': 'ics_ids'}},
                {'range': {'timestamp': {'gte': 'now-24h'}}}]}}}).encode()
        request = urllib.request.Request(self.url + '/' + self.index + '/_search', data=body,
            headers={'Authorization': 'Basic ' + credentials, 'Content-Type': 'application/json'}, method='POST')
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), https_handler)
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
        if self.confirmations and result['status'] == 'connected':
            try:
                self.remember(result)
            except OSError as exc:
                print(f"Wazuh confirmation write failed: {exc}", flush=True)
        if self.confirmations:
            try:
                self.demo_status(result)
            except (OSError, ValueError, TypeError):
                print("Could not update demo confirmation status", flush=True)
        with self.lock:
            self.result = result

    def demo_status(self, result):
        from .wazuh_demo import CASES
        folder = self.confirmations.parent / "wazuh-demo"
        folder.mkdir(exist_ok=True)
        path = folder / "status.json"
        proofs = {}
        if path.is_file() and path.stat().st_size <= 262144:
            try:
                for item in json.loads(path.read_bytes())["proofs"]:
                    proofs[item["event_id"]] = item
            except (ValueError, KeyError, TypeError):
                proofs.clear()
        for hit in result["alerts"]:
            data = hit.get("data")
            if not isinstance(data, dict) or data.get("scenario") != "wazuh-demo" or data.get("synthetic") != "yes":
                continue
            key, case, doc = data.get("event_id"), data.get("rule_id"), hit.get("id")
            manager = str((hit.get("rule") or {}).get("id"))
            if (isinstance(key, str) and re.fullmatch("[a-f0-9]{32}", key)
                    and isinstance(case, str) and case in CASES and manager in ("100500", "100548")
                    and isinstance(doc, str) and 0 < len(doc) <= 256):
                proofs[key] = dict(event_id=key, rule_id=case, document=doc, manager=manager)
        temp = path.with_suffix(".tmp")
        temp.write_text(json.dumps(dict(status=result["status"], updated=time.time(),
                                        proofs=list(proofs.values())[-100:])), encoding="utf8")
        temp.replace(path)

    def remember(self, result):
        from .alert_store import append_bounded
        recent = set()
        for hit in result['alerts']:
            data = hit.get('data')
            if not isinstance(data, dict):
                continue
            key = data.get('event_id'), data.get('rule_id'), hit.get('id')
            if not all(isinstance(x, str) and 0 < len(x) <= 256 for x in key):
                continue
            if key not in self.seen and key not in recent:
                proof = dict(event_id=key[0], rule_id=key[1], document=key[2],
                             checked_at=result['checked_at'])
                append_bounded(self.confirmations, json.dumps(proof).encode() + b'\n', 4 * 1024**2)
            recent.add(key)
        self.seen = recent

    def run(self):
        while True:
            self.poll()
            time.sleep(15)

    def snapshot(self):
        with self.lock:
            return dict(self.result)
