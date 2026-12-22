"""Poll the read-only gateway as a simulated enterprise dashboard."""
import http.cookiejar
import json
import os
import ssl
import time
import urllib.error
import urllib.request

BASE = 'https://enterprise-proxy:8443'
CA = '/trust/root.crt'


def poll():
    session = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=CA)),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
    )
    credentials = json.dumps({'username': os.environ['DASHBOARD_VIEWER_USER'],
                              'password': os.environ['DASHBOARD_VIEWER_PASSWORD']}).encode()
    login = urllib.request.Request(BASE + '/api/login', data=credentials,
                                   headers={'Content-Type': 'application/json', 'Origin': BASE})
    with session.open(login, timeout=5) as response:
        if json.load(response).get('role') != 'viewer':
            raise ValueError('Viewer role required')
    print('Enterprise viewer signed in', flush=True)
    while True:
        with session.open(BASE + '/api/telemetry', timeout=5) as response:
            json.load(response)
        time.sleep(3)


if __name__ == '__main__':
    while True:
        try:
            poll()
        except (OSError, ValueError, EOFError, ConnectionError) as exc:
            print('Enterprise viewer retry:', type(exc).__name__, getattr(exc, 'code', ''), flush=True)
            time.sleep(15)
