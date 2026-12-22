#!/usr/bin/env python3
"""Publish a bounded live packet metadata feed for the local IDS dashboard."""

import argparse
import json
import os
import selectors
import signal
import socket
import struct
import subprocess
import sys
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from uuid import uuid4


SNAPLEN = 128
PCAP_HEADER = struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, SNAPLEN, 113)
PACKET_HEADER = struct.Struct('<IIII')
REFRESH_SECONDS = 5
PUBLISH_SECONDS = 0.3
WINDOW_PACKETS = 2400
WINDOW_SECONDS = 10
SERVICES = {53: 'DNS', 443: 'HTTPS', 1883: 'MQTT', 8080: 'HTTP', 8090: 'HTTPS',
            8092: 'HTTPS', 8443: 'HTTPS', 8883: 'MQTT/TLS', 20000: 'DNP3'}


def docker_output(*args):
    return subprocess.check_output(['docker', *args], text=True, timeout=10)


def inventory(project):
    ids = docker_output('ps', '--no-trunc', '--quiet', '--filter',
                        f'label=com.docker.compose.project={project}').splitlines()
    # Only the designated experiment endpoints can opt into this lab's map.
    console_project = 'bridgewatch-attack-console'
    console_ids = docker_output(
        'ps', '--no-trunc', '--quiet',
        '--filter', f'label=com.docker.compose.project={console_project}',
        '--filter', f'label=org.bridgewatch.map-project={project}',
        '--filter', 'name=^/ics-(attack-console|experiment-receiver|experiment-relay|experiment-mqtt)$',
    ).splitlines()
    ids.extend(key for key in console_ids if key not in ids)
    if not ids:
        return {}
    rows = docker_output('inspect', '--format',
                         '{{.Id}} {{.Name}} {{.HostConfig.NetworkMode}} '
                         '{{json .NetworkSettings.Networks}}', *ids)
    nodes = {}
    for row in rows.splitlines():
        container_id, name, mode, networks = row.split(' ', 3)
        name = name.lstrip('/')
        owner_project = console_project if container_id in console_ids else project
        addresses = []
        for network, endpoint in (json.loads(networks) or {}).items():
            for key in ('IPAddress', 'GlobalIPv6Address'):
                if endpoint.get(key):
                    addresses.append({'ip': endpoint[key], 'network': network.removeprefix(owner_project + '_')})
        nodes[container_id] = {'id': name, 'label': name.removeprefix(owner_project + '-').removesuffix('-1'),
                               'addresses': addresses, 'mode': mode}
    return nodes


def packet_addresses(packet):
    """Decode cooked-v1 headers and only the fields required by the map."""
    if len(packet) < 16:
        return
    ether_type = int.from_bytes(packet[14:16], 'big')
    ip = packet[16:]
    if ether_type == 0x0800 and len(ip) >= 20 and ip[0] >> 4 == 4:
        offset = (ip[0] & 15) * 4
        if offset < 20:
            return
        src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
        protocol = ip[9]
        if int.from_bytes(ip[6:8], 'big') & 0x1fff:
            offset = len(ip)
    elif ether_type == 0x86dd and len(ip) >= 40 and ip[0] >> 4 == 6:
        src, dst = (socket.inet_ntop(socket.AF_INET6, ip[start:start + 16]) for start in (8, 24))
        protocol, offset = ip[6], 40
        while protocol in (0, 43, 44, 51, 60) and offset + 2 <= len(ip):
            following, size = ip[offset:offset + 2]
            if protocol == 44:
                fragment = ip[offset + 2:offset + 4]
                offset = len(ip) if int.from_bytes(fragment, 'big') & 0xfff8 else offset + 8
            else:
                offset += (size + 2) * 4 if protocol == 51 else (size + 1) * 8
            protocol = following
    elif ether_type == 0x0806 and len(ip) >= 28 and ip[2:6] == b'\x08\x00\x06\x04':
        return socket.inet_ntoa(ip[14:18]), socket.inet_ntoa(ip[24:28]), 'ARP', 0, 0
    else:
        return
    label = {1: 'ICMP', 6: 'TCP', 17: 'UDP', 58: 'ICMPv6'}.get(protocol, 'IP')
    src_port = dst_port = 0
    if protocol in (6, 17) and len(ip) >= offset + 4:
        src_port, dst_port = struct.unpack_from('!HH', ip, offset)
        label = SERVICES.get(dst_port, SERVICES.get(src_port, label))
    return src, dst, label, src_port, dst_port


class PacketFeed:
    def __init__(self, target):
        self.target = target
        self.session = uuid4().hex[:8]
        self.events = deque(maxlen=WINDOW_PACKETS)
        self.sequence = 0
        self.undecoded = 0
        self.addresses = {}
        self.nodes = {}

    def update_nodes(self, nodes):
        self.nodes = nodes
        self.addresses = {entry['ip']: (node['id'], entry['network'])
                          for node in nodes.values() for entry in node['addresses']}

    def observe(self, point, seconds, micros, wire_bytes, packet):
        fields = packet_addresses(packet)
        if fields is None:
            self.undecoded += 1
            return
        src, dst, protocol, sport, dport = fields
        src_node, src_network = self.addresses.get(src, ('ip:' + src, ''))
        dst_node, dst_network = self.addresses.get(dst, ('ip:' + dst, ''))
        direction = int.from_bytes(packet[:2], 'big')
        if direction == 4 and dst_network and dst_node != point['id']:
            return  # The receiving namespace will record this unicast packet.
        multicast = dst.startswith('ff') or ('.' in dst and 224 <= int(dst.split('.', 1)[0]) <= 239)
        if direction == 4 and (protocol == 'ARP' or multicast or dst == '255.255.255.255'):
            return  # Record multicast and broadcast where received.
        if direction in (1, 2):
            dst_node = point['id']
        network = (src_network if direction == 4 else dst_network) or src_network or dst_network
        if not network:
            networks = {entry['network'] for entry in point['addresses']}
            network = next(iter(networks)) if len(networks) == 1 else 'external'
        self.sequence += 1
        self.events.append((self.sequence, seconds * 1000 + micros / 1000,
                            src_node, dst_node, network, protocol, wire_bytes, src, dst, sport, dport))

    def publish(self, active):
        now = time.time()
        cutoff = (now - WINDOW_SECONDS) * 1000
        while self.events and self.events[0][1] < cutoff:
            self.events.popleft()
        nodes = []
        for key, node in self.nodes.items():
            owner = self.nodes.get(node['mode'].removeprefix('container:'))
            capture = active.get(key)
            if node['addresses']:
                state = 'capturing' if capture and capture.has_header else 'waiting'
            else:
                state = 'shared' if owner else 'no-network'
            nodes.append({'id': node['id'], 'label': node['label'], 'addresses': node['addresses'],
                          'state': state, 'owner': owner['label'] if owner else None})
        data = {'session': self.session, 'observed': now, 'sequence': self.sequence,
                'undecoded': self.undecoded, 'nodes': nodes, 'events': list(self.events)}
        temporary = self.target.with_suffix('.tmp')
        temporary.write_text(json.dumps(data, separators=(',', ':')), encoding='utf-8')
        temporary.replace(self.target)


@dataclass
class Capture:
    name: str
    process: subprocess.Popen
    buffer: bytearray = field(default_factory=bytearray)
    has_header: bool = False

    def forward(self, chunk, point, feed):
        self.buffer.extend(chunk)
        if not self.has_header:
            if len(self.buffer) < len(PCAP_HEADER):
                return
            # All workers run the same tcpdump image and emit cooked v1 PCAP.
            if self.buffer[:len(PCAP_HEADER)] != PCAP_HEADER:
                raise ValueError(f'{self.name} returned an unexpected PCAP format')
            del self.buffer[:len(PCAP_HEADER)]
            self.has_header = True
        offset = 0
        while len(self.buffer) - offset >= PACKET_HEADER.size:
            seconds, micros, captured, wire_bytes = PACKET_HEADER.unpack_from(self.buffer, offset)
            end = offset + PACKET_HEADER.size + captured
            if captured > SNAPLEN:
                raise ValueError(f'{self.name} returned an oversized packet record')
            if end > len(self.buffer):
                break
            feed.observe(point, seconds, micros, wire_bytes, self.buffer[offset + PACKET_HEADER.size:end])
            offset = end
        if offset:
            del self.buffer[:offset]


def stop_captures(captures, selector):
    if not captures:
        return
    for capture in captures:
        selector.unregister(capture.process.stdout)
        capture.process.stdout.close()
    try:
        subprocess.run(['docker', 'stop', '-t', '1', *(capture.name for capture in captures)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    finally:
        for capture in captures:
            if capture.process.poll() is None:
                capture.process.kill()
            capture.process.wait()


def stream(project, image, feed, stop):
    active = {}
    refresh = 0
    publish = 0
    with selectors.DefaultSelector() as selector:
        try:
            while not stop():
                if time.monotonic() >= refresh:
                    try:
                        nodes = inventory(project)
                    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                        print(f'Will retry Docker inventory: {exc}', file=sys.stderr)
                    else:
                        feed.update_nodes(nodes)
                        endpoints = {key for key, node in nodes.items() if node['addresses']}
                        removed = [active.pop(key) for key in active.keys() - endpoints]
                        stop_captures(removed, selector)
                        for container_id in endpoints - active.keys():
                            name = f'packet-map-{feed.session}-{container_id[:12]}'
                            process = subprocess.Popen([
                                'docker', 'run', '--rm', '--name', name, '--pull=never',
                                '--label', 'com.docker.compose.project=',
                                '--network', f'container:{container_id}', '--read-only',
                                '--cap-drop=ALL', '--cap-add=NET_RAW',
                                '--cap-add=SETUID', '--cap-add=SETGID',
                                '--security-opt=no-new-privileges:true', image,
                                '-i', 'any', '-y', 'LINUX_SLL', '-p', '-nn',
                                '--immediate-mode',
                                '-s', str(SNAPLEN), '-U', '-w', '-',
                                'not (net 127.0.0.0/8 or host ::1)',
                            ], stdout=subprocess.PIPE)
                            capture = Capture(name, process)
                            active[container_id] = capture
                            selector.register(process.stdout, selectors.EVENT_READ, container_id)
                            print(f'Capturing traffic at {nodes[container_id]["id"]}',
                                  file=sys.stderr)
                    refresh = time.monotonic() + REFRESH_SECONDS

                for key, _ in selector.select(timeout=PUBLISH_SECONDS):
                    chunk = os.read(key.fd, 65536)
                    if chunk:
                        active[key.data].forward(chunk, feed.nodes[key.data], feed)
                    else:
                        stop_captures([active.pop(key.data)], selector)
                if time.monotonic() >= publish:
                    try:
                        feed.publish(active)
                    except OSError as exc:
                        print(f'Will retry packet feed write: {exc}', file=sys.stderr)
                    publish = time.monotonic() + PUBLISH_SECONDS
        finally:
            stop_captures(list(active.values()), selector)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', default='ics-secure-ids')
    parser.add_argument('--image', default='ics-secure-ids-capture-dnp3')
    parser.add_argument('--output', type=Path, default=Path(__file__).resolve().parents[1] /
                        'output' / 'live-packets.json')
    args = parser.parse_args()
    stopping = False

    def request_stop(_signum, _frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    subprocess.run(['docker', 'image', 'inspect', '--format', '{{.Id}}', args.image],
                   stdout=subprocess.DEVNULL, check=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    stream(args.project, args.image, PacketFeed(args.output), lambda: stopping)


if __name__ == '__main__':
    main()
