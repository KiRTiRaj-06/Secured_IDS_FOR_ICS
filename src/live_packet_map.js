function createLivePacketMap(byId, api) {
    const map = byId('packet-map-networks');
    const canvas = byId('live-packet-canvas');
    const context = canvas.getContext('2d');
    const status = byId('packet-map-status');
    const network = byId('packet-map-network');
    const protocolClasses = {DNP3: 'packet-map-dnp3', 'MQTT/TLS': 'packet-map-mqtt', MQTT: 'packet-map-mqtt',
                             HTTPS: 'packet-map-web', HTTP: 'packet-map-web', ARP: 'packet-map-discovery',
                             DNS: 'packet-map-discovery'};
    const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
    const colors = new Map(Array.from(byId('packet-map-legend').children,
        item => [item.className, getComputedStyle(item).getPropertyValue('--dot').trim()]));
    const links = new Map();
    const nodes = new Map();
    const groups = new Map();
    const animations = new Set();
    let topologyPackets = [];
    let topologyFrame = 0;
    let layout = 'grouped';
    let recent = [];
    let inventory = '';
    let session = '';
    let cursor = 0;
    let skipped = 0;
    let generation = 0;
    let running = false;
    let timer = 0;

    function element(tag, className, text = '') {
        const item = document.createElement(tag);
        item.className = className;
        item.textContent = text;
        return item;
    }

    function cell(row, value, className) {
        const td = document.createElement('td');
        td.textContent = value;
        if (className) td.className = className;
        row.append(td);
    }

    function endpoint(id) {
        return nodes.get(id)?.label || id.replace(/^ip:/, '');
    }

    function networkName(name) {
        return name === 'external' ? 'External' : name;
    }

    function groupFor(name) {
        if (groups.has(name)) return groups.get(name);
        const card = element('section', 'packet-map-network');
        card.dataset.network = name;
        card.setAttribute('aria-label', networkName(name));
        const members = element('ul', 'packet-map-members');
        members.setAttribute('aria-label', 'Containers on this network');
        const lanes = element('div', 'packet-map-lanes');
        const empty = element('p', 'packet-map-no-links muted', 'Waiting for traffic on this network.');
        card.append(element('h3', '', networkName(name)), members, empty, lanes);
        const group = {card, members, lanes, empty, endpoints: new Map(), linkCount: 0};
        groups.set(name, group);
        map.append(card);
        return group;
    }

    function syncNetworkFilter() {
        for (const [name, group] of groups) {
            group.empty.hidden = group.linkCount > 0;
            if (!group.endpoints.size && !group.linkCount) {
                group.card.remove();
                groups.delete(name);
            }
        }
        const names = Array.from(groups.keys()).sort();
        const options = Array.from(network.options).slice(1).map(option => option.value);
        if (names.join('\0') !== options.join('\0')) {
            const selected = network.value;
            network.replaceChildren(new Option('All networks', ''),
                ...names.map(name => new Option(networkName(name), name)));
            if (groups.has(selected)) network.value = selected;
            for (const name of names) map.append(groups.get(name).card);
        }
        for (const [name, group] of groups) group.card.hidden = Boolean(network.value && network.value !== name);
        byId('packet-map-waiting').hidden = layout !== 'grouped' || Boolean(groups.size);
    }

    function refreshInventory(services) {
        const nextInventory = JSON.stringify(services);
        if (nextInventory === inventory) return;
        inventory = nextInventory;
        nodes.clear();
        for (const group of groups.values()) group.endpoints.clear();
        const rows = document.createDocumentFragment();
        for (const node of services.toSorted((a, b) => a.label.localeCompare(b.label))) {
            nodes.set(node.id, node);
            const row = document.createElement('tr');
            cell(row, node.label);
            cell(row, node.addresses.map(address => {
                const endpoints = groupFor(address.network).endpoints;
                const addresses = endpoints.get(node.id) || [];
                addresses.push(address.ip);
                endpoints.set(node.id, addresses);
                return `${address.ip} (${address.network})`;
            }).join(', ') || '—');
            const states = {capturing: 'Capturing', waiting: 'Awaiting first packet',
                            shared: `Shares ${node.owner}`, 'no-network': 'No network interface'};
            cell(row, states[node.state] || node.state);
            rows.append(row);
        }
        byId('packet-map-nodes').replaceChildren(rows);
        for (const group of groups.values()) {
            const members = document.createDocumentFragment();
            for (const [id, addresses] of group.endpoints) {
                const member = element('li', '', endpoint(id));
                member.title = addresses.join(', ');
                members.append(member);
            }
            group.members.replaceChildren(members);
            group.members.hidden = !group.endpoints.size;
        }
        syncNetworkFilter();
        updateTable();
    }

    function updateTable() {
        const rows = document.createDocumentFragment();
        const visible = recent.filter(packet => !network.value || packet.network === network.value).slice(-24).reverse();
        for (const packet of visible) {
            const row = document.createElement('tr');
            cell(row, new Date(packet.timestamp).toISOString().slice(11, 23), 'mono');
            cell(row, endpoint(packet.source), 'packet-map-endpoint');
            cell(row, endpoint(packet.destination), 'packet-map-endpoint');
            cell(row, packet.protocol);
            cell(row, packet.network);
            cell(row, String(packet.bytes));
            row.title = `${packet.srcIP}${packet.sport ? ':' + packet.sport : ''} → ${packet.dstIP}${packet.dport ? ':' + packet.dport : ''}`;
            rows.append(row);
        }
        byId('packet-map-rows').replaceChildren(rows);
        byId('packet-map-empty').hidden = Boolean(visible.length);
    }

    function flowFor(packet) {
        const [left, right] = [packet.source, packet.destination].sort();
        const key = JSON.stringify([packet.network, left, right, packet.protocol]);
        if (links.has(key)) return links.get(key);

        const group = groupFor(packet.network);
        const tone = protocolClasses[packet.protocol] || '';
        const row = element('div', 'packet-map-link ' + tone);
        const source = element('span', 'packet-map-source', endpoint(left));
        const target = element('span', 'packet-map-target', endpoint(right));
        const wire = element('div', 'packet-map-wire');
        const track = element('span', 'packet-map-track');
        const arrowLeft = element('span', 'packet-map-arrow packet-map-arrow-left', '◀');
        const arrowRight = element('span', 'packet-map-arrow packet-map-arrow-right', '▶');
        arrowLeft.hidden = true;
        arrowRight.hidden = true;
        track.setAttribute('aria-hidden', 'true');
        track.append(arrowLeft, arrowRight);
        wire.append(element('span', 'packet-map-protocol', packet.protocol), track);
        row.append(source, wire, target);
        group.lanes.append(row);
        group.linkCount++;
        const link = {group, row, track, wire, arrowLeft, arrowRight, left, right,
                      protocol: packet.protocol, network: packet.network,
                      color: colors.get(tone) || '#a0b9d1', leftUntil: 0, rightUntil: 0};
        links.set(key, link);
        return link;
    }

    function updateArrows(link, now) {
        const left = link.leftUntil > now;
        const right = link.rightUntil > now;
        if (link.arrowLeft.hidden === !left && link.arrowRight.hidden === !right) return;
        link.arrowLeft.hidden = !left;
        link.arrowRight.hidden = !right;
        const direction = left && right ? 'traffic in both directions' :
            right ? endpoint(link.left) + ' to ' + endpoint(link.right) :
                endpoint(link.right) + ' to ' + endpoint(link.left);
        link.wire.title = link.protocol + ' · ' + direction;
        link.wire.setAttribute('aria-label', link.wire.title);
        link.wire.setAttribute('role', 'img');
    }

    function animatePacket(link, forward, delay) {
        if (reducedMotion.matches || document.hidden) return;
        if (layout === 'topology') {
            if (topologyPackets.length >= 4000) skipped++;
            else topologyPackets.push({link, forward, begin: performance.now() + delay});
            return;
        }
        if (animations.size >= 4000) {
            skipped++;
            return;
        }
        const dot = element('span', 'packet-map-dot');
        link.track.append(dot);
        const animation = dot.animate([{left: '0%'}, {left: '100%'}], {
            duration: 730,
            direction: forward ? 'normal' : 'reverse',
            delay,
            fill: 'both',
        });
        animations.add(animation);
        animation.onfinish = animation.oncancel = () => {
            animations.delete(animation);
            dot.remove();
        };
    }

    function pointOnCurve({from, bend, to}, t) {
        const a = 1 - t;
        return {x: a * a * from.x + 2 * a * t * bend.x + t * t * to.x,
                y: a * a * from.y + 2 * a * t * bend.y + t * t * to.y};
    }

    function drawCurve(curve) {
        const {from, bend, to} = curve;
        context.beginPath();
        context.moveTo(from.x, from.y);
        context.quadraticCurveTo(bend.x, bend.y, to.x, to.y);
        context.stroke();
        const arrow = pointOnCurve(curve, 0.74);
        const before = pointOnCurve(curve, 0.72);
        const angle = Math.atan2(arrow.y - before.y, arrow.x - before.x);
        context.beginPath();
        context.moveTo(arrow.x - 6 * Math.cos(angle - 0.55), arrow.y - 6 * Math.sin(angle - 0.55));
        context.lineTo(arrow.x, arrow.y);
        context.lineTo(arrow.x - 6 * Math.cos(angle + 0.55), arrow.y - 6 * Math.sin(angle + 0.55));
        context.stroke();
    }

    function drawTopology(now) {
        const width = canvas.clientWidth;
        const height = canvas.clientHeight;
        const scale = Math.min(window.devicePixelRatio || 1, 2);
        if (canvas.width !== Math.round(width * scale) || canvas.height !== Math.round(height * scale)) {
            canvas.width = Math.round(width * scale);
            canvas.height = Math.round(height * scale);
        }
        context.setTransform(scale, 0, 0, scale, 0, 0);
        context.clearRect(0, 0, width, height);
        const selectedNetwork = network.value;
        const visibleNodes = new Map(Array.from(nodes).filter(([, node]) => !selectedNetwork ||
            node.addresses.some(address => address.network === selectedNetwork)));
        const visibleLinks = Array.from(links.values()).filter(link =>
            (!selectedNetwork || link.network === selectedNetwork) &&
            (link.leftUntil > now || link.rightUntil > now));
        for (const link of visibleLinks) {
            for (const id of [link.left, link.right]) {
                if (!visibleNodes.has(id)) visibleNodes.set(id, nodes.get(id) || {label: endpoint(id), state: 'external'});
            }
        }

        const positions = new Map();
        const margin = Math.min(width * 0.31, 245);
        const columnSize = Math.ceil(visibleNodes.size / 2);
        for (const [index, [id, node]] of Array.from(visibleNodes).entries()) {
            const left = index < columnSize;
            const y = (index % columnSize + 1) * height / (columnSize + 1);
            positions.set(id, {x: left ? margin : width - margin, y, left, node});
        }
        const curves = new Map();
        context.lineWidth = 1.5;
        for (const link of visibleLinks) {
            const left = positions.get(link.left);
            const right = positions.get(link.right);
            if (left === right) continue;
            const paths = {};
            for (const forward of [true, false]) {
                const until = forward ? link.rightUntil : link.leftUntil;
                if (until <= now) continue;
                const from = forward ? left : right;
                const to = forward ? right : left;
                const bend = {x: width / 2 + (from.left === to.left ? (forward ? 13 : -13) : 0),
                              y: (from.y + to.y) / 2 + (forward ? 23 : -23)};
                paths[forward] = {from, bend, to};
                context.strokeStyle = link.color;
                context.globalAlpha = Math.max(0.2, Math.min(0.8, (until - now) / 5000));
                drawCurve(paths[forward]);
            }
            curves.set(link, paths);
        }
        context.globalAlpha = 1;
        topologyPackets = topologyPackets.filter(packet => now - packet.begin < 730);
        if (!reducedMotion.matches) {
            for (const {link, forward, begin} of topologyPackets) {
                const curve = curves.get(link)?.[forward];
                if (!curve || begin > now) continue;
                const point = pointOnCurve(curve, (now - begin) / 730);
                context.fillStyle = link.color;
                context.beginPath();
                context.arc(point.x, point.y, 3, 0, Math.PI * 2);
                context.fill();
            }
        }
        context.font = '13px system-ui';
        context.textBaseline = 'middle';
        if (!positions.size) {
            context.fillStyle = '#a6b9ca';
            context.textAlign = 'center';
            context.fillText('Waiting for observed network nodes', width / 2, height / 2);
        }
        for (const {x, y, left, node} of positions.values()) {
            const active = node.state === 'capturing' || node.state === 'external';
            context.fillStyle = active ? '#73dfca' : '#698397';
            context.beginPath();
            context.arc(x, y, active ? 5 : 4, 0, Math.PI * 2);
            context.fill();
            context.fillStyle = active ? '#e7f2f8' : '#a6b9ca';
            context.textAlign = left ? 'right' : 'left';
            context.fillText(node.label, left ? x - 12 : x + 12, y, margin - 20);
        }
        topologyFrame = requestAnimationFrame(drawTopology);
    }

    function stopTopology() {
        cancelAnimationFrame(topologyFrame);
        topologyFrame = 0;
        topologyPackets = [];
    }

    function showLayout(next) {
        layout = next;
        const grouped = layout === 'grouped';
        map.hidden = !grouped;
        byId('packet-map-topology').hidden = grouped;
        byId('packet-map-grouped-description').hidden = !grouped;
        byId('packet-map-topology-description').hidden = grouped;
        byId('packet-map-show-grouped').setAttribute('aria-pressed', String(grouped));
        byId('packet-map-show-topology').setAttribute('aria-pressed', String(!grouped));
        for (const animation of animations) animation.cancel();
        animations.clear();
        syncNetworkFilter();
        if (grouped) stopTopology();
        else if (running && !topologyFrame) topologyFrame = requestAnimationFrame(drawTopology);
    }

    function addPackets(events) {
        if (!events.length) return;
        const now = performance.now();
        const first = events[0][1];
        for (const [seq, timestamp, source, destination, net, protocol, bytes, srcIP, dstIP, sport, dport] of events) {
            const packet = {timestamp, source, destination, network: net, protocol, bytes,
                            srcIP, dstIP, sport, dport};
            const link = flowFor(packet);
            const forward = source === link.left;
            if (forward) link.rightUntil = now + 8000;
            else link.leftUntil = now + 8000;
            updateArrows(link, now);
            if (!network.value || network.value === net) {
                animatePacket(link, forward, Math.min(220, Math.max(timestamp - first, 0)));
            }
            recent.push(packet);
            cursor = seq;
        }
        recent = recent.slice(-300);
        updateTable();
    }

    function pruneLinks(now = performance.now()) {
        for (const [key, link] of links) {
            if (link.leftUntil <= now && link.rightUntil <= now) {
                link.row.remove();
                link.group.linkCount--;
                links.delete(key);
            } else {
                updateArrows(link, now);
            }
        }
        syncNetworkFilter();
    }

    function clearLinks() {
        for (const animation of animations) animation.cancel();
        animations.clear();
        topologyPackets = [];
        pruneLinks(Infinity);
    }

    async function poll(current) {
        try {
            const query = new URLSearchParams({session, after: String(cursor)});
            const response = await api(`/api/live-packets?${query}`, {cache: 'no-store'});
            if (generation !== current) return;
            if (!response.ok) throw Error();
            const snapshot = await response.json();
            if (generation !== current) return;
            if (snapshot.session !== session) {
                session = snapshot.session || '';
                cursor = 0;
                skipped = 0;
                clearLinks();
                recent = [];
                updateTable();
            }
            refreshInventory(snapshot.nodes);
            if (snapshot.live) {
                skipped += snapshot.missed;
                addPackets(snapshot.events);
                cursor = snapshot.sequence;
            }
            const count = snapshot.nodes.filter(node => node.state === 'capturing').length;
            status.textContent = snapshot.live ? `${count} capture points · ${snapshot.nodes.length} containers` :
                'Capture feed offline. Start the local packet collector.';
            status.className = snapshot.live ? 'good' : 'warn';
            byId('packet-map-total').textContent = snapshot.sequence.toLocaleString();
            byId('packet-map-gaps').textContent = skipped ? `${skipped.toLocaleString()} packets skipped in this view` : '';
            byId('packet-map-undecoded').textContent = snapshot.undecoded ?
                `${snapshot.undecoded.toLocaleString()} frames without decoded IP endpoints` : '';
        } catch {
            if (generation === current) {
                status.textContent = 'Packet feed unreachable. Reconnecting…';
                status.className = 'warn';
            }
        } finally {
            if (generation === current) {
                pruneLinks();
                timer = setTimeout(() => poll(current), 450);
            }
        }
    }

    byId('packet-map-show-grouped').addEventListener('click', () => showLayout('grouped'));
    byId('packet-map-show-topology').addEventListener('click', () => showLayout('topology'));
    network.addEventListener('change', () => {
        syncNetworkFilter();
        updateTable();
    });
    return {
        open() {
            if (running) return;
            running = true;
            status.textContent = 'Connecting to live packet capture…';
            showLayout(layout);
            poll(++generation);
        },
        close() {
            if (!running) return;
            running = false;
            stopTopology();
            generation++;
            clearTimeout(timer);
            session = '';
            cursor = 0;
            recent = [];
            clearLinks();
            refreshInventory([]);
        },
    };
}
