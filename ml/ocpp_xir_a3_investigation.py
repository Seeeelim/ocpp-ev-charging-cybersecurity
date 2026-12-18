#!/usr/bin/env python3
"""OCPP-XIR: read-only, provenance-aware investigation timeline (version 2).

Python 3.9+, standard library only. Reads an archived experiment run; never changes
raw sources. Sources: SAP console (JSONL), SteVe log (plain or `docker logs
--timestamps`), Suricata EVE (alert/flow/http/websocket), forwarded Wazuh alerts,
independent PCAP (plain or permessage-deflate WebSocket), MariaDB TSV snapshots,
telemetry CSV, clock records.

Examples:
  python3 ocpp_xir_a3_investigation.py $RUN --tx 19
  python3 ocpp_xir_a3_investigation.py $RUN --tx 19 --exclude sap,steve --label network_independent
  python3 ocpp_xir_a3_investigation.py $RUN --station XIR-CP01 --expected-ip 192.168.100.10
  python3 ocpp_xir_a3_investigation.py $RUN --tx 19 --analysis-time 2026-11-06T19:37:00 --delay wazuh=30,steve=10

Outputs: results/timeline_<label>.md and results/evidence_<label>.json

Changes from version 1 (all backwards compatible with the v1 run layout):
  * PCAP: frames with RSV1 (permessage-deflate) are inflated instead of dropped;
    the HTTP 101 handshake, if captured, is recorded with its extension header.
  * PCAP: any client talking to the CSMS on a lab port is decoded, not only the EVSE.
  * Anchor for network/host correlation = first detector anomaly (no hard-coded value).
  * MariaDB: reads independent/sql_before and independent/sql_after (transaction,
    connector_meter_value) and reports whether an anomalous value persisted.
  * Telemetry: collector-health samples around the anchor appear in the timeline.
  * Clocks: $RUN/clocks.txt is summarised in the report.
  * SteVe: Docker arrival timestamps are kept beside SteVe event timestamps.
  * Suricata: websocket/http/flow events are used; per-packet visibility alerts are
    de-duplicated; websocket payloads become OCPP records (network-only reconstruction).
  * Identity scenario: --station/--expected-ip derive IDENTITY_MISMATCH from PCAP
    handshakes and link SteVe sessions, Suricata sid alerts and forwarded Wazuh alerts.
  * Robustness: --exclude, --delay and --analysis-time; stage completeness in JSON.
"""
import argparse
import csv
import json
import re
import struct
import zlib
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path

CSMS_IP = '192.168.100.20'
LAB_PORTS = (8180, 8181)
STEVE_TS = re.compile(r'(20\d\d-\d\d-\d\d \d\d:\d\d:\d\d,\d{3})')
DOCKER_TS = re.compile(r'^(20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z)\s')
SAP_TS = re.compile(r'(\d{1,2}/\d{1,2}/20\d\d, \d{1,2}:\d\d:\d\d [AP]M)')
STATION_RE = re.compile(r'chargeBoxId=([^,\]]+)')
SESSION_RE = re.compile(r'sessionId=([0-9a-fA-F-]+)')
SAP_STATION = re.compile(r'\|\s*([A-Za-z0-9_-]+)\s*\|')
SOURCES = ('sap', 'steve', 'suricata', 'wazuh', 'pcap', 'db', 'telemetry')


# ----------------------------------------------------------------------------- time
def dt_steve(s):
    m = STEVE_TS.search(s)
    return datetime.strptime(m.group(1), '%Y-%m-%d %H:%M:%S,%f') if m else None


def dt_sap(s):
    m = SAP_TS.search(s)
    return datetime.strptime(m.group(1), '%m/%d/%Y, %I:%M:%S %p') if m else None


def dt_iso(s):
    if s is None:
        return None
    s = str(s).strip().replace('Z', '+00:00')
    s = re.sub(r'\+0000$', '+00:00', s)
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        # Suricata may emit 7-digit fractions or other variants; trim fraction to 6 digits.
        m = re.match(r'(.*?\.\d{6})\d*(.*)$', s)
        if not m:
            return None
        try:
            d = datetime.fromisoformat(m.group(1) + m.group(2))
        except ValueError:
            return None
    if d.tzinfo is not None:
        d = d.astimezone(timezone.utc).replace(tzinfo=None)
    return d


def clock(t):
    return t.strftime('%H:%M:%S.%f')[:-3] if t else 'time unknown'


# ------------------------------------------------------------------------- records
def decode_frame_text(text):
    p = text.find('[')
    if p < 0:
        return None
    try:
        obj, _ = json.JSONDecoder().raw_decode(text[p:].lstrip())
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, list) or len(obj) < 3 or obj[0] not in (2, 3, 4):
        return None
    if not isinstance(obj[1], str):
        return None
    return obj


def record(frame, source, direction, t, ref, station=None, connection=None, arrival=None, session=None):
    typ = frame[0]
    return dict(source=source, direction=direction, time=t, arrival=arrival, ref=ref, type=typ,
                message_id=frame[1], action=frame[2] if typ == 2 else None,
                payload=(frame[3] if typ == 2 and len(frame) > 3 else frame[2] if typ == 3 else {}),
                station=station, connection=connection, session=session)


def read_steve(path):
    """OCPP records plus connection (session) events from steve.log."""
    out, sessions = [], []
    if not path.exists():
        return out, sessions
    with path.open(errors='replace') as f:
        for n, line in enumerate(f, 1):
            dm = DOCKER_TS.match(line)
            arrival = dt_iso(dm.group(1)) if dm else None
            station = STATION_RE.search(line)
            session = SESSION_RE.search(line)
            ref = f'raw/steve.log:{n}'
            if 'Connection is established' in line or 'Connection is closed' in line:
                sessions.append(dict(source='steve', time=dt_steve(line), arrival=arrival, ref=ref,
                                     station=station.group(1) if station else None,
                                     session=session.group(1) if session else None,
                                     event='established' if 'established' in line else 'closed'))
                continue
            direction = 'received' if 'Received: [' in line else 'sent' if 'Sending: [' in line else None
            if not direction:
                continue
            after = line.split(('Received: ' if direction == 'received' else 'Sending: '), 1)[-1]
            frame = decode_frame_text(after)
            if not frame:
                continue
            out.append(record(frame, 'steve', direction, dt_steve(line), ref,
                              station.group(1) if station else None, arrival=arrival,
                              session=session.group(1) if session else None))
    return out, sessions


def read_sap(path):
    out = []
    if not path.exists():
        return out
    with path.open(errors='replace') as f:
        for n, line in enumerate(f, 1):
            try:
                e = json.loads(line)
            except ValueError:
                continue
            msg = str(e.get('message', '')) if isinstance(e, dict) else ''
            if 'sent request payload:' in msg or 'sent response payload:' in msg:
                direction = 'sent'
            elif 'received response payload:' in msg or 'received request payload:' in msg:
                direction = 'received'
            else:
                continue
            frame = decode_frame_text(msg.split('payload:', 1)[-1])
            if not frame:
                continue
            m = SAP_STATION.search(msg)
            out.append(record(frame, 'sap', direction, dt_sap(msg), f'raw/{path.name}:{n}',
                              m.group(1) if m else None))
    return out


def iter_meter_samples(r):
    p = r['payload']
    if r['type'] != 2 or r['action'] != 'MeterValues' or not isinstance(p, dict):
        return
    for mv in p.get('meterValue', []):
        if not isinstance(mv, dict):
            continue
        for s in mv.get('sampledValue', []):
            if not isinstance(s, dict):
                continue
            if s.get('measurand', 'Energy.Active.Import.Register') != 'Energy.Active.Import.Register':
                continue
            unit = s.get('unit', 'Wh')
            if unit not in ('Wh', 'kWh'):
                continue
            try:
                val = float(s['value']) * (1000 if unit == 'kWh' else 1)
            except (KeyError, ValueError, TypeError):
                continue
            yield dict(wh=val, sample_time=mv.get('timestamp'), context=s.get('context', 'Sample.Periodic'),
                       transaction=p.get('transactionId'), connector=p.get('connectorId'))


# ------------------------------------------------------------- PCAP / WebSocket decoder
def ipv4(b):
    return '.'.join(str(x) for x in b)


def iter_pcap_packets(path):
    with path.open('rb') as f:
        h = f.read(24)
        if len(h) < 24:
            return
        opts = {b'\xd4\xc3\xb2\xa1': ('<', 1000000), b'\xa1\xb2\xc3\xd4': ('>', 1000000),
                b'\x4d\x3c\xb2\xa1': ('<', 1000000000), b'\xa1\xb2\x3c\x4d': ('>', 1000000000)}
        if h[:4] not in opts:
            raise ValueError('Not a classic PCAP file (PCAPNG and other formats unsupported)')
        endian, fraction = opts[h[:4]]
        linktype = struct.unpack(endian + 'I', h[20:24])[0]
        if linktype != 1:
            raise ValueError(f'PCAP link type {linktype} unsupported; expected Ethernet (1)')
        while True:
            rh = f.read(16)
            if not rh:
                break
            if len(rh) != 16:
                raise ValueError('Truncated packet header')
            sec, frac, incl, orig = struct.unpack(endian + 'IIII', rh)
            if incl > 20_000_000:
                raise ValueError('Unexpectedly large PCAP record')
            pkt = f.read(incl)
            if len(pkt) != incl:
                raise ValueError('Truncated packet data')
            yield datetime.fromtimestamp(sec + frac / fraction, timezone.utc).replace(tzinfo=None), pkt


def tcp_segment(packet):
    if len(packet) < 14:
        return None
    etype = int.from_bytes(packet[12:14], 'big')
    off = 14
    while etype in (0x8100, 0x88a8):
        if len(packet) < off + 4:
            return None
        etype = int.from_bytes(packet[off + 2:off + 4], 'big')
        off += 4
    if etype != 0x0800 or len(packet) < off + 20:
        return None
    ip = packet[off:]
    if ip[0] >> 4 != 4:
        return None
    ihl = (ip[0] & 0xf) * 4
    if ihl < 20 or len(ip) < ihl + 20 or ip[9] != 6:
        return None
    if (int.from_bytes(ip[6:8], 'big') & 0x1fff) != 0:
        return None
    total = int.from_bytes(ip[2:4], 'big')
    body = ip[ihl:min(len(ip), total)]
    if len(body) < 20:
        return None
    sp, dp, seq = struct.unpack('!HHI', body[:8])
    thl = (body[12] >> 4) * 4
    if thl < 20 or len(body) < thl:
        return None
    return ipv4(ip[12:16]), sp, ipv4(ip[16:20]), dp, seq, body[thl:]


def contiguous_runs(segments):
    """Join TCP segments into contiguous byte runs; a gap starts a new run."""
    segs = sorted(segments, key=lambda x: x[0])
    parts, buf, ranges, end = [], bytearray(), [], None
    for seq, t, data in segs:
        if not data:
            continue
        if end is not None and seq > end:
            if buf:
                parts.append((bytes(buf), ranges))
            buf, ranges, end = bytearray(), [], None
        if end is not None:
            skip = max(0, end - seq)
            if skip >= len(data):
                continue
            data = data[skip:]
            seq += skip
        start_pos = len(buf)
        buf.extend(data)
        ranges.append((start_pos, len(buf), t))
        end = seq + len(data) if end is None else max(end, seq + len(data))
    if buf:
        parts.append((bytes(buf), ranges))
    return parts


class Inflater:
    """permessage-deflate (RFC 7692) with context takeover; falls back to a fresh
    context when a message does not inflate (no_context_takeover negotiated)."""

    def __init__(self):
        self.d = zlib.decompressobj(-15)

    def inflate(self, data):
        for attempt in range(2):
            try:
                out = self.d.decompress(data + b'\x00\x00\xff\xff')
                return out
            except zlib.error:
                self.d = zlib.decompressobj(-15)
        return None


def parse_handshake(buf):
    """Return (offset_after_headers, info) for an HTTP upgrade request or 101 response."""
    marker = buf.find(b'\r\n\r\n')
    if marker < 0 or b'websocket' not in buf[:marker].lower():
        return 0, None
    head = buf[:marker].decode('latin-1')
    lines = head.split('\r\n')
    info = dict(first_line=lines[0], headers={})
    for ln in lines[1:]:
        if ':' in ln:
            k, v = ln.split(':', 1)
            info['headers'][k.strip().lower()] = v.strip()
    m = re.match(r'GET\s+(\S+)', lines[0])
    if m:
        info['uri'] = m.group(1)
    info['extensions'] = info['headers'].get('sec-websocket-extensions')
    return marker + 4, info


def ws_frames(buffer, ranges, first_offset, inflater, stats):
    i = first_offset
    fragments, frag_start, frag_compressed = bytearray(), None, False
    while i + 2 <= len(buffer):
        start = i
        b0, b1 = buffer[i], buffer[i + 1]
        opcode = b0 & 0x0f
        rsv1 = bool(b0 & 0x40)
        if (b0 & 0x30) or opcode not in (0, 1, 2, 8, 9, 10):
            i += 1
            continue
        masked = bool(b1 & 0x80)
        length = b1 & 0x7f
        i += 2
        if length == 126:
            if i + 2 > len(buffer):
                break
            length = int.from_bytes(buffer[i:i + 2], 'big')
            i += 2
        elif length == 127:
            if i + 8 > len(buffer):
                break
            length = int.from_bytes(buffer[i:i + 8], 'big')
            i += 8
        if length > 2_000_000:
            break
        mask = None
        if masked:
            if i + 4 > len(buffer):
                break
            mask = buffer[i:i + 4]
            i += 4
        if i + length > len(buffer):
            break
        payload = bytes(buffer[i:i + length])
        i += length
        if mask:
            payload = bytes(b ^ mask[j % 4] for j, b in enumerate(payload))
        stats['frames_total'] += 1
        if opcode in (8, 9, 10):
            stats['control_frames'] += 1
            continue
        if opcode in (1, 2):
            fragments, frag_start, frag_compressed = bytearray(payload), start, rsv1
        elif opcode == 0 and frag_start is not None:
            fragments.extend(payload)
        else:
            fragments, frag_start = bytearray(), None
            continue
        if not (b0 & 0x80):
            continue
        data = bytes(fragments)
        if frag_compressed:
            stats['compressed_frames'] += 1
            data = inflater.inflate(data)
            if data is None:
                stats['inflate_failures'] += 1
                fragments, frag_start = bytearray(), None
                continue
        fragments, frag_start = bytearray(), None
        try:
            frame = json.loads(data.decode('utf-8'))
        except (UnicodeDecodeError, ValueError):
            stats['non_json_frames'] += 1
            continue
        if not isinstance(frame, list) or len(frame) < 3 or frame[0] not in (2, 3, 4):
            continue
        t = next((ts for lo, hi, ts in ranges if lo <= start < hi), None)
        yield frame, start, t


def read_pcap(run):
    files = sorted((run / 'independent').glob('*.pcap*'))
    files = [p for p in files if not p.name.endswith('.sha256')]
    records, summaries, handshakes = [], [], []
    for path in files:
        streams = defaultdict(list)
        count, lo, hi = 0, None, None
        stats = Counter()
        try:
            for t, raw in iter_pcap_packets(path):
                count += 1
                lo = t if lo is None else min(lo, t)
                hi = t if hi is None else max(hi, t)
                p = tcp_segment(raw)
                if p is None:
                    continue
                src, sp, dst, dp, seq, data = p
                if CSMS_IP not in (src, dst) or (sp not in LAB_PORTS and dp not in LAB_PORTS):
                    continue
                if data:
                    streams[(src, sp, dst, dp)].append((seq, t, data))
            nframes = 0
            inflaters = defaultdict(Inflater)
            for (src, sp, dst, dp), segs in streams.items():
                conn = f'{src}:{sp}>{dst}:{dp}'
                client = src if dst == CSMS_IP else dst
                for buf, ranges in contiguous_runs(segs):
                    offset, hs = parse_handshake(buf)
                    if hs:
                        t0 = ranges[0][2] if ranges else None
                        hs.update(time=t0, connection=conn, client_ip=client, direction='request' if 'uri' in hs else 'response',
                                  ref=f'independent/{path.name}:tcp-{conn}')
                        handshakes.append(hs)
                    for frame, off_in_stream, t in ws_frames(buf, ranges, offset, inflaters[(src, sp, dst, dp)], stats):
                        nframes += 1
                        direction = 'sent' if dst == CSMS_IP else 'sent_from_csms'
                        records.append(record(frame, 'pcap', direction, t,
                                              f'independent/{path.name}:tcp-{conn}:offset-{off_in_stream}',
                                              connection=conn))
            ext = sorted({h.get('extensions') or 'none' for h in handshakes if h['direction'] == 'response'})
            summaries.append({'file': f'independent/{path.name}', 'packet_count': count,
                              'first_packet_utc': lo.isoformat() + 'Z' if lo else None,
                              'last_packet_utc': hi.isoformat() + 'Z' if hi else None,
                              'ocpp_frames_decoded': nframes,
                              'websocket_frames_total': stats['frames_total'],
                              'control_frames': stats['control_frames'],
                              'compressed_frames': stats['compressed_frames'],
                              'inflate_failures': stats['inflate_failures'],
                              'handshakes_captured': sum(1 for h in handshakes if h['direction'] == 'request'),
                              'server_extensions': ext})
        except (OSError, ValueError) as e:
            summaries.append({'file': f'independent/{path.name}', 'error': str(e)})
    return records, summaries, handshakes


# ------------------------------------------------------------------ Suricata / Wazuh
def normalized_flow(x):
    if x is None:
        return None
    try:
        return str(int(Decimal(str(x))))
    except (ValueError, InvalidOperation):
        return str(x)


def read_suricata(path):
    """All lab-relevant EVE events: alerts, flow, http, websocket. Also OCPP records
    decoded from websocket payload events (Suricata 8 websocket parser)."""
    events, records = [], []
    if not path.exists():
        return events, records
    with path.open(errors='replace') as f:
        for n, line in enumerate(f, 1):
            try:
                e = json.loads(line)
            except ValueError:
                continue
            et = e.get('event_type')
            if et not in ('alert', 'flow', 'http', 'websocket'):
                continue
            if CSMS_IP not in (e.get('src_ip'), e.get('dest_ip')):
                continue
            if not ({e.get('src_port'), e.get('dest_port')} & set(LAB_PORTS)):
                continue
            t = dt_iso(e.get('timestamp'))
            alert = e.get('alert') or {}
            http = e.get('http') or {}
            ev = dict(time=t, ref=f'raw/suricata.jsonl:{n}', flow_id=normalized_flow(e.get('flow_id')),
                      event_type=et, src_ip=e.get('src_ip'), src_port=e.get('src_port'),
                      dest_ip=e.get('dest_ip'), dest_port=e.get('dest_port'),
                      signature=alert.get('signature'), signature_id=alert.get('signature_id'),
                      action=alert.get('action'), http_url=http.get('url'), http_status=http.get('status'),
                      flow_start=dt_iso((e.get('flow') or {}).get('start')))
            events.append(ev)
            ws = e.get('websocket') or {}
            payload = ws.get('payload')
            if et == 'websocket' and isinstance(payload, str):
                frame = decode_frame_text(payload)
                if frame:
                    conn = f"{e.get('src_ip')}:{e.get('src_port')}>{e.get('dest_ip')}:{e.get('dest_port')}"
                    records.append(record(frame, 'suricata', 'sent' if e.get('dest_ip') == CSMS_IP else 'sent_from_csms',
                                          t, ev['ref'], connection=conn))
    return events, records


def read_wazuh(path):
    out = []
    if not path.exists():
        return out
    with path.open(errors='replace') as f:
        for n, line in enumerate(f, 1):
            try:
                e = json.loads(line)
            except ValueError:
                continue
            rule = e.get('rule') or {}
            d = e.get('data') or {}
            groups = rule.get('groups') or []
            origin = 'suricata' if 'suricata' in groups or 'suricata' in str(rule.get('description', '')).lower() else 'host'
            out.append(dict(time=dt_iso(e.get('timestamp')), ref=f'raw/wazuh.jsonl:{n}',
                            flow_id=normalized_flow(d.get('flow_id')), rule=rule.get('id'),
                            description=rule.get('description'), agent=(e.get('agent') or {}).get('name'),
                            original_time=dt_iso(d.get('timestamp')), origin=origin,
                            signature_id=str(((d.get('alert') or {}).get('signature_id')) or ''),
                            independent_confirmation=False))
    return out


# ------------------------------------------------------------------ DB / telemetry / clocks
def read_tsv(path):
    try:
        with path.open(errors='replace') as f:
            return list(csv.DictReader(f, delimiter='\t'))
    except (OSError, UnicodeError):
        return []


def database_snapshots(run, tx, legacy):
    """independent/sql_before and sql_after: transaction.tsv, connector_meter_value.tsv, stamp_utc.txt.
    Legacy: a single TSV with transaction_pk (--db or independent/transactions.tsv)."""
    snaps = {}
    for phase in ('before', 'after'):
        d = run / 'independent' / f'sql_{phase}'
        if not d.is_dir():
            continue
        stamp = (d / 'stamp_utc.txt').read_text().strip() if (d / 'stamp_utc.txt').exists() else None
        tx_rows = [r for r in read_tsv(d / 'transaction.tsv') if tx is None or str(r.get('transaction_pk')) == str(tx)]
        mv_rows = [r for r in read_tsv(d / 'connector_meter_value.tsv') if tx is None or str(r.get('transaction_pk')) == str(tx)]
        snaps[phase] = dict(stamp_utc=stamp, transaction_rows=tx_rows, meter_value_rows=mv_rows,
                            ref=f'independent/sql_{phase}/')
    if not snaps and legacy is not None and legacy.exists():
        rows = [r for r in read_tsv(legacy) if tx is None or str(r.get('transaction_pk')) == str(tx)]
        snaps['legacy'] = dict(stamp_utc=None, transaction_rows=rows, meter_value_rows=[], ref=f'independent/{legacy.name}')
    return snaps


def persistence_verdict(snaps, values):
    """Did any anomalous meter value end up in connector_meter_value after the run?"""
    after = snaps.get('after')
    if not after or after['meter_value_rows'] == [] and not (after['transaction_rows']):
        return 'UNKNOWN (no sql_after snapshot with rows)', []
    hits = []
    for r in after['meter_value_rows']:
        try:
            v = float(r.get('value'))
        except (TypeError, ValueError):
            continue
        if any(abs(v - w) < 0.01 for w in values):
            hits.append(r)
    if not values:
        return 'NOT APPLICABLE (no anomalous value)', []
    if hits:
        return 'PERSISTED (anomalous value present in connector_meter_value after the run)', hits
    if not after['meter_value_rows']:
        return 'UNKNOWN (sql_after has no connector_meter_value rows for this transaction)', []
    return 'NOT PERSISTED (anomalous value absent from connector_meter_value after the run)', []


def read_telemetry(run):
    path = run / 'independent' / 'csms_metrics.csv'
    if not path.exists():
        return []
    try:
        with path.open() as f:
            rows = list(csv.DictReader(f))
    except (OSError, ValueError):
        return []
    out = []
    for i, r in enumerate(rows, 2):
        t = dt_iso(r.get('timestamp_utc'))
        if t:
            out.append(dict(time=t, ref=f'independent/csms_metrics.csv:{i}', row=r))
    return out


def read_clocks(run):
    p = run / 'clocks.txt'
    if not p.exists():
        return None
    text = p.read_text(errors='replace')
    keep = [ln.strip() for ln in text.splitlines()
            if re.search(r'(^==|^#|System time|Last offset|RMS offset|Leap status|Time zone|System clock synchronized|NTP service|Universal time)', ln)]
    return dict(ref='clocks.txt', lines=keep[:60])


# ------------------------------------------------------------------------- availability
def parse_delays(spec):
    out = {}
    for part in (spec or '').split(','):
        part = part.strip()
        if not part:
            continue
        if '=' not in part:
            raise SystemExit(f'--delay expects source=seconds, got {part!r}')
        k, v = part.split('=', 1)
        if k.strip() not in SOURCES:
            raise SystemExit(f'--delay unknown source {k!r}; choose from {", ".join(SOURCES)}')
        out[k.strip()] = float(v)
    return out


def available(source, t, analysis_time, delays, withheld):
    """A record is available if its event time plus the source's delay is not after the analysis time."""
    if analysis_time is None or t is None:
        return True
    if t + timedelta(seconds=delays.get(source, 0)) <= analysis_time:
        return True
    withheld[source] += 1
    return False


# ------------------------------------------------------------------------------ main
def run_analysis(args):
    run = args.run.expanduser().resolve()
    if not run.is_dir():
        raise SystemExit(f'Run directory not found: {run}')
    excluded = {x.strip() for x in args.exclude.split(',') if x.strip()}
    if excluded - set(SOURCES):
        raise SystemExit(f'Unsupported --exclude source(s): {excluded}; choose from {", ".join(SOURCES)}')
    if args.no_pcap:
        excluded.add('pcap')
    if args.no_db:
        excluded.add('db')
    delays = parse_delays(args.delay)
    analysis_time = dt_iso(args.analysis_time) if args.analysis_time else None
    if args.analysis_time and analysis_time is None:
        raise SystemExit('--analysis-time must be ISO 8601, e.g. 2026-11-06T19:37:00')
    withheld = Counter()

    # ---- read sources
    records, sessions, handshakes, capture = [], [], [], []
    if 'sap' not in excluded:
        sap = run / 'raw/sap.console'
        if not sap.exists():
            sap = run / 'raw/sap.jsonl'
        records += read_sap(sap)
    if 'steve' not in excluded:
        st, sessions = read_steve(run / 'raw/steve.log')
        records += st
    if 'pcap' not in excluded:
        pr, capture, handshakes = read_pcap(run)
        records += pr
    sur_events, sur_records = ([], []) if 'suricata' in excluded else read_suricata(run / 'raw/suricata.jsonl')
    records += sur_records
    wazuh_all = [] if 'wazuh' in excluded else read_wazuh(run / 'raw/wazuh.jsonl')
    snaps = {} if 'db' in excluded else database_snapshots(run, args.tx, args.db or (run / 'independent/transactions.tsv'))
    telemetry = [] if 'telemetry' in excluded else read_telemetry(run)
    clocks = read_clocks(run)

    # ---- delayed / not-yet-arrived records
    records = [r for r in records if available(r['source'], r['arrival'] or r['time'], analysis_time, delays, withheld)]
    sessions = [s for s in sessions if available('steve', s['arrival'] or s['time'], analysis_time, delays, withheld)]
    sur_events = [e for e in sur_events if available('suricata', e['time'], analysis_time, delays, withheld)]
    wazuh_all = [w for w in wazuh_all if available('wazuh', w['time'], analysis_time, delays, withheld)]
    handshakes = [h for h in handshakes if available('pcap', h.get('time'), analysis_time, delays, withheld)]

    requests, responses = defaultdict(list), defaultdict(list)
    for r in records:
        (requests if r['type'] == 2 else responses)[r['message_id']].append(r)
    select_priority = {'steve': 0, 'sap': 1, 'pcap': 2, 'suricata': 3}
    timeline = []

    def push(t, source, detail, refs, certainty, arrival=None):
        timeline.append(dict(time=t, source=source, detail=detail, evidence=refs, certainty=certainty,
                             arrival=clock(arrival) if arrival else None))

    stages = {}
    anomalies, logical, injected_values = [], [], []
    tx_present = args.tx is not None

    # ================================================================ transaction scenario
    if tx_present:
        for mid, obs in requests.items():
            cands = [x for x in obs if x['action'] == 'MeterValues' and isinstance(x['payload'], dict)
                     and str(x['payload'].get('transactionId')) == str(args.tx)]
            if not cands:
                continue
            canonical = sorted(cands, key=lambda x: (select_priority.get(x['source'], 5), x['time'] is None))[0]
            for s in iter_meter_samples(canonical):
                logical.append(dict(**s, time=canonical['time'], message_id=mid, preferred_source=canonical['source'],
                                    observation_refs=sorted({o['ref'] for o in cands}),
                                    response_refs=sorted({o['ref'] for o in responses.get(mid, [])}),
                                    sources=sorted({o['source'] for o in cands}), observations=cands))
        logical.sort(key=lambda x: (x['time'] is None, x['time'] or datetime.max, x['message_id']))
        previous = {}
        for x in logical:
            key = (x['transaction'], x['connector'])
            old = previous.get(key)
            if old and old['time'] and x['time']:
                dt = (x['time'] - old['time']).total_seconds()
                delta = x['wh'] - old['wh']
                if 0 <= dt <= args.window_s:
                    rule = ('A3_IMPLAUSIBLE_ENERGY_JUMP' if delta > args.jump_wh else
                            'A3_CUMULATIVE_REGISTER_DECREASE' if delta < -0.1 else None)
                    if rule:
                        anomalies.append(dict(rule=rule, time=x['time'], delta_wh=round(delta, 2), seconds=round(dt, 3),
                                              message_id=x['message_id'],
                                              anomalous_wh=x['wh'] if rule == 'A3_IMPLAUSIBLE_ENERGY_JUMP' else old['wh'],
                                              evidence=sorted(set(old['observation_refs'] + x['observation_refs'])),
                                              sources=sorted(set(old['sources'] + x['sources'])),
                                              note=f'Lab threshold: +{args.jump_wh:g} Wh or any decrease within {args.window_s:g} s; not a validated physical limit'))
            previous[key] = x
        injected_values = sorted({a['anomalous_wh'] for a in anomalies})
        if args.injected_wh is not None:
            injected_values = sorted(set(injected_values) | {args.injected_wh})
        anomalous_msgs = {a['message_id'] for a in anomalies if a['rule'] == 'A3_IMPLAUSIBLE_ENERGY_JUMP'}
        if not anomalous_msgs and args.injected_wh is not None:
            anomalous_msgs = {x['message_id'] for x in logical if abs(x['wh'] - args.injected_wh) < 0.001}
        focus = next((x for x in logical if x['message_id'] in anomalous_msgs), None)

        # StartTransaction linked by message ID + transaction ID in the CALLRESULT
        start_refs = []
        for mid, resps in responses.items():
            if not any(isinstance(r['payload'], dict) and str(r['payload'].get('transactionId')) == str(args.tx) for r in resps):
                continue
            starts = [r for r in requests.get(mid, []) if r['action'] == 'StartTransaction']
            if starts:
                x = sorted(starts, key=lambda r: select_priority.get(r['source'], 9))[0]
                start_refs = sorted({r['ref'] for r in starts + resps})
                push(x['time'], x['source'].upper(), f'StartTransaction linked to transaction {args.tx}; matching CALLRESULT carries the transaction ID.',
                     start_refs, 'MESSAGE_ID_AND_TRANSACTION_ID', x['arrival'])
        # StopTransaction for this transaction
        stop_refs = []
        for mid, obs in requests.items():
            stops = [r for r in obs if r['action'] == 'StopTransaction' and isinstance(r['payload'], dict)
                     and str(r['payload'].get('transactionId')) == str(args.tx)]
            if stops:
                x = sorted(stops, key=lambda r: select_priority.get(r['source'], 9))[0]
                stop_refs = sorted({r['ref'] for r in stops + responses.get(mid, [])})
                reason = x['payload'].get('reason')
                push(x['time'], x['source'].upper(), f'StopTransaction for transaction {args.tx}; meterStop={x["payload"].get("meterStop")}, reason={reason if reason is not None else "absent (SteVe stores NULL)"}.',
                     stop_refs, 'MESSAGE_ID_AND_TRANSACTION_ID', x['arrival'])

        positions = set()
        if focus:
            ix = logical.index(focus)
            positions.update(j for j in (ix - 2, ix - 1, ix, ix + 1, ix + 2) if 0 <= j < len(logical))
        else:
            positions.update(range(min(len(logical), 12)))
        for idx in sorted(positions):
            x = logical[idx]
            for o in sorted(x['observations'], key=lambda r: (r['time'] is None, r['time'] or datetime.max, select_priority.get(r['source'], 9))):
                push(o['time'], o['source'].upper(),
                     f'Observed OCPP MeterValues {x["wh"]:g} Wh (tx {args.tx}, message {x["message_id"]}); {o["direction"]}.',
                     [o['ref']], 'EXACT_OCPP_MESSAGE_ID_AND_PAYLOAD', o['arrival'])
            if focus and x is focus:
                for o in sorted(responses.get(x['message_id'], []), key=lambda r: (r['time'] is None, r['time'] or datetime.max)):
                    push(o['time'], o['source'].upper(), f'Matching OCPP CALLRESULT for anomalous MeterValues message {x["message_id"]}; the CSMS accepted it.',
                         [o['ref']], 'EXACT_MESSAGE_ID', o['arrival'])
        for a in anomalies:
            push(a['time'], 'OCPP-XIR DETECTOR', f'{a["rule"]}: change {a["delta_wh"]:+g} Wh within {a["seconds"]:g} s (sources: {", ".join(a["sources"])}).',
                 a['evidence'], 'DERIVED_FROM_MEASUREMENTS')

        # stages for completeness
        if focus:
            ix = logical.index(focus)
            pre = [x for x in logical[:ix]]
            post = [x for x in logical[ix + 1:]]
        else:
            pre, post = logical, []
        stages = {
            'start_transaction_linked': dict(recovered=bool(start_refs), evidence=start_refs),
            'normal_readings_before': dict(recovered=len(pre) >= 1, evidence=sorted({r for x in pre for r in x['observation_refs']})[:6]),
            'anomalous_message_observed': dict(recovered=focus is not None, evidence=focus['observation_refs'] if focus else []),
            'anomalous_message_accepted': dict(recovered=bool(focus and focus['response_refs']), evidence=focus['response_refs'] if focus else []),
            'reading_after_anomaly': dict(recovered=len(post) >= 1, evidence=sorted({r for x in post for r in x['observation_refs']})[:6]),
            'stop_transaction_linked': dict(recovered=bool(stop_refs), evidence=stop_refs),
        }

    # ================================================================ identity scenario
    mismatches = []
    for h in handshakes:
        if h['direction'] != 'request':
            continue
        uri = h.get('uri', '')
        if args.station and not uri.rstrip('/').endswith('/' + args.station):
            continue
        push(h['time'], 'PCAP', f'WebSocket upgrade request from {h["connection"].split(">")[0]} for {uri}.', [h['ref']], 'ENDPOINT_AND_URI')
        if args.station and args.expected_ip and h['client_ip'] != args.expected_ip:
            mismatches.append(h)
            push(h['time'], 'OCPP-XIR DETECTOR', f'IDENTITY_MISMATCH: {args.station} claimed from {h["client_ip"]}, expected {args.expected_ip}.',
                 [h['ref']], 'DERIVED_FROM_PCAP_ENDPOINT')
    for h in handshakes:
        if h['direction'] == 'response':
            push(h['time'], 'PCAP', f'{h["first_line"]} on {h["connection"]}; extensions: {h.get("extensions") or "none"}.', [h['ref']], 'ENDPOINT')
    for s in sessions:
        if args.station and s['station'] != args.station:
            continue
        push(s['time'], 'STEVE', f'Connection {s["event"]} for chargeBoxId={s["station"]}, sessionId={s["session"]}.', [s['ref']], 'SESSION_ID', s['arrival'])
    if args.station or not tx_present:
        # identity-scenario OCPP records on non-expected connections
        for mid, obs in requests.items():
            shown = False
            for o in obs:
                if o['source'] in ('pcap', 'suricata') and o['connection'] and args.expected_ip and not o['connection'].startswith(args.expected_ip + ':'):
                    push(o['time'], o['source'].upper(), f'{o["action"]} CALL {mid} on {o["connection"]}.', [o['ref']], 'EXACT_OCPP_MESSAGE_ID_AND_ENDPOINT')
                    shown = True
                elif o['source'] == 'steve' and o['action'] in ('BootNotification', 'Heartbeat') and (args.station and o['station'] == args.station) and not tx_present:
                    push(o['time'], 'STEVE', f'{o["action"]} CALL {mid} received on session {o["session"]}.', [o['ref']], 'EXACT_OCPP_MESSAGE_ID_AND_SESSION', o['arrival'])
                    shown = True
            if shown:
                action = obs[0]['action']
                for r in responses.get(mid, []):
                    push(r['time'], r['source'].upper(), f'CALLRESULT for {mid} ({action}): {json.dumps(r["payload"])[:80]}.', [r['ref']], 'EXACT_MESSAGE_ID', r['arrival'])

    # ================================================================ network / host correlation
    # Database-only detector: the same monotonic-register rules over connector_meter_value rows
    # of the after-snapshot. Works with every log hidden; event time = the sample's value_timestamp.
    db_anomalies = []
    after = snaps.get('after')
    if tx_present and after:
        rows = []
        for r in after['meter_value_rows']:
            if r.get('measurand', 'Energy.Active.Import.Register') != 'Energy.Active.Import.Register':
                continue
            try:
                t = datetime.strptime(str(r.get('value_timestamp'))[:26], '%Y-%m-%d %H:%M:%S.%f') if '.' in str(r.get('value_timestamp')) else datetime.strptime(str(r.get('value_timestamp'))[:19], '%Y-%m-%d %H:%M:%S')
                rows.append((t, float(r.get('value')) * (1000 if r.get('unit') == 'kWh' else 1)))
            except (TypeError, ValueError):
                continue
        rows.sort()
        for (t0, v0), (t1, v1) in zip(rows, rows[1:]):
            dt, delta = (t1 - t0).total_seconds(), v1 - v0
            if 0 <= dt <= args.window_s:
                rule = ('DB_IMPLAUSIBLE_ENERGY_JUMP' if delta > args.jump_wh else 'DB_CUMULATIVE_REGISTER_DECREASE' if delta < -0.1 else None)
                if rule:
                    db_anomalies.append(dict(rule=rule, time=t1, delta_wh=round(delta, 2), seconds=round(dt, 3), anomalous_wh=v1 if 'JUMP' in rule else v0))
                    push(t1, 'OCPP-XIR DETECTOR (DB)', f'{rule}: stored register changed {delta:+g} Wh within {dt:g} s in connector_meter_value.',
                         [after['ref'] + 'connector_meter_value.tsv'], 'DERIVED_FROM_DATABASE')
        if db_anomalies and not injected_values:
            injected_values = sorted({a['anomalous_wh'] for a in db_anomalies})
    anchor = (anomalies[0]['time'] if anomalies else
              db_anomalies[0]['time'] if db_anomalies else
              mismatches[0]['time'] if mismatches else
              next((e['time'] for e in sur_events if e['event_type'] == 'alert' and e['signature_id'] not in (1000001, '1000001')), None) or
              (logical[-1]['time'] if logical else None))
    network = []
    if anchor is not None:
        near = [e for e in sur_events if e['time'] and abs((e['time'] - anchor).total_seconds()) <= args.net_window_s]
        # Specific alerts first, then http/flow/websocket, then one representative visibility alert per flow.
        specific = [e for e in near if e['event_type'] == 'alert' and e['signature_id'] not in (1000001, '1000001')]
        other = [e for e in near if e['event_type'] != 'alert']
        seen = set()
        generic = []
        for e in near:
            if e['event_type'] == 'alert' and e['signature_id'] in (1000001, '1000001') and e['flow_id'] not in seen:
                seen.add(e['flow_id'])
                generic.append(e)
        network = (specific + other + generic)[:12]
        for e in specific:
            push(e['time'], 'SURICATA', f'alert sid {e["signature_id"]} "{e["signature"]}" ({e["action"]}) {e["src_ip"]}:{e["src_port"]}>{e["dest_ip"]}:{e["dest_port"]}, flow_id {e["flow_id"]}.',
                 [e['ref']], 'FLOW_ID_AND_ENDPOINT')
        for e in other[:4]:
            extra = f' url {e["http_url"]} status {e["http_status"]}' if e['event_type'] == 'http' else ''
            push(e['time'], 'SURICATA', f'{e["event_type"]} record {e["src_ip"]}:{e["src_port"]}>{e["dest_ip"]}:{e["dest_port"]}, flow_id {e["flow_id"]}{extra}.',
                 [e['ref']], 'FLOW_ID_AND_ENDPOINT')
        for e in generic[:2]:
            push(e['time'], 'SURICATA', f'visibility alert sid 1000001 on flow_id {e["flow_id"]}; proves the connection was live, not the payload.',
                 [e['ref']], 'TEMPORAL_CANDIDATE')
    flows = {e['flow_id'] for e in network if e['flow_id']}
    specific_sids = {str(e['signature_id']) for e in network if e['event_type'] == 'alert' and str(e['signature_id']) != '1000001'}
    wazuh = [w for w in wazuh_all if w['origin'] == 'suricata' and (w['flow_id'] in flows or (w['signature_id'] in specific_sids and anchor and w['time'] and abs((w['time'] - anchor).total_seconds()) <= args.net_window_s))]
    for w in wazuh[:5]:
        lat = f'; forwarding delay {(w["time"] - w["original_time"]).total_seconds():.3f} s (cross-host clocks)' if w['time'] and w['original_time'] else ''
        push(w['time'], 'WAZUH', f'Forwarded Suricata alert (Wazuh rule {w["rule"]}, agent {w["agent"]}) for flow_id {w["flow_id"]}; same detection seen a second time, not independent{lat}.',
             [w['ref']], 'FORWARDED_COPY_BY_FLOW_ID')
    host_alerts = [w for w in wazuh_all if w['origin'] == 'host' and anchor and w['time'] and abs((w['time'] - anchor).total_seconds()) <= args.net_window_s]
    for w in host_alerts[:5]:
        push(w['time'], 'WAZUH', f'Host alert rule {w["rule"]} "{w["description"]}" on agent {w["agent"]}.', [w['ref']], 'TEMPORAL_CANDIDATE')

    # ================================================================ DB and telemetry
    verdict, hits = persistence_verdict(snaps, injected_values) if tx_present else ('NOT APPLICABLE (no --tx)', [])
    for phase, s in snaps.items():
        n_tx, n_mv = len(s['transaction_rows']), len(s['meter_value_rows'])
        row = s['transaction_rows'][0] if s['transaction_rows'] else None
        scope = f'for tx {args.tx}' if tx_present else '(all exported rows)'
        detail = f'MariaDB snapshot {phase} ({s["stamp_utc"] or "no UTC stamp"}): {n_tx} transaction row(s), {n_mv} connector_meter_value row(s) {scope}'
        if row:
            detail += f'; {"tx " + str(row.get("transaction_pk")) + ": " if not tx_present else ""}stop_value={row.get("stop_value")}, stop_reason={row.get("stop_reason")}'
        push(dt_iso(s['stamp_utc']), 'MARIADB', detail + '.', [s['ref']], 'DATABASE_STATE')
    if tx_present and stages:
        stages['anomalous_value_persistence_known'] = dict(recovered=not verdict.startswith('UNKNOWN') and not verdict.startswith('NOT APPLICABLE'),
                                                            evidence=[snaps['after']['ref']] if 'after' in snaps else [])
    if anchor and telemetry:
        before = max((m for m in telemetry if m['time'] <= anchor), key=lambda m: m['time'], default=None)
        after = min((m for m in telemetry if m['time'] > anchor), key=lambda m: m['time'], default=None)
        for m in (before, after):
            if m:
                r = m['row']
                push(m['time'], 'TELEMETRY', f'Collector health: cpu {r.get("cpu_pct")}%, mem {r.get("memory_used_pct")}%, rx_dropped {r.get("rx_dropped")}, tcp_connect_ok {r.get("tcp_connect_ok")}, wazuh_agent_active {r.get("wazuh_agent_active")}.',
                     [m['ref']], 'COLLECTOR_HEALTH')

    # ================================================================ status
    findings = []
    if anomalies:
        findings.append('MEASUREMENT_ANOMALY_DETECTED')
    if db_anomalies:
        findings.append('DATABASE_REGISTER_ANOMALY')
    if mismatches or specific_sids:
        findings.append('IDENTITY_MISMATCH_DETECTED' if mismatches or '1000004' in specific_sids else 'NETWORK_ALERT_PRESENT')
    status = ' + '.join(findings) if findings else ('NO_ANOMALY_IN_AVAILABLE_EVIDENCE' if records or sur_events else 'INSUFFICIENT_EVIDENCE')

    timeline.sort(key=lambda e: (e['time'] is None, e['time'] or datetime.max, e['source']))
    label = args.label or ('no_' + '_'.join(sorted(excluded)) if excluded else 'full')
    if analysis_time and not args.label:
        label += '_delayed'
    recovered = sum(1 for s in stages.values() if s['recovered'])
    certainty_counts = Counter(e['certainty'] for e in timeline)

    lines = [f'# OCPP-XIR investigation: run `{run.name}`' + (f', transaction {args.tx}' if tx_present else '') + (f', station {args.station}' if args.station else ''),
             f'Excluded sources: `{",".join(sorted(excluded)) or "none"}` | analysis time: `{args.analysis_time or "all evidence"}` | delays: `{args.delay or "none"}`',
             f'**Detection result: {status}**', '',
             '## Investigation timeline',
             'Times are each source\'s own clock label (all lab VMs run UTC). `arrival=` is the Docker log arrival time where available. Cross-source ordering is PROVISIONAL unless `clocks.txt` shows the offsets.', '']
    if timeline:
        for i, e in enumerate(timeline, 1):
            arr = f' (arrival={e["arrival"]})' if e['arrival'] else ''
            lines += [f'{i}. **{clock(e["time"])}{arr} | {e["source"]}**  ', f'   {e["detail"]}  ',
                      f'   Evidence: `{", ".join(e["evidence"]) or "none"}`. Link: `{e["certainty"]}`.\n']
    else:
        lines.append('No sequence can be reconstructed from the available sources.\n')
    lines += ['## Findings and corroboration',
              f'- Records read per source: {dict(Counter(r["source"] for r in records))}.',
              f'- Records withheld by delay/analysis time: {dict(withheld) or "none"}.']
    if tx_present:
        lines += [f'- MeterValues messages for transaction {args.tx}: {len(logical)} unique OCPP message IDs (duplicate source copies merged).',
                  f'- Detector anomalies from messages: {len(anomalies)}; from database rows: {len(db_anomalies)}. Anomalous value(s): {injected_values or "none"}.',
                  f'- Attack stages recovered: {recovered}/{len(stages)} ' + ', '.join(f'{k}={"yes" if v["recovered"] else "no"}' for k, v in stages.items()) + '.',
                  f'- MariaDB persistence of the anomalous value: {verdict}.']
    if args.station:
        lines.append(f'- Identity mismatches for {args.station}: {len(mismatches)} from PCAP handshakes; Suricata specific alerts: {sorted(specific_sids) or "none"}.')
    lines += [f'- Suricata events near the anchor: {len(network)} (specific alerts {len([e for e in network if e["event_type"]=="alert" and str(e["signature_id"])!="1000001"])}).',
              f'- Forwarded Wazuh copies matched by flow_id/signature: {len(wazuh)} (never counted as independent detections).',
              f'- Links by certainty: {dict(certainty_counts)}.', '']
    lines.append('## Packet capture coverage')
    if capture:
        for s in capture:
            if 'error' in s:
                lines.append(f'- `{s["file"]}`: ERROR {s["error"]}')
            else:
                lines.append(f'- `{s["file"]}`: packets={s["packet_count"]}, {s["first_packet_utc"]} to {s["last_packet_utc"]}; WebSocket frames={s["websocket_frames_total"]} (control {s["control_frames"]}, compressed {s["compressed_frames"]}, inflate failures {s["inflate_failures"]}); decoded OCPP frames={s["ocpp_frames_decoded"]}; handshakes captured={s["handshakes_captured"]}; server extensions={s["server_extensions"]}')
    else:
        lines.append('- No independent packet capture used.')
    lines += ['', '## Clocks']
    if clocks:
        lines += [f'- `{clocks["ref"]}`:'] + [f'    {ln}' for ln in clocks['lines']]
    else:
        lines.append('- No clocks.txt in the run; offsets unverified.')
    lines += ['', '## Limits',
              '- Suricata visibility alerts (sid 1000001) prove the connection was live, not what it carried.',
              '- A forwarded Suricata alert in Wazuh is the same detection seen twice.',
              '- SAP console timestamps have 1-second precision; SAP-to-SteVe latency is not measurable from them.',
              '- A transaction row proves the transaction existed; only connector_meter_value rows show which samples were stored.',
              '- If sources are missing, the report says insufficient evidence, not absence of an attack.']
    out = run / 'results'
    out.mkdir(parents=True, exist_ok=True)
    md, js = out / f'timeline_{label}.md', out / f'evidence_{label}.json'
    report = dict(run=str(run), label=label, transaction=args.tx, station=args.station, expected_ip=args.expected_ip,
                  excluded=sorted(excluded), analysis_time=args.analysis_time, delays=delays, withheld=dict(withheld),
                  status=status, source_counts=dict(Counter(r['source'] for r in records)),
                  meter_message_count=len(logical), anomalies=[dict(a, time=clock(a['time'])) for a in anomalies],
                  anomalous_values=injected_values, db_anomalies=[dict(a, time=clock(a['time'])) for a in db_anomalies], stages=stages, stages_recovered=recovered, stages_total=len(stages),
                  identity_mismatches=[dict(h, time=clock(h.get('time'))) for h in mismatches],
                  incident_timeline=[dict(x, time=clock(x['time'])) for x in timeline],
                  certainty_counts=dict(certainty_counts),
                  pcap_captures=capture, pcap_ocpp_frames=sum(1 for r in records if r['source'] == 'pcap'),
                  handshakes=[dict(h, time=clock(h.get('time'))) for h in handshakes],
                  suricata_events=[dict(e, time=clock(e['time']), flow_start=clock(e['flow_start'])) for e in network],
                  forwarded_wazuh=[dict(w, time=clock(w['time']), original_time=clock(w['original_time'])) for w in wazuh],
                  db_snapshots={k: dict(v, stamp_utc=v['stamp_utc']) for k, v in snaps.items()}, persistence=verdict, persisted_rows=hits,
                  telemetry_samples=len(telemetry), clocks=clocks)
    md.write_text('\n'.join(lines) + '\n')
    js.write_text(json.dumps(report, indent=2, default=str) + '\n')
    print('Detection:', status)
    if tx_present:
        print('OCPP MeterValues message IDs:', len(logical), '| anomaly findings:', len(anomalies), '| stages recovered:', f'{recovered}/{len(stages)}')
        print('MariaDB persistence:', verdict)
    print('PCAP OCPP frames:', report['pcap_ocpp_frames'], '| Suricata events:', len(network), '| forwarded Wazuh:', len(wazuh), '| withheld:', dict(withheld) or 'none')
    print('Timeline:', md)
    print('Evidence JSON:', js)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('run', type=Path)
    p.add_argument('--tx', type=int, default=None, help='transaction ID to investigate (omit for identity scenarios)')
    p.add_argument('--station', default=None, help='chargeBoxId to watch, e.g. XIR-CP01')
    p.add_argument('--expected-ip', default=None, help='address the station is expected to use, e.g. 192.168.100.10')
    p.add_argument('--exclude', default='', help='comma list of sources to hide: ' + ','.join(SOURCES))
    p.add_argument('--delay', default='', help='simulated arrival delay per source, e.g. wazuh=30,steve=10 (seconds)')
    p.add_argument('--analysis-time', default=None, help='ISO time at which the analysis is run; later arrivals are withheld')
    p.add_argument('--label', default='', help='output label; default full or no_<excluded>')
    p.add_argument('--db', type=Path, default=None, help='legacy single TSV with transaction_pk')
    p.add_argument('--no-pcap', action='store_true', help='same as --exclude pcap')
    p.add_argument('--no-db', action='store_true', help='same as --exclude db')
    p.add_argument('--jump-wh', type=float, default=10000.0, help='lab threshold: Wh increase within the window (default 10000)')
    p.add_argument('--window-s', type=float, default=60.0, help='window between consecutive readings for the rules (default 60 s)')
    p.add_argument('--net-window-s', type=float, default=35.0, help='window around the anchor for Suricata/Wazuh/telemetry (default 35 s)')
    p.add_argument('--injected-wh', type=float, default=None, help='optional known injected value, for stage checks only')
    args = p.parse_args()
    run_analysis(args)


if __name__ == '__main__':
    main()
