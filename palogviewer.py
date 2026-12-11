#!/usr/bin/env python3
"""
Check in the Strata Logging Service logs whether traffic for a given address got through.
Read-only.

WARNING: this uses the Strata Cloud Manager Log Viewer endpoint, which is NOT documented
by Palo Alto. The path and the response format may change.

Environment variables:
    SCM_CLIENT_ID, SCM_CLIENT_SECRET, SCM_TSG_ID
    SCM_LOG_HOST   regional host, e.g. <name>.api.prismaaccess.com (or use --host)
    SSL_CERT_FILE  internal CA bundle, if the company proxy/CA re-signs TLS
                   (REQUESTS_CA_BUNDLE, when set, takes precedence)

The filter uses the syntax of tcpdump capture filters (see pcap-filter(7)):
    [tcp|udp|icmp|icmp6|sctp|esp|gre|ip|ip6] [src|dst] host|net|port|portrange VALUE
    proto N, net A mask M, and / or / not (&& || !), parentheses
Always quote the expression. In the logs 'src' is the side that opened the session.

Examples:
    python3 palogviewer.py 'host 192.0.2.25'
    python3 palogviewer.py 'src net 192.0.2.0/24 and tcp dst port 443'
    python3 palogviewer.py 'src host 192.0.2.25 and (dst port 80 or 443) and not dst net 10.0.0.0/8'

    # time range (local time) and CSV export
    python3 palogviewer.py 'net 192.0.2.0/24' --from "2026-12-04 09:00" --to "2026-12-04 10:00" --csv result.csv

    # interface aliases/descriptions: from the SCM configuration and/or a local CSV
    python3 palogviewer.py --list-interfaces --if-folder "My-Folder"
    python3 palogviewer.py 'host 192.0.2.25' --if-folder "My-Folder"
    python3 palogviewer.py 'host 192.0.2.25' --if-template interfaces.csv
    python3 palogviewer.py 'host 192.0.2.25' --if-map interfaces.csv

    # filter on Action and/or Session End Reason (comma = or, '*' allowed; both options = and)
    python3 palogviewer.py 'host 192.0.2.25' --action deny,drop
    python3 palogviewer.py 'host 192.0.2.25' --end-reason 'tcp-rst*'
    python3 palogviewer.py 'host 192.0.2.25' --action allow --end-reason aged-out

    # choose the columns, or add some to the default table
    python3 palogviewer.py 'host 192.0.2.25' --columns time,src,dst,dport,in_if,out_if,action
    python3 palogviewer.py 'host 192.0.2.25' --columns +firewall,user
    python3 palogviewer.py --list-columns

    # other output formats: wide table, every field of each connection, or JSON
    python3 palogviewer.py 'host 192.0.2.25' --output wide
    python3 palogviewer.py 'host 192.0.2.25' --output detail
    python3 palogviewer.py 'host 192.0.2.25' --output json --quiet > result.json

    # show how a filter is translated, without calling the API
    python3 palogviewer.py 'host 192.0.2.25 and port 53' --explain

    # original JSON returned by the API for the first 3 records
    python3 palogviewer.py 'host 192.0.2.25' --raw 3

    # machine-readable messages on stderr (one JSON object per line), e.g. for another program
    python3 palogviewer.py 'host 192.0.2.25' --output json --progress-format json
"""

import argparse
import csv
import ipaddress
import json
import os
import re
import socket
import sys
import time
from collections import Counter
from datetime import datetime
from fnmatch import fnmatchcase

import requests

AUTH_URL = "https://auth.apps.paloaltonetworks.com/oauth2/access_token"
LOG_PATH = "/api/sase/v3.0/resource/query/logviewer/firewall_{type}"
# The token is only sent to hosts in this domain
LOG_HOST_RE = re.compile(r"[a-z0-9-]+\.api\.prismaaccess\.com")

COLUMNS = [
    "log_types", "log_records", "time", "action", "session_end_reason", "src", "sport", "dst", "dport", "protocol",
    "app", "in_if", "out_if", "in_if_alias", "out_if_alias", "src_zone", "dst_zone", "firewall", "user",
    "bytes", "bytes_sent", "bytes_received", "packets_sent", "packets_received",
    "threat", "session_id",
]
# Always in --output detail and in the full CSV; in table, wide and JSON only if named with --columns
OPTIONAL_COLUMNS = ["rule"]


CONNECT_TIMEOUT = 10
QUIET = False
PROGRESS_FORMAT = "text"  # "json": every stderr message is one JSON object per line

# requests ignores SSL_CERT_FILE and uses its own bundle (certifi): honour the usual variable,
# unless REQUESTS_CA_BUNDLE is set, which requests already reads on its own.
CA_VERIFY = True if os.environ.get("REQUESTS_CA_BUNDLE") else (os.environ.get("SSL_CERT_FILE") or True)


def emit(kind: str, text: str, stream=None, **data) -> None:
    """Writes a message. On stderr with --progress-format json it becomes one JSON line
    {"t", "kind", "message", ...}, so a program can read it while the script runs.
    kind: progress | info | note | warning | error | raw."""
    stream = stream or sys.stderr
    if PROGRESS_FORMAT == "json" and stream is sys.stderr:
        event = {"t": datetime.now().isoformat(timespec="seconds"), "kind": kind,
                 "message": text.strip("\n"), **data}
        print(json.dumps(event, ensure_ascii=False, default=str), file=stream, flush=True)
    else:
        print(text, file=stream, flush=stream is sys.stderr)


def progress(message: str) -> None:
    """Progress messages go to stderr and are flushed immediately."""
    if QUIET:
        return
    if PROGRESS_FORMAT == "json":
        emit("progress", message)
    else:
        print(f"[{datetime.now():%H:%M:%S}] {message}", file=sys.stderr, flush=True)


def check_redirect(resp) -> None:
    """Redirects are never followed by calls that carry the token or the credentials:
    the token must not be handed to a host chosen by the server's answer."""
    if 300 <= resp.status_code < 400:
        raise RuntimeError(f"{resp.url} answered with a redirect (HTTP {resp.status_code}) to "
                           f"{resp.headers.get('Location', '?')} - check the host. "
                           "Redirects are not followed with the token.")


# --- tcpdump-style capture filter -------------------------------------------------
#
# The expression is compiled into a tree. What the API can filter is sent to the server
# (pre-filter, always a superset of the wanted records); the full expression is then
# applied locally to every record returned.

PROTOCOLS = {"tcp", "udp", "icmp", "icmp6", "sctp", "esp", "ah", "gre"}
PROTOCOL_NUMBERS = {"1": "icmp", "6": "tcp", "17": "udp", "47": "gre", "50": "esp", "51": "ah",
                    "58": "icmp6", "132": "sctp"}
PROTOCOL_ALIASES = {"icmpv6": "icmp6", "ipv6-icmp": "icmp6"}
KEYWORDS = PROTOCOLS | {"ip", "ip6", "src", "dst", "host", "net", "port", "portrange", "proto",
                        "mask", "and", "or", "not", "&&", "||", "!", "(", ")"}
UNSUPPORTED = {"ether", "vlan", "mpls", "arp", "rarp", "broadcast", "multicast", "gateway",
               "less", "greater", "len", "inbound", "outbound"}
MAX_SERVER_QUERIES = 16
MAX_TERMS = 512


class FilterError(ValueError):
    pass


def protocol_name(value) -> str:
    text = str(value).strip().lower().lstrip("\\")
    text = PROTOCOL_NUMBERS.get(text, text)
    return PROTOCOL_ALIASES.get(text, text)


def tokenize(text: str) -> list:
    pattern = r"\(|\)|&&|\|\||!|[^\s()!&|]+"
    leftover = re.sub(pattern, "", text).strip()
    if leftover:
        raise FilterError(f"unexpected character(s): {leftover}")
    return [t.lower() for t in re.findall(pattern, text)]


def parse_network(kind: str, value: str, mask: str = None, notes: list = None):
    """notes: when a list is given, the "interpreted as" note is appended to it instead of
    being printed (for callers that import this module and show the note themselves)."""
    try:
        if mask:
            text = f"{value}/{mask}"
        elif kind == "net" and "/" not in value and re.fullmatch(r"\d{1,3}(\.\d{1,3}){0,2}", value):
            octets = value.split(".")  # tcpdump style partial network, e.g. "net 192.0.2"
            text = ".".join(octets + ["0"] * (4 - len(octets))) + f"/{8 * len(octets)}"
        else:
            text = value
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise FilterError(f"invalid IP address or network: {value} (host names are not supported)")
    if "/" in text and network.with_prefixlen != text and not mask:
        message = f"Note: {text} interpreted as {network.with_prefixlen}"
        if notes is not None:
            notes.append(message)
        else:
            emit("note", message)
    return network


def parse_port(value: str) -> int:
    if value.isdigit():
        number = int(value)
    else:
        try:
            number = socket.getservbyname(value)
        except OSError:
            raise FilterError(f"unknown port or service name: {value}")
    if not 1 <= number <= 65535:
        raise FilterError(f"port out of range: {value}")
    return number


class FilterParser:
    """Subset of pcap-filter(7). As in tcpdump, 'not' binds tightest, while 'and' and 'or'
    have equal precedence and associate left to right."""

    def __init__(self, text: str, notes: list = None):
        self.tokens = tokenize(text)
        self.notes = notes
        self.position = 0
        self.last = (None, None, "host")  # (protocol, direction, type) for "port 80 or 443"

    def peek(self, ahead: int = 0):
        index = self.position + ahead
        return self.tokens[index] if index < len(self.tokens) else None

    def take(self):
        token = self.peek()
        if token is None:
            raise FilterError("incomplete expression")
        self.position += 1
        return token

    def parse(self):
        if not self.tokens:
            raise FilterError("empty filter")
        node = self.expression()
        if self.peek() is not None:
            raise FilterError(f"unexpected '{self.peek()}' (missing 'and'/'or'?)")
        return node

    def expression(self):
        node = self.term()
        while self.peek() in ("and", "&&", "or", "||"):
            operator = "and" if self.take() in ("and", "&&") else "or"
            node = (operator, node, self.term())
        return node

    def term(self):
        if self.peek() in ("not", "!"):
            self.take()
            return ("not", self.term())
        if self.peek() == "(":
            self.take()
            node = self.expression()
            if self.take() != ")":
                raise FilterError("missing ')'")
            return node
        return self.primitive()

    def primitive(self):
        token = self.peek()
        if token is None:
            raise FilterError("incomplete expression")
        if token in UNSUPPORTED or "[" in token:
            raise FilterError(f"'{token}' works on raw packets and cannot be applied to logs")

        protocol = direction = kind = None
        if token in PROTOCOLS | {"ip", "ip6"}:
            protocol = self.take()
        if self.peek() in ("src", "dst"):
            direction = self.take()
            joiner, other = self.peek(), self.peek(1)
            if joiner in ("or", "and") and other in ("src", "dst") and other != direction \
                    and self.peek(2) not in (None, "and", "or", ")"):
                self.position += 2
                direction = "either" if joiner == "or" else "both"
        if self.peek() in ("host", "net", "port", "portrange"):
            kind = self.take()
        elif self.peek() == "proto":
            if direction or protocol not in (None, "ip", "ip6"):
                raise FilterError("'proto' can only be preceded by 'ip' or 'ip6'")
            self.take()
            leaf = ("proto", protocol_name(self.take()))
            return ("and", ("ipver", 6 if protocol == "ip6" else 4), leaf) if protocol else leaf

        if direction is None and kind is None:
            if protocol:
                if self.peek() not in (None, "and", "or", "&&", "||", ")"):
                    raise FilterError(f"unexpected '{self.peek()}' after '{protocol}'")
                return self.protocol_node(protocol)
            protocol, direction, kind = self.last
        value = self.take()
        if value in KEYWORDS:
            raise FilterError(f"expected a value, found '{value}'")
        if kind is None:
            kind = "net" if "/" in value else "host"
        self.last = (protocol, direction, kind)

        if kind in ("host", "net"):
            mask = None
            if kind == "net" and self.peek() == "mask":
                self.take()
                mask = self.take()
            data = (parse_network(kind, value, mask, self.notes),)
            leaf_kind = "addr"
        elif kind == "port":
            number = parse_port(value)
            data = (number, number)
            leaf_kind = "port"
        else:
            parts = value.split("-")
            if len(parts) != 2:
                raise FilterError(f"portrange must be written as N-M: {value}")
            low, high = sorted(parse_port(p) for p in parts)
            data = (low, high)
            leaf_kind = "port"

        source, destination = (leaf_kind, "src", *data), (leaf_kind, "dst", *data)
        if direction == "src":
            node = source
        elif direction == "dst":
            node = destination
        else:
            node = ("and" if direction == "both" else "or", source, destination)
        return ("and", self.protocol_node(protocol), node) if protocol else node

    @staticmethod
    def protocol_node(protocol: str):
        if protocol in ("ip", "ip6"):
            return ("ipver", 4 if protocol == "ip" else 6)
        if protocol == "icmp":
            return ("and", ("ipver", 4), ("proto", "icmp"))
        if protocol == "icmp6":
            return ("and", ("ipver", 6), ("proto", "icmp6"))
        return ("proto", protocol)


def matches(node, row: dict):
    """True / False, or None when the record lacks the field needed to decide."""
    kind = node[0]
    if kind == "not":
        result = matches(node[1], row)
        return None if result is None else not result
    if kind in ("and", "or"):
        results = (matches(node[1], row), matches(node[2], row))
        decisive = kind == "or"
        if decisive in results:
            return decisive
        return None if None in results else not decisive
    if kind == "proto":
        return protocol_name(row["protocol"]) == node[1] if row["protocol"] != "" else None
    if kind == "port":
        value = str(row["sport" if node[1] == "src" else "dport"])
        return node[2] <= int(value) <= node[3] if value.isdigit() else None
    try:
        ip = ipaddress.ip_address(str(row["src" if kind == "ipver" or node[1] == "src" else "dst"]))
    except ValueError:
        return None
    if kind == "ipver":
        return ip.version == node[1]
    return ip.version == node[2].version and ip in node[2]


def terms(node, negated: bool = False) -> list:
    """Disjunctive normal form of the positive conditions. Negated conditions are left
    to the local filter, so each term describes a superset of the wanted records."""
    kind = node[0]
    if kind == "not":
        return terms(node[1], not negated)
    if kind in ("and", "or"):
        left, right = terms(node[1], negated), terms(node[2], negated)
        if (kind == "or") != negated:
            result = left + right
        else:
            if len(left) * len(right) > MAX_TERMS:
                raise FilterError("filter too complex, please split it")
            result = [a | b for a in left for b in right]
        if len(result) > MAX_TERMS:
            raise FilterError("filter too complex, please split it")
        return list(dict.fromkeys(result))
    return [frozenset() if negated else frozenset([node])]


def server_rules(term: frozenset):
    """API rules for one term, or None if the term can never match."""
    rules = {}
    for side, prop in (("src", "source_ip.value"), ("dst", "dest_ip.value")):
        networks = [leaf[2] for leaf in term if leaf[0] == "addr" and leaf[1] == side]
        if not networks:
            continue
        narrowest = max(networks, key=lambda n: n.prefixlen)
        if any(n.version != narrowest.version or not narrowest.subnet_of(n) for n in networks):
            return None
        single = narrowest.prefixlen == narrowest.max_prefixlen
        rules[prop] = ("ip_match_cidr", str(narrowest.network_address) if single else narrowest.with_prefixlen)
    # Only an exact destination port is sent to the server
    ports = {leaf[2] for leaf in term if leaf[0] == "port" and leaf[1] == "dst" and leaf[2] == leaf[3]}
    if len(ports) > 1:
        return None
    if ports:
        rules["dest_port"] = ("eq", ports.pop())
    return frozenset((prop, op, value) for prop, (op, value) in rules.items())


def compile_filter(text: str, notes: list = None):
    """Returns (tree, list of server queries, each one a list of API rules).
    notes: optional list that collects the parser's notes instead of printing them."""
    tree = FilterParser(text, notes).parse()
    sets = [s for s in dict.fromkeys(server_rules(t) for t in terms(tree)) if s is not None]
    if not sets:
        raise FilterError("this filter can never match")
    sets = [s for s in sets if not any(other < s for other in sets)]
    if len(sets) > MAX_SERVER_QUERIES:
        raise FilterError(f"filter needs {len(sets)} API queries (max {MAX_SERVER_QUERIES}), please split it")
    queries = [[{"property": p, "operator": op, "values": [v]} for p, op, v in sorted(s, key=str)] for s in sets]
    return tree, queries


# --- API --------------------------------------------------------------------------


def get_token(client_id: str, client_secret: str, tsg_id: str) -> str:
    resp = requests.post(
        AUTH_URL,
        auth=(client_id, client_secret),
        data={"grant_type": "client_credentials", "scope": f"tsg_id:{tsg_id}"},
        timeout=(CONNECT_TIMEOUT, 30),
        allow_redirects=False,
        verify=CA_VERIFY,
    )
    check_redirect(resp)
    resp.raise_for_status()
    return resp.json()["access_token"]


def field(record: dict, *names):
    """First field found among 'names', either plain or in the {"value": ...} form."""
    for name in names:
        value = record.get(name)
        if value is None:
            value = record.get(f"{name}.value")
        if isinstance(value, dict):
            value = value.get("value")
        if value is not None and value != "":
            return value
    return ""


def format_time(value) -> str:
    try:
        return datetime.fromtimestamp(int(value) / 1_000_000).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OverflowError, OSError):
        return str(value or "")


def normalize(kind: str, record: dict) -> dict:
    return {
        "type": kind,
        "time": format_time(field(record, "time_generated")),
        "time_raw": field(record, "time_generated") or 0,
        "src": field(record, "source_ip"),
        "sport": field(record, "source_port"),
        "dst": field(record, "dest_ip"),
        "dport": field(record, "dest_port"),
        "protocol": field(record, "protocol"),
        "app": field(record, "app"),
        "in_if": field(record, "inbound_if"),
        "out_if": field(record, "outbound_if"),
        "in_if_alias": "",
        "out_if_alias": "",
        "action": str(field(record, "action")),
        "session_end_reason": str(field(record, "session_end_reason")),
        "rule": field(record, "rule_matched"),
        "src_zone": field(record, "from_zone"),
        "dst_zone": field(record, "to_zone"),
        "firewall": field(record, "log_source_name"),
        "user": field(record, "source_user"),
        "bytes": field(record, "bytes_total"),
        "bytes_sent": field(record, "bytes_sent"),
        "bytes_received": field(record, "bytes_received", "bytes_recv"),
        "packets_sent": field(record, "packets_sent", "pkts_sent"),
        "packets_received": field(record, "packets_received", "pkts_received"),
        "threat": field(record, "threat_name", "name", "threat_id", "threatid") if kind == "threat" else "",
        "session_id": field(record, "session_id"),
    }


def query(url: str, headers: dict, rules: list, window: tuple, page_size: int, max_pages: int,
          timeout: int, label: str):
    """Returns (records, truncated)."""
    records, seen = [], set()
    for page in range(1, max_pages + 1):
        body = {
            "filter": {"rules": [{"property": "event_time", "operator": "between", "values": list(window)}, *rules]},
            "orderBy": {"properties": [{"property": "time_generated", "sort": {"sequence": 1, "order": "desc"}}]},
            "pagination": {"page_size": page_size, "page_number": page},
            "count": page_size,
        }
        progress(f"{label}, page {page}: waiting for the API (max {timeout}s)...")
        started = time.monotonic()
        resp = requests.post(url, headers=headers, json=body, timeout=(CONNECT_TIMEOUT, timeout),
                             allow_redirects=False, verify=CA_VERIFY)
        progress(f"{label}, page {page}: HTTP {resp.status_code} in {time.monotonic() - started:.1f}s")
        check_redirect(resp)
        if not resp.ok:
            raise RuntimeError(f"Error {resp.status_code} on {url}: {resp.text[:500]}")
        payload = resp.json()
        if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
            # Better to stop than to report "no logs" for an unexpected format
            raise RuntimeError(f"Unexpected response format: {json.dumps(payload)[:500]}")
        batch = payload["data"]
        progress(f"{label}, page {page}: {len(batch)} records")
        new = 0
        for record in batch:
            key = json.dumps(record, sort_keys=True)
            if key not in seen:
                seen.add(key)
                records.append(record)
                new += 1
        if len(batch) < page_size:
            return records, False
        if not new:
            return records, True
    return records, True


def safe(value) -> str:
    """Removes control characters from values read from the logs."""
    return "".join(c if c.isprintable() else " " for c in str(value))


def csv_cell(value) -> str:
    text = safe(value)
    return "'" + text if text.startswith(("=", "+", "-", "@")) else text


def match_key(value) -> str:
    """Lower case with '-' for spaces, so that 'Reset Both' and 'reset-both' are equal."""
    return str(value).strip().lower().replace(" ", "-")


def group_connections(rows: list) -> list:
    """Merges the log records of the same session (start/end traffic logs, threat logs)
    into one row per connection. Records without a session ID stay on their own row."""
    groups = {}
    for index, r in enumerate(rows):
        if r["session_id"] == "":
            key = ("single", index)
        else:
            key = tuple(str(r[k]) for k in ("firewall", "session_id", "src", "sport", "dst", "dport"))
        groups.setdefault(key, []).append(r)

    connections = []
    for records in groups.values():
        records = sorted(records, key=lambda r: str(r["time_raw"]), reverse=True)
        traffic = [r for r in records if r["type"] == "traffic"]
        conn = dict((traffic or records)[0])
        for other in records:
            for k, v in other.items():
                if k != "threat" and conn.get(k, "") == "":
                    conn[k] = v
        # Every log of the session counts for the filters, e.g. the action of a threat log
        conn["all_actions"] = {match_key(r["action"]) for r in records if r["action"] != ""}
        conn["all_end_reasons"] = {match_key(r["session_end_reason"]) for r in records
                                   if r["session_end_reason"] != ""}
        threats = [f"{r['threat'] or 'unnamed'} ({r['action'] or '?'})" for r in records if r["type"] == "threat"]
        conn["threat"] = "; ".join(dict.fromkeys(threats))
        conn["log_types"] = "+".join(sorted({r["type"] for r in records}, reverse=True))
        conn["log_records"] = len(records)
        connections.append(conn)
    return sorted(connections, key=lambda r: str(r["time_raw"]), reverse=True)


def match_connections(connections: list, actions: list = None, end_reasons: list = None) -> list:
    """Connections that satisfy both filters; within one filter any pattern is enough."""
    def found(values, patterns):
        return not patterns or any(fnmatchcase(v, p) for v in values for p in patterns)

    return [c for c in connections
            if found(c["all_actions"], actions) and found(c["all_end_reasons"], end_reasons)]


def endpoint(ip, port) -> str:
    ip, port = str(ip), str(port)
    if not port:
        return ip
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def clip(value, width: int) -> str:
    text = safe(value) or "-"
    return text if not width or len(text) <= width else text[: width - 2] + ".."


# --- Interface aliases / descriptions ---------------------------------------------
#
# The logs only carry the technical interface name (ethernet1/1, tunnel.10, ...).
# Aliases come from the SCM configuration (--if-folder) and/or a local CSV (--if-map).
# The CSV takes precedence. Keys are (firewall, interface); firewall "" means any.

NETWORK_URL = "https://api.strata.paloaltonetworks.com/config/network/v1"
INTERFACE_ENDPOINTS = (
    "ethernet-interfaces", "layer3-subinterfaces", "layer2-subinterfaces",
    "aggregate-interfaces", "tunnel-interfaces", "loopback-interfaces", "vlan-interfaces",
)


def resolve_port(item: dict, variables: dict) -> str:
    """Real port name (e.g. ethernet1/1.20) of an SCM interface object, or "" if unknown.
    In SCM the name may be a variable ($wan) whose default_value is the port, and a
    subinterface may be named after the parent variable ($wan.20) with no default_value."""
    name = str(item.get("name") or "")
    port = str(item.get("default_value") or "")
    if port and not port.startswith("$"):
        return port.lower()
    port = port or name
    parent, tag = str(item.get("parent_interface") or ""), item.get("tag")
    if port.startswith("$"):
        base, dot, unit = port.rpartition(".")
        if dot and unit.isdigit() and base in variables:
            port = f"{variables[base]}.{unit}"
        elif parent and tag and (parent in variables or not parent.startswith("$")):
            port = f"{variables.get(parent, parent)}.{tag}"
        else:
            port = variables.get(port, "")
    return "" if port.startswith("$") else port.lower()


def interface_alias(item: dict, port: str) -> str:
    """Variable name and/or comment; "" if the object adds nothing to the port name."""
    name = str(item.get("name") or "")
    parts = [name.lstrip("$")] if name and name.lower() != port else []
    if item.get("comment"):
        parts.append(str(item["comment"]).strip())
    return " - ".join(parts)


def port_variables(items: list) -> dict:
    """$variable -> port, from the objects that declare a default_value."""
    return {str(i.get("name")): str(i["default_value"]) for i in items
            if str(i.get("name") or "").startswith("$")
            and i.get("default_value") and not str(i["default_value"]).startswith("$")}


def fetch_interfaces(headers: dict, scope: str) -> list:
    """Interface objects of one SCM folder ('snippet:X' or 'device:X' are also accepted).
    A failing endpoint only produces a warning."""
    kind, colon, value = scope.partition(":")
    if not (colon and kind in ("folder", "snippet", "device")):
        kind, value = "folder", scope
    items = []
    for endpoint_name in INTERFACE_ENDPOINTS:
        offset, limit = 0, 200
        try:
            while True:
                resp = requests.get(f"{NETWORK_URL}/{endpoint_name}", headers=headers,
                                    params={kind: value, "limit": limit, "offset": offset},
                                    timeout=(CONNECT_TIMEOUT, 30), allow_redirects=False,
                                    verify=CA_VERIFY)
                check_redirect(resp)
                if not resp.ok:
                    raise RuntimeError(f"HTTP {resp.status_code}: {resp.text[:200]}")
                payload = resp.json()
                batch = payload.get("data") if isinstance(payload, dict) else payload
                if not isinstance(batch, list):
                    raise RuntimeError("unexpected response format")
                items.extend(i for i in batch if isinstance(i, dict))
                offset += len(batch)
                total = payload.get("total") if isinstance(payload, dict) else None
                if not batch or (offset >= total if isinstance(total, int) else len(batch) < limit):
                    break
        except (requests.RequestException, RuntimeError, ValueError) as e:
            emit("warning", f"WARNING: {endpoint_name} in {kind} '{value}' not read: {safe(e)}")
    return items


def read_scm_interfaces(headers: dict, specs: list) -> list:
    """specs: 'FOLDER' (any firewall) or 'FIREWALL=FOLDER'.
    Returns (firewall, scope, item, port, alias) for every interface object."""
    loaded = []
    for spec in specs:
        firewall, _, scope = spec.rpartition("=")
        progress(f"Reading interfaces of '{scope}'...")
        items = fetch_interfaces(headers, scope)
        progress(f"'{scope}': {len(items)} interface objects")
        loaded.append((firewall.lower(), scope, items))
    # A parent variable may be defined in a different folder than the subinterface
    shared = port_variables([i for _, _, items in loaded for i in items])
    result = []
    for firewall, scope, items in loaded:
        variables = {**shared, **port_variables(items)}
        for item in items:
            port = resolve_port(item, variables)
            result.append((firewall, scope, item, port, interface_alias(item, port) if port else ""))
    return result


def aliases_from_scm(headers: dict, specs: list) -> dict:
    found = {}
    for firewall, _, _, port, alias in read_scm_interfaces(headers, specs):
        if port and alias:
            found.setdefault((firewall, port), {})[alias] = None
    # Different descriptions for the same port are all shown rather than picking one
    return {key: " | ".join(values) for key, values in found.items()}


def list_interfaces(headers: dict, specs: list) -> int:
    """Diagnostic: what SCM returns and how each object maps to a port in the logs."""
    rows = [["SCOPE", "SCM NAME", "PORT IN LOGS", "COMMENT", "ALIAS"]]
    for _, scope, item, port, alias in read_scm_interfaces(headers, specs):
        rows.append([safe(scope), safe(item.get("name") or "-"), safe(port or "UNRESOLVED"),
                     safe(item.get("comment") or "-"), safe(alias or "-")])
    if len(rows) == 1:
        print("No interface objects found. Try another folder, or 'snippet:NAME'.")
        return 2
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    for r in rows:
        print("  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip())
    return 0


def aliases_from_file(path: str) -> dict:
    """CSV with header: firewall,interface,alias (',' or ';'; firewall empty or * = any)."""
    with open(path, newline="", encoding="utf-8-sig") as fh:
        first = fh.readline()
        fh.seek(0)
        reader = csv.DictReader(fh, delimiter=";" if ";" in first else ",")
        reader.fieldnames = [n.strip().lower() for n in reader.fieldnames or []]
        if not {"interface", "alias"} <= set(reader.fieldnames):
            raise RuntimeError(f"{path}: the header must contain 'interface' and 'alias'")
        aliases = {}
        for line in reader:
            interface = (line.get("interface") or "").strip().lower()
            alias = (line.get("alias") or "").strip()
            firewall = (line.get("firewall") or "").strip().lower()
            if interface and alias:
                aliases[("" if firewall == "*" else firewall, interface)] = alias
    return aliases


def apply_aliases(connections: list, aliases: dict) -> None:
    for r in connections:
        firewall = str(r["firewall"]).lower()
        for side in ("in_if", "out_if"):
            interface = str(r[side]).lower()
            r[f"{side}_alias"] = aliases.get((firewall, interface)) or aliases.get(("", interface), "")


def interface_label(row: dict, side: str, style: str) -> str:
    name, alias = str(row[side]), row[f"{side}_alias"]
    if not alias or style == "name":
        return name
    return alias if style == "alias" else f"{alias} ({name})"


def write_template(path: str, connections: list) -> None:
    """CSV listing the interfaces seen in the results, to be completed by hand."""
    seen = {}
    for r in connections:
        for side in ("in_if", "out_if"):
            if r[side] != "":
                seen[(str(r["firewall"]), str(r[side]))] = r[f"{side}_alias"]
    # Mode "x": never overwrite a file that may already have been filled in
    with open(path, "x", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["firewall", "interface", "alias"])
        writer.writerows([csv_cell(f), csv_cell(i), csv_cell(a)] for (f, i), a in sorted(seen.items()))


def build_column_specs() -> dict:
    """name -> (header, value function, maximum width in the table; 0 = never truncated)."""
    widths = {"protocol": 6, "app": 20, "rule": 30, "threat": 40}
    specs = {name: (name.upper(), lambda r, n=name: r[n], widths.get(name, 0))
             for name in COLUMNS + OPTIONAL_COLUMNS}
    specs.update({
        "source": ("SOURCE", lambda r: endpoint(r["src"], r["sport"]), 0),
        "destination": ("DESTINATION", lambda r: endpoint(r["dst"], r["dport"]), 0),
        "zones": ("ZONES", lambda r: f"{r['src_zone'] or '?'} > {r['dst_zone'] or '?'}", 0),
        "protocol": ("PROTO", lambda r: r["protocol"], 6),
        "in_if": ("IN_IF", lambda r: r["in_if"], 0),
        "out_if": ("OUT_IF", lambda r: r["out_if"], 0),
        "session_end_reason": ("SESSION END", lambda r: r["session_end_reason"], 0),
        "session_id": ("SESSION ID", lambda r: r["session_id"], 0),
    })
    return specs


COLUMN_ALIASES = {"proto": "protocol", "session_end": "session_end_reason", "in": "in_if", "out": "out_if"}
DEFAULT_TABLE = ["time", "source", "destination", "protocol", "app", "in_if", "out_if", "action", "session_end_reason"]
WIDE_TABLE = DEFAULT_TABLE + ["zones", "firewall", "user", "bytes", "session_id"]


def select_columns(text: str, base: list) -> list:
    """'a,b,c' selects those columns; '+a,b' appends them to the base table."""
    append = text.startswith("+")
    names = [n.strip().lower() for n in text.lstrip("+").split(",") if n.strip()]
    names = [COLUMN_ALIASES.get(n, n) for n in names]
    specs = build_column_specs()
    unknown = [n for n in names if n not in specs]
    if unknown or not names:
        raise FilterError(f"unknown column(s): {', '.join(unknown) or '(none)'}. Use --list-columns")
    return list(dict.fromkeys((base if append else []) + names))


def print_table(connections: list, names: list, wide: bool, if_style: str = "alias") -> None:
    specs = build_column_specs()
    for side, header in (("in_if", "IN_IF"), ("out_if", "OUT_IF")):
        specs[side] = (header, lambda r, s=side: interface_label(r, s, if_style), 0)
    columns = [specs[n] for n in names]
    table = [[clip(get(r), 0 if wide else width) for _, get, width in columns] for r in connections]
    widths = [max(len(header), *(len(row[i]) for row in table)) for i, (header, _, _) in enumerate(columns)]

    def line(cells):
        return "  ".join(cell.ljust(width) for cell, width in zip(cells, widths)).rstrip()

    print()
    print(line([header for header, _, _ in columns]))
    print(line(["-" * width for width in widths]))
    for row in table:
        print(line(row))


def print_detail(connections: list) -> None:
    print("\nSummary by action and session end reason:")
    summary = Counter((str(r["action"]), str(r["session_end_reason"])) for r in connections)
    for (action, reason), count in summary.most_common():
        print(f"  {count:5d}  action: {safe(action) or '-':14s}  session end: {safe(reason) or '-'}")

    shown_above = ("time", "action", "session_end_reason", "src", "sport", "dst", "dport", "protocol", "app")
    for r in connections:
        r = {k: safe(v) for k, v in r.items()}
        print(f"\n{r['time']}  action={r['action'] or '-'}  session_end={r['session_end_reason'] or '-'}")
        print(f"  {endpoint(r['src'], r['sport'])} -> {endpoint(r['dst'], r['dport'])}"
              f"  proto={r['protocol'] or '-'}  app={r['app'] or '-'}")
        for name in COLUMNS + OPTIONAL_COLUMNS:
            if name not in shown_above and r[name] != "":
                print(f"    {name:20s} {r[name]}")


def print_totals(connections: list, shown: int) -> None:
    print(f"\n{len(connections)} connections ({shown} shown)")
    for label, key in (("Action:", "action"), ("Session end:", "session_end_reason")):
        totals = Counter(str(r[key]) or "-" for r in connections)
        print(f"  {label:13s}" + ", ".join(f"{safe(name)} = {count}" for name, count in totals.most_common()))


def print_empty(stream) -> None:
    emit(
        "info",
        "\nNo records found. This does NOT prove that the traffic was blocked. Check:\n"
        "  - the time range (try --minutes 1440) and the filter (--explain), using pre-NAT addresses\n"
        "  - that the rule has logging enabled and forwards to Strata Logging Service\n"
        "    (the default intrazone/interzone rules usually do not log)\n"
        "  - sessions still open (the log is usually written at session end) or ingestion delay\n"
        "  - that the traffic actually reaches the firewall (routing, tunnels)",
        stream,
    )


def local_time(value: str) -> int:
    try:
        return int(datetime.strptime(value, "%Y-%m-%d %H:%M").timestamp()) * 1_000_000
    except ValueError:
        raise argparse.ArgumentTypeError('required format: "YYYY-MM-DD HH:MM"')


def positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description="Check whether traffic got through, using tcpdump-style filters",
        epilog="Example: palogviewer.py 'src net 192.0.2.0/24 and tcp dst port 443'")
    p.add_argument("filter", nargs="*", help="tcpdump capture filter expression (quote it)")
    p.add_argument("--action", action="append", metavar="VALUE[,VALUE]",
                   help="Show only connections with this Action, e.g. allow, deny, 'reset-*' "
                        "(comma separated or repeated = any of them)")
    p.add_argument("--end-reason", action="append", metavar="VALUE[,VALUE]",
                   help="Show only connections with this Session End Reason, e.g. aged-out, policy-deny, "
                        "'tcp-rst*' (as --action; with both options, both must match)")
    p.add_argument("--columns", help="Columns to show, e.g. time,src,dst,in_if,out_if ('+a,b' adds)")
    p.add_argument("--list-columns", action="store_true", help="List the available columns and exit")
    p.add_argument("--if-folder", action="append", metavar="[FIREWALL=]FOLDER",
                   help="Read interface aliases from this SCM folder, snippet:NAME or device:NAME "
                        "(repeatable; or SCM_IF_FOLDER, comma separated)")
    p.add_argument("--list-interfaces", action="store_true",
                   help="List the interfaces found with --if-folder and exit")
    p.add_argument("--if-map", default=os.environ.get("SCM_IF_MAP"), metavar="CSV",
                   help="CSV file firewall,interface,alias (or SCM_IF_MAP); overrides SCM")
    p.add_argument("--if-style", choices=["alias", "name", "both"], default="alias",
                   help="Interface columns in tables: alias if present (default), name only "
                        "or 'alias (name)'")
    p.add_argument("--if-template", metavar="CSV",
                   help="Write a CSV with the interfaces found, to fill in and use with --if-map")
    p.add_argument("--explain", action="store_true", help="Show the API queries for the filter and exit")
    p.add_argument("--minutes", type=positive, default=60, help="Last N minutes (default: 60)")
    p.add_argument("--from", dest="start", type=local_time, help='Start "YYYY-MM-DD HH:MM" (local time)')
    p.add_argument("--to", dest="end", type=local_time, help="End (default: now)")
    p.add_argument("--host", default=os.environ.get("SCM_LOG_HOST"), help="<name>.api.prismaaccess.com")
    p.add_argument("--no-threat", action="store_true", help="Do not query the threat logs")
    p.add_argument("--output", choices=["table", "wide", "detail", "json"], default="table",
                   help="Output format: table (default, one row per connection), wide (more columns), "
                        "detail (every field of each connection) or json")
    p.add_argument("--show", type=positive, help="Show only the N most recent connections (default: all)")
    p.add_argument("--quiet", action="store_true", help="Hide the progress messages")
    p.add_argument("--max-pages", type=positive, default=10, help="Maximum pages per query (default: 10)")
    p.add_argument("--page-size", type=positive, default=100, help="Records per page (default: 100)")
    p.add_argument("--timeout", type=positive, default=60,
                   help="Seconds to wait for each log query response (default: 60)")
    p.add_argument("--csv", help="Save every connection to CSV with all the fields "
                                 "(only the chosen ones with --columns)")
    p.add_argument("--raw", type=positive, metavar="N", help="Print the original JSON of the first N records")
    p.add_argument("--progress-format", choices=["text", "json"], default="text",
                   help="Messages on stderr as text (default) or as one JSON object per line")
    args = p.parse_intermixed_args(argv)
    global PROGRESS_FORMAT
    PROGRESS_FORMAT = args.progress_format
    if args.list_columns:
        print("Available columns: " + ", ".join(sorted(build_column_specs())))
        print("Default table:     " + ",".join(DEFAULT_TABLE) + "  (+threat when present)")
        p.exit(0)
    if not args.if_folder:
        args.if_folder = [f.strip() for f in os.environ.get("SCM_IF_FOLDER", "").split(",") if f.strip()]
    if args.list_interfaces:
        if not args.if_folder:
            p.error("--list-interfaces requires --if-folder or SCM_IF_FOLDER")
        return args

    if not args.filter:
        p.error("specify a filter, e.g. 'host 192.0.2.25'")
    for name in ("action", "end_reason"):
        given = getattr(args, name)
        if given is None:
            continue
        values = [match_key(v) for item in given for v in item.split(",") if v.strip()]
        if not values:
            p.error(f"--{name.replace('_', '-')} needs at least one value")
        setattr(args, name, values)
    try:
        args.tree, args.queries = compile_filter(" ".join(args.filter))
        args.selected = None
        if args.columns:
            if args.output == "detail":
                raise FilterError("--columns cannot be used with the detail output")
            args.selected = select_columns(args.columns, WIDE_TABLE if args.output == "wide" else DEFAULT_TABLE)
    except FilterError as e:
        p.error(str(e))
    if not args.explain and (not args.host or not LOG_HOST_RE.fullmatch(args.host)):
        p.error("specify --host or SCM_LOG_HOST in the form <name>.api.prismaaccess.com")
    if args.end and not args.start:
        p.error("--to requires --from")
    return args


def explain(args) -> None:
    print(f"Filter: {' '.join(args.filter)}")
    print(f"\nServer-side pre-filter ({len(args.queries)} query/queries per log type):")
    for number, rules in enumerate(args.queries, 1):
        text = " AND ".join(f"{r['property']} {r['operator']} {r['values'][0]}" for r in rules)
        print(f"  {number}. {text or '(time range only)'}")
    print("The full expression is then applied locally to the returned records.")


def tls_error(error) -> str:
    return ("Error: the server certificate could not be verified. If the company network re-signs TLS "
            "with an internal CA, point the script at it with SSL_CERT_FILE=/path/to/company-ca.pem.\n"
            f"{error}")


def main(argv=None) -> int:
    global QUIET
    args = parse_args(argv)
    if args.explain:
        explain(args)
        return 0
    QUIET = args.quiet
    if args.list_interfaces:
        try:
            token = get_token(os.environ["SCM_CLIENT_ID"], os.environ["SCM_CLIENT_SECRET"],
                              os.environ["SCM_TSG_ID"])
            return list_interfaces({"Authorization": f"Bearer {token}", "Accept": "application/json"},
                                   args.if_folder)
        except KeyError as e:
            emit("error", f"Missing environment variable or token field: {e}")
        except requests.exceptions.SSLError as e:
            emit("error", tls_error(e))
        except (requests.RequestException, RuntimeError, ValueError) as e:
            emit("error", f"Error: {e}")
        return 1
    # With JSON output, stdout must contain only the JSON
    info = sys.stderr if args.output == "json" else sys.stdout
    end = args.end or int(time.time() * 1_000_000)
    start = args.start or end - args.minutes * 60 * 1_000_000
    if start >= end:
        emit("error", "The start of the time range must be earlier than the end.")
        return 1

    try:
        client_id = os.environ["SCM_CLIENT_ID"]
        client_secret = os.environ["SCM_CLIENT_SECRET"]
        tsg_id = os.environ["SCM_TSG_ID"]
    except KeyError as e:
        emit("error", f"Missing environment variable: {e}")
        return 1

    try:
        file_aliases = aliases_from_file(args.if_map) if args.if_map else {}
        progress("Requesting the access token...")
        token = get_token(client_id, client_secret, tsg_id)
        progress(f"Token received. Log host: {args.host}")
        headers = {"Authorization": f"Bearer {token}", "Prisma-Tenant": tsg_id, "Accept": "application/json"}
        rows, raw, truncated, undecided = [], [], False, 0
        if [] in args.queries:
            progress("Note: part of this filter cannot be pre-filtered by the API; the query is broad.")
        for kind in ["traffic"] if args.no_threat else ["traffic", "threat"]:
            url = f"https://{args.host}" + LOG_PATH.format(type=kind)
            found = {}
            for number, rules in enumerate(args.queries, 1):
                label = f"{kind} query {number}/{len(args.queries)}"
                records, cut = query(url, headers, rules, (start, end), args.page_size, args.max_pages,
                                     args.timeout, label)
                truncated = truncated or cut
                for record in records:
                    found[json.dumps(record, sort_keys=True)] = record
            for record in found.values():
                row = normalize(kind, record)
                result = matches(args.tree, row)
                if result is False:
                    continue
                undecided += result is None
                raw.append(record)
                rows.append(row)

        rows.sort(key=lambda r: str(r["time_raw"]), reverse=True)
        emit("info", f"Time range: {format_time(start)} -> {format_time(end)}", info,
             range_from=format_time(start), range_to=format_time(end))
        if truncated:
            emit("warning", "WARNING: incomplete results (page limit). Narrow the filters or the time range.",
                 info, truncated=True)
        if undecided:
            emit("warning", f"WARNING: {undecided} records kept although the filter could not be fully "
                 "checked (missing field in the log). See --raw.", info)
        if args.raw and raw:
            emit("raw", json.dumps(raw[: args.raw], indent=2, ensure_ascii=False), info)
        connections = group_connections(rows)
        if (args.action or args.end_reason) and connections:
            everything = connections
            connections = match_connections(everything, args.action, args.end_reason)
            wanted = " and ".join(f"{option} {','.join(values)}" for option, values in
                                  (("--action", args.action), ("--end-reason", args.end_reason)) if values)
            emit("info", f"Filter {wanted}: {len(connections)} of {len(everything)} connections", info)
            if not connections:
                if args.output == "json":
                    print("[]")
                for label, key in (("Action", "all_actions"), ("Session End Reason", "all_end_reasons")):
                    present = sorted(set().union(*(c[key] for c in everything)))
                    emit("info", f"{label} values in these logs: {', '.join(map(safe, present)) or '(none)'}", info)
                return 2
        aliases = {}
        if args.if_folder and connections:
            aliases = aliases_from_scm(headers, args.if_folder)
        aliases.update(file_aliases)
        apply_aliases(connections, aliases)
        if (args.if_folder or args.if_map) and connections:
            missing = sorted({str(r[side]) for r in connections for side in ("in_if", "out_if")
                              if r[side] != "" and not r[f"{side}_alias"]})
            if missing:
                emit("note", f"Note: no alias for: {', '.join(map(safe, missing))}")
        if not (args.if_folder or args.if_map) and any(r["in_if"] or r["out_if"] for r in connections):
            emit("note", "Note: interfaces are shown as written in the logs. "
                 "Use --if-folder or --if-map to add aliases.")
        if args.if_template and connections:
            write_template(args.if_template, connections)
            emit("info", f"Interface template saved to {args.if_template}")
        shown = connections[: args.show]
        if not connections:
            if args.output == "json":
                print("[]")
            print_empty(info)
            return 2
        specs = build_column_specs()
        export = args.selected or COLUMNS
        if connections and not any(r["in_if"] or r["out_if"] for r in connections):
            emit("warning", "WARNING: no interface fields in the API response. "
                 "Check the field names with --raw.", info)
        if args.output == "json":
            print(json.dumps([{k: specs[k][1](r) for k in export} for r in shown], indent=2, ensure_ascii=False))
        elif args.output == "detail":
            print_detail(shown)
        else:
            wide = args.output == "wide"
            names = args.selected
            if not names:
                names = list(WIDE_TABLE if wide else DEFAULT_TABLE)
                if any(r["threat"] for r in shown):
                    names.append("threat")
            print_table(shown, names, wide, args.if_style)
        if args.output != "json":
            print_totals(connections, len(shown))
        if args.csv:
            fields = args.selected or COLUMNS + OPTIONAL_COLUMNS
            with open(args.csv, "w", newline="", encoding="utf-8") as fh:
                writer = csv.DictWriter(fh, fieldnames=fields)
                writer.writeheader()
                writer.writerows({k: csv_cell(specs[k][1](r)) for k in fields} for r in connections)
            emit("info", f"\nCSV saved to {args.csv}", info)
        return 0
    except KeyboardInterrupt:
        emit("error", "\nInterrupted by user.")
        return 130
    except requests.exceptions.ConnectTimeout as e:
        emit("error", f"Error: cannot connect within {CONNECT_TIMEOUT}s. Check the host name, local firewall "
             f"and proxy (HTTPS_PROXY).\n{e}")
        return 1
    except requests.exceptions.ReadTimeout as e:
        emit("error", "Error: connected, but no response in time. Try --minutes 5 --no-threat --page-size 10, "
             f"or raise --timeout.\n{e}")
        return 1
    except requests.exceptions.SSLError as e:
        emit("error", tls_error(e))
        return 1
    except (requests.RequestException, RuntimeError, OSError, ValueError, KeyError) as e:
        emit("error", f"Error: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
