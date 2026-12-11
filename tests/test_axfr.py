"""Offline checks for the zone-transfer probe: wire format, gating, evidence."""

import struct

from argus import providers as P
from argus.pivot import Entity, Graph


def name(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\x00"


def rr(nm: bytes, rtype: int, rdata: bytes = b"\x00\x00\x00\x00") -> bytes:
    return nm + struct.pack(">HHIH", rtype, 1, 300, len(rdata)) + rdata


def message(answers, rcode=0, question="acme.com"):
    head = struct.pack(">HHHHHH", 7, 0x8400 | rcode, 1, len(answers), 0, 0)
    q = name(question) + struct.pack(">HH", 252, 1)
    return head + q + b"".join(answers)


def test_query_shape():
    q = P._axfr_query("acme.com", 0x1234)
    ln = struct.unpack(">H", q[:2])[0]
    assert ln == len(q) - 2 and q[2:4] == b"\x12\x34"
    assert q.endswith(struct.pack(">HH", 252, 1))


def test_parser_follows_compression_pointers():
    # second name is "www" + pointer to the question name at offset 12
    answers = [rr(name("acme.com"), 6), rr(b"\x03www\xc0\x0c", 1), rr(b"\x03dev\x03int\xc0\x0c", 1)]
    rcode, rrs = P.parse_axfr_message(message(answers))
    assert rcode == 0
    assert rrs == [("acme.com", 6), ("www.acme.com", 1), ("dev.int.acme.com", 1)]


def test_parser_reports_refusal():
    rcode, rrs = P.parse_axfr_message(message([], rcode=5))
    assert rcode == 5 and rrs == []


class FakeSock:
    def __init__(self, stream):
        self.buf = stream

    def sendall(self, data):
        self.sent = data

    def recv(self, n):
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def framed(*msgs):
    return b"".join(struct.pack(">H", len(m)) + m for m in msgs)


def patch_net(monkeypatch, stream, allowed=True):
    import socket
    monkeypatch.setattr(P, "_gate", lambda host, tech, *a, **k: allowed and tech == "zone_transfer")
    monkeypatch.setattr(socket, "create_connection", lambda addr, timeout=None: FakeSock(stream))


def test_open_zone_is_recorded(monkeypatch):
    soa = rr(name("acme.com"), 6)
    stream = framed(message([soa, rr(b"\x03vpn\xc0\x0c", 1)]), message([rr(b"\x03git\xc0\x0c", 1), soa]))
    patch_net(monkeypatch, stream)
    out = P.axfr_probe("ns1.acme.com", "acme.com")["axfr"]
    assert out["open"] and out["complete"] and out["names"] == ["acme.com", "git.acme.com", "vpn.acme.com"]


def test_refused_zone(monkeypatch):
    patch_net(monkeypatch, framed(message([], rcode=5)))
    assert P.axfr_probe("ns1.acme.com", "acme.com") == {"axfr": {"nameserver": "ns1.acme.com", "open": False, "rcode": 5}}


def test_out_of_scope_nameserver_is_never_asked(monkeypatch):
    import socket
    monkeypatch.setattr(P, "_gate", lambda *a, **k: False)
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: (_ for _ in ()).throw(AssertionError("asked")))
    assert P.axfr_probe("ns.provider.net", "acme.com") == {}


def test_enrich_marks_only_open_zones(monkeypatch):
    g = Graph()
    g.add(Entity("domain", "acme.com", 0))
    g.add(Entity("domain", "shut.io", 0))
    monkeypatch.setattr(P, "_ns_records", lambda d: [f"ns1.{d}"])
    monkeypatch.setattr(P, "axfr_probe", lambda ns, d, t=8.0: {"axfr": {"nameserver": ns, "open": d == "acme.com"}})
    assert P.enrich_axfr(g) == 1
    by = {e.value: e for e in g.nodes.values()}
    assert by["acme.com"].evidence.get("zone_transfer_open") is True
    assert "zone_transfer_open" not in by["shut.io"].evidence
    assert by["shut.io"].observed["axfr"][0]["open"] is False


def test_unit_and_technique_registered():
    from argus import policy, research
    assert ("enrich_axfr", "zone_transfer", "probe") in research._UNITS
    assert policy._TECHNIQUES["zone_transfer"] == (True, "low")
