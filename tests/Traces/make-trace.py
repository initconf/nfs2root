#!/usr/bin/env python3
"""Build synthetic NFSv4.1 test traces for the nfs4det btests (stdlib only).

Written 2026-11-25. XDR layouts from RFC 8881 (see
../../analyzer/nfs4det.spicy header for line numbers); RPC framing per RFC 5531.

These traces exercise the detector's thresholds. They are deliberately NOT a
working trigger: the pattern traces use ca_maxresponsesize_cached=200 with a 16-byte
tag, so the SEQUENCE result still fits in the cached-reply buffer and nothing on a
real server would overflow. They are pcap files for offline replay into Zeek only.

Usage: make-trace.py <outdir>
"""
import struct
import sys

CLI, SRV = "192.168.50.10", "192.168.50.20"
CPORT, SPORT = 871, 2049


def ip2b(a):
    return bytes(int(x) for x in a.split("."))


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


class Flow:
    def __init__(self, cport=None, t0=1795600000.0, srv=None):
        self.srv = srv or SRV
        self.pkts = []
        self.t = t0
        self.cseq, self.sseq = 1000, 5000
        self.cport = cport or CPORT

    def _pkt(self, src, dst, sp, dp, seq, ack, flags, payload=b""):
        tcp = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
        pseudo = ip2b(src) + ip2b(dst) + struct.pack("!BBH", 0, 6, len(tcp))
        tcp = tcp[:16] + struct.pack("!H", csum(pseudo + tcp)) + tcp[18:]
        iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, ip2b(src), ip2b(dst))
        iph = iph[:10] + struct.pack("!H", csum(iph)) + iph[12:]
        eth = b"\x02\0\0\0\0\x02" + b"\x02\0\0\0\0\x01" + b"\x08\x00"
        self.t += 0.001
        self.pkts.append((self.t, eth + iph + tcp))

    def handshake(self):
        self._pkt(CLI, self.srv, self.cport, SPORT, self.cseq, 0, 0x02)
        self._pkt(self.srv, CLI, SPORT, self.cport, self.sseq, self.cseq + 1, 0x12)
        self.cseq += 1
        self.sseq += 1
        self._pkt(CLI, self.srv, self.cport, SPORT, self.cseq, self.sseq, 0x10)

    def c2s(self, data):
        self._pkt(CLI, self.srv, self.cport, SPORT, self.cseq, self.sseq, 0x18, data)
        self.cseq += len(data)
        self._pkt(self.srv, CLI, SPORT, self.cport, self.sseq, self.cseq, 0x10)

    def s2c(self, data):
        self._pkt(self.srv, CLI, SPORT, self.cport, self.sseq, self.cseq, 0x18, data)
        self.sseq += len(data)
        self._pkt(CLI, self.srv, self.cport, SPORT, self.cseq, self.sseq, 0x10)

    def s2c_lost(self, data):
        # The server sent it and the client acknowledged it, but the sensor missed it.
        self.sseq += len(data)
        self._pkt(CLI, self.srv, self.cport, SPORT, self.cseq, self.sseq, 0x10)

    def s2c_raw(self, data):
        # Reply-direction bytes that are not a whole record (e.g. the tail of one).
        self.s2c(data)

    def fin(self):
        self._pkt(CLI, self.srv, self.cport, SPORT, self.cseq, self.sseq, 0x11)
        self._pkt(self.srv, CLI, SPORT, self.cport, self.sseq, self.cseq + 1, 0x11)
        self._pkt(CLI, self.srv, self.cport, SPORT, self.cseq + 1, self.sseq + 1, 0x10)

    def rst_from_server(self):
        self._pkt(self.srv, CLI, SPORT, self.cport, self.sseq, self.cseq, 0x14)

    def write(self, path):
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for t, p in self.pkts:
                f.write(struct.pack("<IIII", int(t), int((t % 1) * 1e6), len(p), len(p)))
                f.write(p)


def u32(v):
    return struct.pack("!I", v)


def opaque(b):
    return u32(len(b)) + b + b"\0" * ((4 - len(b) % 4) % 4)


def record(msg):
    return u32(0x80000000 | len(msg)) + msg


AUTH_NONE = u32(0) + u32(0)


AUTH_SYS = u32(1) + opaque(u32(0) + opaque(b"client1") + u32(0) + u32(0) + u32(0))


def gss_cred(gss_proc, service):
    # rpc_gss_cred_vers_1_t (RFC 2203): version, gss_proc, seq_num, service, handle
    return u32(6) + opaque(u32(1) + u32(gss_proc) + u32(7) + u32(service) + opaque(b"H" * 8))


def call(xid, vers, proc, body, prog=100003, cred=AUTH_NONE):
    return record(u32(xid) + u32(0) + u32(2) + u32(prog) + u32(vers) + u32(proc) + cred + AUTH_NONE + body)


def reply(xid, body):
    return record(u32(xid) + u32(1) + u32(0) + AUTH_NONE + u32(0) + body)


def reply_accept_stat(xid, stat, body=b""):
    # MSG_ACCEPTED with an accept_stat other than SUCCESS (1 PROG_UNAVAIL, 2 PROG_MISMATCH, ...)
    return record(u32(xid) + u32(1) + u32(0) + AUTH_NONE + u32(stat) + body)


def reply_denied(xid):
    # MSG_DENIED, AUTH_ERROR, AUTH_TOOWEAK
    return record(u32(xid) + u32(1) + u32(1) + u32(1) + u32(5))


def chan(maxresp_cached):
    # headerpadsize, maxrequestsize, maxresponsesize, maxresponsesize_cached,
    # maxoperations, maxrequests, rdma_ird<1> (empty)
    return u32(0) + u32(1049620) + u32(1049480) + u32(maxresp_cached) + u32(8) + u32(64) + u32(0)


def compound(tag, minor, ops):
    return opaque(tag) + u32(minor) + u32(len(ops)) + b"".join(ops)


def create_session(maxresp_cached):
    return (u32(43) + struct.pack("!Q", 0x1122334455667788) + u32(1) + u32(0)
            + chan(maxresp_cached) + chan(4096) + u32(0x40000000) + u32(1) + u32(0))


def sequence(cachethis):
    return u32(53) + b"S" * 16 + u32(2) + u32(0) + u32(0) + u32(1 if cachethis else 0)


def compound_res(status, tag=b""):
    # status, tag, resarray (empty: enough for the detector)
    return u32(status) + opaque(tag) + u32(0)


def benign(out):
    f = Flow()
    f.handshake()
    f.c2s(call(0x100, 3, 1, opaque(b"\x01" * 32)))           # NFSv3 GETATTR (must be ignored)
    f.s2c(reply(0x100, u32(0)))
    f.c2s(call(0x101, 4, 1, compound(b"", 1, [create_session(8192)])))
    f.s2c(reply(0x101, compound_res(0)))
    f.c2s(call(0x102, 4, 1, compound(b"", 1, [sequence(True)])))
    f.s2c(reply(0x102, compound_res(0)))
    f.fin()
    f.write(out + "/benign.pcap")


def pattern_rejected(out):
    f = Flow()
    f.handshake()
    f.c2s(call(0x201, 4, 1, compound(b"", 1, [create_session(200)])))
    f.s2c(reply(0x201, compound_res(0)))
    f.c2s(call(0x202, 4, 1, compound(b"T" * 16, 1, [sequence(True)])))
    f.s2c(reply(0x202, compound_res(10067, b"T" * 16)))
    f.fin()
    f.write(out + "/pattern-rejected.pcap")


def pattern_noreply(out):
    f = Flow()
    f.handshake()
    f.c2s(call(0x301, 4, 1, compound(b"", 1, [create_session(200)])))
    f.s2c(reply(0x301, compound_res(0)))
    f.c2s(call(0x302, 4, 1, compound(b"T" * 16, 1, [sequence(True)])))
    f.rst_from_server()
    f.write(out + "/pattern-noreply.pcap")


def version_dedup(out):
    # Two connections (client ports 871 and 872) to the same server, both NFSv4.1,
    # plus one NFSv3 call: nfs_version.log must have one NFSv4.1 row and one NFSv3 row.
    a = Flow(871)
    a.handshake()
    a.c2s(call(0x401, 4, 1, compound(b"", 1, [create_session(8192)])))
    a.s2c(reply(0x401, compound_res(0)))
    a.c2s(call(0x402, 3, 1, opaque(b"\x01" * 32)))
    a.s2c(reply(0x402, u32(0)))
    a.fin()
    b = Flow(872, t0=a.t + 1.0)
    b.handshake()
    b.c2s(call(0x501, 4, 1, compound(b"", 1, [sequence(True)])))
    b.s2c(reply(0x501, compound_res(0)))
    b.fin()
    a.pkts += b.pkts
    a.write(out + "/version-dedup.pcap")


def impl_id(domain, name):
    # nfs_impl_id4<1>: one entry of nii_domain, nii_name, nii_date (nfstime4)
    return u32(1) + opaque(domain) + opaque(name) + struct.pack("!QI", 0, 0)


MACH_CRED = u32(1) + u32(2) + u32(0) + u32(0) + u32(2) + u32(0) + u32(0)   # SP4_MACH_CRED, two bitmap4s


def exchange_id(owner, domain, name):
    # EXCHANGE_ID4args: client_owner4, eia_flags, state_protect4_a, eia_client_impl_id<1>
    return u32(42) + b"V" * 8 + opaque(owner) + u32(0x101) + MACH_CRED + impl_id(domain, name)


def exchange_id_res(flags, major, scope, domain, name):
    # COMPOUND4res with one EXCHANGE_ID4resok
    return (u32(0) + opaque(b"") + u32(1) + u32(42) + u32(0)
            + struct.pack("!QI", 0x1122334455667788, 1) + u32(flags) + MACH_CRED
            + struct.pack("!Q", 0) + opaque(major) + opaque(scope) + impl_id(domain, name))


def integ(seq, body):
    # rpc_gss_integ_data (RFC 2203): databody_integ<> = seq_num + arguments, then checksum<>
    return opaque(u32(seq) + body) + opaque(b"C" * 28)


def inventory(out):
    # One connection per kind of server detail nfs_version.log reports. All names here
    # are made up.
    flows = []

    def flow(port):
        f = Flow(port, t0=1795600000.0 + len(flows) * 100)
        f.handshake()
        flows.append(f)
        return f

    # NFSv4.1 with AUTH_SYS: NULL ping, EXCHANGE_ID (client and server identity), CREATE_SESSION.
    f = flow(880)
    f.c2s(call(0x601, 4, 0, b""))
    f.s2c(reply(0x601, b""))
    f.c2s(call(0x602, 4, 1, compound(b"", 1, [exchange_id(b"Linux NFSv4.1 client1", b"kernel.org",
                                                        b"Linux 6.1.0-example x86_64")]), cred=AUTH_SYS))
    f.s2c(reply(0x602, exchange_id_res(0x00020001, b"filer1.example.org", b"filer1.example.org",
                                       b"example.org", b"ExampleFiler 9.1")))
    f.c2s(call(0x603, 4, 1, compound(b"", 1, [create_session(8192)]), cred=AUTH_SYS))
    f.s2c(reply(0x603, compound_res(0)))

    # NFSv3 with AUTH_SYS plus MOUNT v3 and NFSACL v3 on the same connection.
    f = flow(881)
    f.c2s(call(0x611, 3, 0, b"", prog=100005, cred=AUTH_SYS))
    f.s2c(reply(0x611, b""))
    f.c2s(call(0x612, 3, 0, b""))
    f.s2c(reply(0x612, b""))
    f.c2s(call(0x613, 3, 1, opaque(b"\x01" * 32), cred=AUTH_SYS))
    f.s2c(reply(0x613, u32(0)))
    f.c2s(call(0x614, 3, 1, opaque(b"\x01" * 32), prog=100227, cred=AUTH_SYS))
    f.s2c(reply(0x614, u32(0)))

    # RPCSEC_GSS integrity (krb5i): context setup on the NULL procedure, then a wrapped
    # NFSv4.2 COMPOUND with a wrapped EXCHANGE_ID reply.
    f = flow(882)
    f.c2s(call(0x621, 4, 0, opaque(b"T" * 40), cred=gss_cred(1, 2)))
    f.s2c(reply(0x621, opaque(b"R" * 40)))
    f.c2s(call(0x622, 4, 1, integ(8, compound(b"", 2, [exchange_id(b"Linux NFSv4.2 client2", b"kernel.org",
                                                                 b"Linux 6.1.0-example x86_64")])),
               cred=gss_cred(0, 2)))
    f.s2c(reply(0x622, integ(8, exchange_id_res(0x00010001, b"filer2.example.org", b"filer2.example.org", b"", b""))))

    # RPCSEC_GSS privacy (krb5p): arguments are encrypted, the minor version cannot be read.
    f = flow(883)
    f.c2s(call(0x631, 4, 1, opaque(b"\xee" * 64), cred=gss_cred(0, 3)))
    f.s2c(reply(0x631, opaque(b"\xee" * 64)))

    # NFSv4.0 SETCLIENTID: client owner only.
    f = flow(884)
    f.c2s(call(0x641, 4, 1, compound(b"", 0, [u32(35) + b"V" * 8 + opaque(b"Linux NFSv4.0 client3/192.168.50.20 tcp")
                                              + u32(0x40000000) + opaque(b"tcp") + opaque(b"192.168.50.10.3.103")
                                              + u32(1)]), cred=AUTH_SYS))
    f.s2c(reply(0x641, compound_res(0)))

    # MOUNT v3 only: not NFS, no row.
    f = flow(885)
    f.c2s(call(0x651, 3, 0, b"", prog=100005))
    f.s2c(reply(0x651, b""))

    # Truncated EXCHANGE_ID (owner length runs past the record): must be ignored without
    # stopping the parser, so the CREATE_SESSION after it is still logged in nfs4det.log.
    f = flow(886)
    f.c2s(call(0x661, 4, 1, compound(b"", 1, [u32(42) + b"V" * 8 + u32(900) + b"short"  + b"\0" * 3]), cred=AUTH_SYS))
    f.s2c(reply(0x661, u32(0) + opaque(b"") + u32(1) + u32(42) + u32(0) + b"\0" * 8))
    f.c2s(call(0x662, 4, 1, compound(b"", 1, [create_session(8192)]), cred=AUTH_SYS))
    f.s2c(reply(0x662, compound_res(0)))

    # The remaining connections must add no row: the server never answered the call
    # successfully.
    # NFSv4.1 call with no reply at all.
    f = flow(887)
    f.c2s(call(0x671, 4, 1, compound(b"", 1, [create_session(8192)]), cred=AUTH_SYS))
    # NFSv2 call answered PROG_MISMATCH (server supports versions 3-4 only).
    f = flow(888)
    f.c2s(call(0x681, 2, 0, b""))
    f.s2c(reply_accept_stat(0x681, 2, u32(3) + u32(4)))
    # MOUNT call answered PROG_UNAVAIL, then NFSv3 call denied with AUTH_ERROR.
    f = flow(889)
    f.c2s(call(0x691, 3, 0, b"", prog=100005))
    f.s2c(reply_accept_stat(0x691, 1))
    f.c2s(call(0x692, 3, 1, opaque(b"\x01" * 32), cred=AUTH_SYS))
    f.s2c(reply_denied(0x692))
    # NFSv4.2 COMPOUND answered NFS4ERR_MINOR_VERS_MISMATCH (10021).
    f = flow(890)
    f.c2s(call(0x6a1, 4, 1, compound(b"", 2, [sequence(False)]), cred=AUTH_SYS))
    f.s2c(reply(0x6a1, compound_res(10021)))

    for f in flows:
        f.fin()
    pk = []
    for f in flows:
        pk += f.pkts
    flows[0].pkts = pk
    flows[0].write(out + "/inventory.pcap")


def coverage(out):
    # Unconfirmed rows and parser recovery. Each case uses its own server address so
    # that one case's confirmed row cannot hide another's unconfirmed one.
    flows = []

    def flow(port, srv, handshake=True):
        f = Flow(port, t0=1795600000.0 + len(flows) * 100, srv=srv)
        if handshake:
            f.handshake()
        flows.append(f)
        return f

    # One-way capture: NFSv3 calls with AUTH_SYS, the server's replies are never seen.
    # Expect one unconfirmed NFSv3 row.
    f = flow(900, "192.168.50.30")
    f.c2s(call(0x701, 3, 0, b""))
    f.c2s(call(0x702, 3, 1, opaque(b"\x01" * 32), cred=AUTH_SYS))
    f.c2s(call(0x703, 3, 1, opaque(b"\x01" * 32), cred=AUTH_SYS))

    # Scanner noise, unanswered: NFS versions that do not exist. Expect no row.
    f = flow(901, "192.168.50.31")
    f.c2s(call(0x711, 15273522, 1, b"", cred=AUTH_SYS))
    f.c2s(call(0x712, 4, 1, compound(b"", 77, [sequence(False)]), cred=AUTH_SYS))
    f.c2s(call(0x713, 2, 0, b"", prog=0))

    # Unanswered NFSv4.2 call, then the same server confirms NFSv4.2 on a later
    # connection. Expect an unconfirmed row followed by a confirmed one.
    f = flow(902, "192.168.50.32")
    f.c2s(call(0x721, 4, 1, compound(b"", 2, [sequence(False)]), cred=AUTH_SYS))
    f = flow(903, "192.168.50.32")
    f.c2s(call(0x722, 4, 1, compound(b"", 2, [sequence(False)]), cred=AUTH_SYS))
    f.s2c(reply(0x722, compound_res(0)))

    # A record that is not an RPC call comes first; the parser must find the calls after
    # it. Expect the CVE request shape to be detected and NFSv4.1 confirmed.
    f = flow(904, "192.168.50.33")
    f.c2s(record(b"\xde\xad\xbe\xef" * 8))
    f.c2s(call(0x731, 4, 1, compound(b"", 1, [create_session(200)]), cred=AUTH_SYS))
    f.s2c(reply(0x731, compound_res(0)))
    f.c2s(call(0x732, 4, 1, compound(b"T" * 16, 1, [sequence(True)]), cred=AUTH_SYS))
    f.s2c(reply(0x732, compound_res(10067, b"T" * 16)))

    # The sensor misses the first reply, and later one segment out of a large reply whose
    # payload contains bytes resembling a reply header. Expect NFSv3 confirmed by the
    # replies that follow.
    f = flow(905, "192.168.50.34")
    f.c2s(call(0x741, 3, 1, opaque(b"\x01" * 32), cred=AUTH_SYS))
    f.s2c_lost(reply(0x741, u32(0)))
    big = reply(0x742, u32(0) + opaque((b"\0" * 12 + u32(1) + u32(0)) * 150))
    f.c2s(call(0x742, 3, 6, opaque(b"\x01" * 32), cred=AUTH_SYS))
    f.s2c(big[:1000])
    f.s2c_lost(big[1000:2000])
    f.s2c(big[2000:])
    f.c2s(call(0x743, 3, 1, opaque(b"\x01" * 32), cred=AUTH_SYS))
    f.s2c(reply(0x743, u32(0)))

    # Connection picked up mid-stream: no handshake, and the reply direction starts in the
    # middle of a record. Expect NFSv3 confirmed.
    f = flow(906, "192.168.50.35", handshake=False)
    f.s2c_raw(big[1500:])
    f.c2s(call(0x751, 3, 1, opaque(b"\x01" * 32), cred=AUTH_SYS))
    f.s2c(reply(0x751, u32(0)))

    for f in flows:
        f.fin()
    pk = []
    for f in flows:
        pk += f.pkts
    flows[0].pkts = pk
    flows[0].write(out + "/coverage.pcap")


if __name__ == "__main__":
    d = sys.argv[1] if len(sys.argv) > 1 else "."
    benign(d)
    pattern_rejected(d)
    pattern_noreply(d)
    version_dedup(d)
    inventory(d)
    coverage(d)
