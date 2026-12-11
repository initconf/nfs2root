# @TEST-DOC: The analyzer is attached to NFS4Det::ports by the script. With the default (2049/tcp) the trace is analyzed; with the port set redef'ed to another port the same trace gets no analyzer, and adding a port keeps 2049.
# @TEST-EXEC: zeek -b -C -r $TRACES/benign.pcap $PACKAGE base/protocols/conn
# @TEST-EXEC: test -s nfs4det.log
# @TEST-EXEC: zeek-cut service < conn.log | grep -q nfs4det
# @TEST-EXEC: mkdir moved && cd moved && zeek -b -C -r $TRACES/benign.pcap $PACKAGE base/protocols/conn ../moved.zeek
# @TEST-EXEC: test ! -e moved/nfs4det.log
# @TEST-EXEC: test ! -e moved/nfs_version.log
# @TEST-EXEC-FAIL: zeek-cut service < moved/conn.log | grep -q nfs4det
# @TEST-EXEC: mkdir added && cd added && zeek -b -C -r $TRACES/benign.pcap $PACKAGE base/protocols/conn ../added.zeek
# @TEST-EXEC: test -s added/nfs4det.log

# @TEST-START-FILE moved.zeek
redef NFS4Det::ports = { 12049/tcp };
# @TEST-END-FILE

# @TEST-START-FILE added.zeek
redef NFS4Det::ports += { 12049/tcp };
# @TEST-END-FILE
