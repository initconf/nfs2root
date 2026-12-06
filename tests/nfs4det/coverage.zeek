# @TEST-DOC: Unconfirmed rows and parser recovery. One-way capture gives an unconfirmed row (confirmed=F); calls for NFS versions that do not exist give none; an unanswered call followed by a confirming connection gives F then T. The parser recovers from a non-RPC record (the CVE request shape after it is still detected), from lost reply packets, including one inside a large reply whose payload resembles reply headers, and from a connection picked up mid-record.
# @TEST-EXEC: zeek -b -C -r $TRACES/coverage.pcap $PACKAGE base/frameworks/notice base/protocols/conn
# @TEST-EXEC: zeek-cut id.orig_p id.resp_h version confirmed auth < nfs_version.log > versions.out && btest-diff versions.out
# @TEST-EXEC: zeek-cut id.orig_p note < notice.log > notices.out && btest-diff notices.out
# @TEST-EXEC: zeek-cut id.orig_p kind xid status < nfs4det.log > nfs4det.out && btest-diff nfs4det.out
