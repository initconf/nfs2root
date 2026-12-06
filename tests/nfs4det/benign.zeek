# @TEST-DOC: Normal NFSv4.1 session (maxresp_cached 8192, empty tag) and an NFSv3 call: logged, no notices, service confirmed, nfs_version.log rows NFSv3 and NFSv4.1; conn.log unchanged.
# @TEST-EXEC: zeek -b -C -r $TRACES/benign.pcap $PACKAGE base/frameworks/notice base/protocols/conn
# @TEST-EXEC: btest-diff nfs4det.log
# @TEST-EXEC: test ! -f notice.log
# @TEST-EXEC: test ! -f weird.log
# @TEST-EXEC: zeek-cut service < conn.log > service.out && btest-diff service.out
# @TEST-EXEC: btest-diff nfs_version.log
