# @TEST-DOC: Small cached-reply CREATE_SESSION + tagged cachethis SEQUENCE answered with NFS4ERR_REP_TOO_BIG_TO_CACHE.
# @TEST-EXEC: zeek -b -C -r $TRACES/pattern-rejected.pcap $PACKAGE base/frameworks/notice base/protocols/conn
# @TEST-EXEC: btest-diff nfs4det.log
# @TEST-EXEC: zeek-cut note msg < notice.log > notices.out && btest-diff notices.out
