# @TEST-DOC: Same request shape, server resets without replying: No_Reply_After_Pattern.
# @TEST-EXEC: zeek -b -C -r $TRACES/pattern-noreply.pcap $PACKAGE base/frameworks/notice base/protocols/conn
# @TEST-EXEC: btest-diff nfs4det.log
# @TEST-EXEC: zeek-cut note msg < notice.log > notices.out && btest-diff notices.out
