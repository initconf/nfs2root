# @TEST-DOC: tag_threshold above the tag length and small_cached_threshold below 200 suppress the threshold notices; the server's REP_TOO_BIG answer is still reported.
# @TEST-EXEC: zeek -b -C -r $TRACES/pattern-rejected.pcap $PACKAGE base/frameworks/notice base/protocols/conn %INPUT
# @TEST-EXEC: zeek-cut note < notice.log > notes.out && btest-diff notes.out
redef NFS4Det::small_cached_threshold = 100;
redef NFS4Det::tag_threshold = 17;
