# @TEST-DOC: nfs_version.log logs each server+version+details combination once per dedup_interval: two connections to one server, both NFSv4.1 with the same details, plus an NFSv3 call give exactly 2 rows (NFSv4.1, NFSv3).
# @TEST-EXEC: zeek -b -C -r $TRACES/version-dedup.pcap $PACKAGE base/frameworks/notice base/protocols/conn
# @TEST-EXEC: test "$(grep -vc '^#' nfs_version.log)" = "2"
# @TEST-EXEC: zeek-cut version vers minorversion confirmed auth < nfs_version.log > versions.out && btest-diff versions.out
