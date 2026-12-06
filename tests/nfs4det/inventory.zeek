# @TEST-DOC: nfs_version.log detail columns: auth flavors (AUTH_SYS, RPCSEC_GSS integrity and privacy), companion RPC programs (MOUNT, NFSACL), client and server identity from EXCHANGE_ID / SETCLIENTID, pNFS role. A row needs a successful server answer: an unanswered call, PROG_MISMATCH, PROG_UNAVAIL, a denied call and NFS4ERR_MINOR_VERS_MISMATCH add no row. A NULL ping adds no row of its own, a MOUNT-only connection adds no row, RPCSEC_GSS integrity wrapping is read through, and a truncated EXCHANGE_ID does not stop the parser (its connection's CREATE_SESSION is still in nfs4det.log).
# @TEST-EXEC: zeek -b -C -r $TRACES/inventory.pcap $PACKAGE base/frameworks/notice base/protocols/conn
# @TEST-EXEC: zeek-cut id.orig_p version vers minorversion confirmed auth rpc_programs server_impl server_owner server_scope pnfs_role client_impl client_owner < nfs_version.log > inventory.out && btest-diff inventory.out
# @TEST-EXEC: zeek-cut id.orig_p kind xid < nfs4det.log > created.out && btest-diff created.out
# @TEST-EXEC: test ! -f notice.log
# @TEST-EXEC: test ! -f weird.log
# @TEST-EXEC: test ! -f analyzer.log
