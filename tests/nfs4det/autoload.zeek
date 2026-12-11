# @TEST-DOC: Regression test for the zkg install layout: with only the .hlto in a plugin directory (as zkg's plugin_dir copy leaves it) and no Spicy module path, loading the package scripts must load the analyzer (nfs4det.log and nfs_version.log written).
# @TEST-EXEC: mkdir -p plugins/nfs2root && cp $BUILD/nfs4det.hlto plugins/nfs2root/
# @TEST-EXEC: mkdir -p empty
# @TEST-EXEC: ZEEK_PLUGIN_PATH=`pwd`/plugins ZEEK_SPICY_MODULE_PATH=`pwd`/empty zeek -b -C -r $TRACES/version-dedup.pcap $PACKAGE
# @TEST-EXEC: test -s nfs4det.log
# @TEST-EXEC: test -s nfs_version.log
