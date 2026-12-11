# @TEST-DOC: Guard against the analyzer silently not loading: with no nfs4det.hlto on the plugin or Spicy module path, Zeek must refuse to start instead of running the scripts without the analyzer.
# @TEST-EXEC: mkdir -p empty
# @TEST-EXEC-FAIL: ZEEK_PLUGIN_PATH=`pwd`/empty ZEEK_SPICY_MODULE_PATH=`pwd`/empty zeek -b -C -r $TRACES/version-dedup.pcap $PACKAGE >out 2>&1
# @TEST-EXEC: grep -q 'ANALYZER_NFS4DET' out
# @TEST-EXEC: test ! -e nfs4det.log
