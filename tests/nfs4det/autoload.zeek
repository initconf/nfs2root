# @TEST-DOC: Regression test: loading only the package scripts, with no plugin/module path, must load the analyzer (nfs4det.log and nfs_version.log written). Guards against the analyzer silently not loading.
# @TEST-EXEC: env -u ZEEK_PLUGIN_PATH -u ZEEK_SPICY_MODULE_PATH zeek -b -C -r $TRACES/version-dedup.pcap $PACKAGE
# @TEST-EXEC: test -s nfs4det.log
# @TEST-EXEC: test -s nfs_version.log
