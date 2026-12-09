# @TEST-DOC: Site configuration is picked up by loading the package alone. In a copy of the scripts directory with site/site.cfg.example saved as site/site.cfg and the thresholds changed (tag_threshold 17, small_cached_threshold 100), one load of the package registers the file and the threshold notices are suppressed exactly as in the thresholds test, which uses redefs. With NFS2ROOT_NO_SITE set, or without the file, no config file is registered and the default thresholds apply.
#
# @TEST-EXEC: cp -r $PACKAGE pkg && sed -e 's/^\(NFS4Det::small_cached_threshold\).*/\1	100/' -e 's/^\(NFS4Det::tag_threshold\).*/\1	17/' pkg/site/site.cfg.example > pkg/site/site.cfg
# @TEST-EXEC: env -u NFS2ROOT_NO_SITE zeek -b -C -r $TRACES/pattern-rejected.pcap ./pkg base/frameworks/notice base/protocols/conn %INPUT > registered-file.out
# @TEST-EXEC: zeek-cut note < notice.log > notes-file.out && btest-diff notes-file.out
# @TEST-EXEC: test "$(cat registered-file.out)" = "config files: 1"
#
# @TEST-EXEC: rm -f *.log
# @TEST-EXEC: NFS2ROOT_NO_SITE=1 zeek -b -C -r $TRACES/pattern-rejected.pcap ./pkg base/frameworks/notice base/protocols/conn %INPUT > registered-off.out
# @TEST-EXEC: zeek-cut note < notice.log > notes-off.out && btest-diff notes-off.out
# @TEST-EXEC: test "$(cat registered-off.out)" = "config files: 0"
#
# @TEST-EXEC: rm -f *.log pkg/site/site.cfg
# @TEST-EXEC: env -u NFS2ROOT_NO_SITE zeek -b -C -r $TRACES/pattern-rejected.pcap ./pkg base/frameworks/notice base/protocols/conn %INPUT > registered-none.out
# @TEST-EXEC: zeek-cut note < notice.log > notes-none.out && cmp notes-none.out notes-off.out
# @TEST-EXEC: test "$(cat registered-none.out)" = "config files: 0"

@load base/frameworks/config

# A trace is read faster than a config file: hold the packets until the file has been read.
event zeek_init()
	{
	print fmt("config files: %d", |Config::config_files|);
	if ( |Config::config_files| > 0 )
		suspend_processing();
	}

event Input::end_of_data(name: string, source: string)
	{
	if ( /^config-/ in name )
		continue_processing();
	}
