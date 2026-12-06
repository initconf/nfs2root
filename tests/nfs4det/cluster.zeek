# @TEST-DOC: Real cluster (manager-as-logger, 1 proxy, 2 workers, ZeroMQ), both workers replay pattern-rejected. The analyzer must load on every node; the manager must get both workers' nfs4det.log rows and each notice type at least once (same $identifier may be suppressed cluster-wide). Open issue: replaying pattern-noreply on a cluster worker delivered none of its rows to the manager (either worker); standalone is fine. Not yet explained.
#
# @TEST-REQUIRES: have-zeromq
# @TEST-GROUP: cluster
#
# @TEST-PORT: XPUB_PORT
# @TEST-PORT: XSUB_PORT
# @TEST-PORT: LOG_PULL_PORT
#
# @TEST-EXEC: rm -rf ./manager ./proxy ./worker-1 ./worker-2
# @TEST-EXEC: chmod +x ./check-log.sh
# The nodes run in subdirectories with ".." on ZEEKPATH: make the package loadable from
# there by a fixed name, whatever the checkout directory is called.
# @TEST-EXEC: ln -s $PACKAGE package-under-test
#
# @TEST-EXEC: btest-bg-run manager  "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=manager  zeek -b ../manager.zeek >out"
# @TEST-EXEC: btest-bg-run proxy    "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=proxy    zeek -b ../node.zeek >out"
# @TEST-EXEC: btest-bg-run worker-1 "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=worker-1 zeek -b -C -r $TRACES/pattern-rejected.pcap ../node.zeek >out"
# @TEST-EXEC: btest-bg-run worker-2 "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=worker-2 zeek -b -C -r $TRACES/pattern-rejected.pcap ../node.zeek >out"
#
# @TEST-EXEC: btest-bg-wait 90
#
# @TEST-EXEC: zeek-cut note msg < manager/notice.log | grep -v No_Reply_After_Pattern | sort -u > notices.out
# @TEST-EXEC: btest-diff notices.out
# @TEST-EXEC: zeek-cut kind xid minorversion taglen cachethis maxresp_cached status < manager/nfs4det.log | grep -v no_reply | sort > nfs4det.out
# @TEST-EXEC: btest-diff nfs4det.out
# Both workers see the same server+version: the proxy (HRW owner) must log it exactly once.
# @TEST-EXEC: test "$(grep -vc '^#' manager/nfs_version.log)" = "1"
# @TEST-EXEC: zeek-cut version vers minorversion confirmed < manager/nfs_version.log > versions.out && btest-diff versions.out

# @TEST-START-FILE cluster-layout.zeek
# Manager doubles as logger; one proxy, two workers, all on localhost.
redef Cluster::manager_is_logger = T;

redef Cluster::nodes = {
	["manager"] = [$node_type=Cluster::MANAGER, $ip=127.0.0.1, $p=to_port(getenv("LOG_PULL_PORT"))],
	["proxy"] = [$node_type=Cluster::PROXY, $ip=127.0.0.1],
	["worker-1"] = [$node_type=Cluster::WORKER, $ip=127.0.0.1],
	["worker-2"] = [$node_type=Cluster::WORKER, $ip=127.0.0.1],
};
# @TEST-END-FILE

# @TEST-START-FILE zeromq-test-bootstrap.zeek
# Point the ZeroMQ cluster backend at the XPUB/XSUB ports btest allocated.
@load frameworks/cluster/backend/zeromq

redef Cluster::Backend::ZeroMQ::listen_xpub_endpoint = fmt("tcp://127.0.0.1:%d", port_to_count(to_port(getenv("XPUB_PORT"))));
redef Cluster::Backend::ZeroMQ::listen_xsub_endpoint = fmt("tcp://127.0.0.1:%d", port_to_count(to_port(getenv("XSUB_PORT"))));
redef Cluster::Backend::ZeroMQ::connect_xpub_endpoint = fmt("tcp://127.0.0.1:%d", port_to_count(to_port(getenv("XSUB_PORT"))));
redef Cluster::Backend::ZeroMQ::connect_xsub_endpoint = fmt("tcp://127.0.0.1:%d", port_to_count(to_port(getenv("XPUB_PORT"))));
# @TEST-END-FILE

# @TEST-START-FILE common.zeek
@load ./zeromq-test-bootstrap
@load base/frameworks/cluster
@load base/frameworks/notice
@load base/protocols/conn

@load package-under-test

redef Log::default_rotation_interval = 0sec;
redef Log::flush_interval = 0.01sec;
# A replayed trace ends before the default delay passes (network time stops), and rows
# sent at shutdown are not delivered: report 5 ms after the first call, which is after
# its reply (2 ms later in the trace) and before the trace ends.
redef NFSVersion::report_delay = 5msec;

global finish: event() &is_used;
global go: event() &is_used;
# @TEST-END-FILE

# @TEST-START-FILE manager.zeek
@load ./common.zeek

global nodes_down: set[string] = { "manager" };
global done = F;

event check_log()
	{
	if ( ! done && file_size("DONE") < 0 )
		system("../check-log.sh");
	if ( file_size("DONE") >= 0 )
		done = T;
	if ( done )
		{
		Cluster::publish(Cluster::worker_topic, finish);
		Cluster::publish(Cluster::proxy_topic, finish);
		}
	schedule 0.2sec { check_log() };
	}

global nodes_up: set[string] = { "manager" };

event send_go()
	{
	Cluster::publish(Cluster::worker_topic, go);
	if ( file_size("DONE") < 0 )
		schedule 0.5sec { send_go() };
	}

event Cluster::node_up(name: string, id: string)
	{
	add nodes_up[name];
	if ( |nodes_up| == |Cluster::nodes| )
		schedule 1sec { send_go() };
	}

event Cluster::node_down(name: string, id: string)
	{
	add nodes_down[name];
	if ( |nodes_down| == |Cluster::nodes| )
		terminate();
	}

event zeek_init()
	{
	schedule 0.2sec { check_log() };
	}
# @TEST-END-FILE

# @TEST-START-FILE node.zeek
@load ./common.zeek

event finish()
	{
	terminate();
	}

# Hold the trace until proxy and manager are peered: log writes and notices
# sent before peering would be lost, and the trace is read in milliseconds.
@if ( Cluster::local_node_type() == Cluster::WORKER )
global peers_up: set[string];

event zeek_init()
	{
	suspend_processing();
	}

global resumed = F;

# The manager sends `go` 1s after every node is up (its timers run on wall-clock
# time; a suspended trace-reading worker's do not). node_up reports pub/sub
# peering only; the log connection to the manager can lag it, and log writes
# sent before it is up are lost.
event go()
	{
	if ( ! resumed )
		{
		resumed = T;
		continue_processing();
		}
	}
@endif
# @TEST-END-FILE

# @TEST-START-FILE check-log.sh
#!/bin/sh
# Touch DONE once the manager has both workers' terminal notices.
[ -f DONE ] && exit 0
[ -f notice.log ] || exit 0
# No_Reply_After_Pattern is not waited for: a worker raises it when the connection is
# removed, which for a replayed trace happens only at shutdown (after "finish").
# Both traces use the same address pair, so the Notice framework may suppress the
# second worker's notices cluster-wide (same $identifier); how fast that spreads is a
# race. Gate on nfs4det.log, which is not suppressed: both workers' sequence rows.
[ -f nfs4det.log ] || exit 0
if [ "$(grep -c '	sequence	' nfs4det.log)" -ge 2 ] && grep -q Rep_Too_Big notice.log; then
	# let late duplicates arrive so the exact-content diff is honest
	sleep 2
	echo "DONE" > DONE
fi
exit 0
# @TEST-END-FILE
