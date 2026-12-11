##! CVE-2026-99362 (Linux nfsd NFSv4.1 SEQUENCE slot reply-cache overflow) detection.
##!
##! Trigger shape, from the vendor fix and nfsd source:
##!   1. CREATE_SESSION with a small fore-channel ca_maxresponsesize_cached (the CNA example
##!      is NFSD_MIN_HDR_SEQ_SZ = 80 bytes; nfsd caps the COMPOUND tag at 128 bytes, so only
##!      a small cached-reply size can be filled by the tag);
##!   2. a COMPOUND whose first op is SEQUENCE with sa_cachethis = TRUE and a non-empty tag.
##! A patched server answers (2) with NFS4ERR_REP_TOO_BIG_TO_CACHE (10067) or
##! NFS4ERR_REP_TOO_BIG (10066). An unpatched one may answer NFS4_OK or stop answering.
##!
##! Per-connection state only: notices are raised by the worker that saw the
##! connection, so detection is cluster-safe without proxy/manager logic.
##! Blind spots: a session created on one TCP connection and used on another
##! (BIND_CONN_TO_SESSION), RPC-over-TLS, krb5p, NFS over UDP, capture loss, traffic
##! the sensor does not see.
##!
##! The NFSVersion module below also writes nfs_version.log, an inventory of NFS
##! servers (versions, security flavors, companion RPC programs, NFSv4.1 server and
##! client identity), each row marked as confirmed by a server reply or not, and
##! deduplicated cluster-wide through a proxy.
##!
##! Thresholds are UNTESTED against real client traffic: run log-only and read
##! nfs4det.log CREATE_SESSION rows for a baseline before trusting them.

@load base/frameworks/cluster
@load base/frameworks/notice
@load base/protocols/conn

module NFS4Det;

export {
	redef enum Log::ID += { LOG };

	## TCP ports the analyzer is attached to. Add a port with
	## ``redef NFS4Det::ports += { 12049/tcp };`` for servers that do not use 2049.
	## The ports are also marked as likely server ports.
	const ports: set[port] = { 2049/tcp } &redef;

	redef enum Notice::Type += {
		## CREATE_SESSION asked for a fore-channel cached-reply size at or
		## below small_cached_threshold.
		Small_Cached_Reply,
		## SEQUENCE-first COMPOUND with sa_cachethis set and a tag of at
		## least tag_threshold bytes.
		Tagged_Cachethis_Sequence,
		## Both of the above on the same TCP connection: the CVE-2026-99362
		## request shape.
		Overflow_Pattern,
		## The server rejected a flagged SEQUENCE with REP_TOO_BIG(_TO_CACHE):
		## an attempt against a server that enforces the limit (patched, or
		## the request did not fit the overflow arithmetic).
		Rep_Too_Big,
		## A flagged SEQUENCE in an Overflow_Pattern connection got no reply
		## before the connection ended.
		No_Reply_After_Pattern,
	};

	## CREATE_SESSION fore-channel ca_maxresponsesize_cached at or below this
	## is flagged. Trigger needs it to be roughly header + 128-byte tag
	## (<= ~172 bytes plus auth slack, by reading the code); 256 leaves margin.
	option small_cached_threshold: count = 256;

	## SEQUENCE tags this long or longer (with sa_cachethis) are flagged.
	option tag_threshold: count = 1;

	type Info: record {
		ts: time &log;
		uid: string &log;
		id: conn_id &log;
		## create_session | sequence | reply | no_reply
		kind: string &log;
		xid: count &log;
		minorversion: count &log &optional;
		taglen: count &log &optional;
		numops: count &log &optional;
		cachethis: bool &log &optional;
		maxresp_cached: count &log &optional;
		maxresp: count &log &optional;
		maxreq: count &log &optional;
		## COMPOUND4res status (replies), 4294967295 if the RPC was not accepted.
		status: count &log &optional;
		reply_stat: count &log &optional;
	};

	global log_nfs4det: event(rec: Info);

	## Raised by the Spicy analyzer (analyzer/nfs4det.evt).
	global compound_call: event(c: connection, xid: count, minorversion: count,
	    taglen: count, numops: count, first_op: count, second_op: count,
	    cachethis: bool, has_cs: bool, cs_maxresp_cached: count,
	    cs_maxresp: count, cs_maxreq: count);
	global flagged_reply: event(c: connection, xid: count, reply_stat: count,
	    status: count);
	global rpc_version: event(c: connection, prog: count, vers: count, minor: count,
	    auth: count, gss_service: count);
	global rpc_call: event(c: connection, prog: count, vers: count, minor: count,
	    auth: count, gss_service: count);
	global rpc_refused: event(c: connection, prog: count, vers: count, minor: count,
	    auth: count, gss_service: count);
	global client_id: event(c: connection, owner: string, impl_domain: string,
	    impl_name: string);
	global server_id: event(c: connection, flags: count, major_id: string,
	    scope: string, impl_domain: string, impl_name: string);
}

## nfs_version.log: an inventory of NFS servers. One row per NFS server (resp_h)
## per NFS version per distinct set of details (confirmed or not, security flavors,
## companion RPC programs, server identity) per dedup_interval (24 h).
##
## confirmed = T: the server answered a call of that version successfully on the
## connection (RPC accepted with SUCCESS, and for NFSv4 no
## NFS4ERR_MINOR_VERS_MISMATCH). Everything in such a row except the client_*
## columns comes from calls the server answered.
##
## confirmed = F: a client sent calls of that version and no reply to them was seen
## (one-way capture, lost packets, or a server that never answered). Calls the
## server was seen to refuse give no row at all, nor do calls for versions that do
## not exist. An unconfirmed row is dropped if the same server and version has
## already been confirmed in the interval.
##
## Only the NFS program itself (RPC program 100003) gets a row. Companion programs
## the server answered on the same connection (MOUNT 100005, NFSACL 100227, ...) are
## listed in the rpc_programs column; a connection that carries only companion
## programs is not logged.
##
## Facts are collected per connection for report_delay after its first RPC call (or
## until it ends), so that the row carries what the first exchanges reveal; facts
## that turn up later produce a further row.
##
## Cluster-safe dedup: all rows of one server + version are routed with HRW to one
## proxy, which holds the authoritative seen-sets and writes the rows; worker sets
## are only a pre-filter.
module NFSVersion;

export {
	redef enum Log::ID += { LOG };

	## Log a given server + version + details combination at most once per
	## this interval.
	option dedup_interval: interval = 24hr;

	## How long to collect facts on a connection before writing its rows.
	option report_delay: interval = 10sec;

	type Info: record {
		## When the connection the row comes from first showed an inventory fact
		## (a confirmed version or program, or a client identification call).
		ts: time &log;
		uid: string &log;
		## The connection that first showed this combination in the interval.
		id: conn_id &log;
		## NFSv2, NFSv3, NFSv4.0, NFSv4.1 or NFSv4.2. A bare "NFSv4" means the
		## minor version could not be read: only a NULL ping was seen, or the
		## calls are encrypted (RPCSEC_GSS privacy, i.e. krb5p).
		version: string &log;
		## NFS major version.
		vers: count &log;
		## NFSv4 COMPOUND minorversion; unset otherwise.
		minorversion: count &log &optional;
		## T: the server answered a call of this version successfully.
		## F: only client calls were seen, with no reply to them.
		confirmed: bool &log;
		## RPC security flavors the server accepted for this version (confirmed
		## rows) or the client used (unconfirmed rows): AUTH_SYS,
		## AUTH_NONE, RPCSEC_GSS/none|integrity|privacy (krb5, krb5i, krb5p
		## with Kerberos), AUTH_TLS (RPC-over-TLS probe). Empty when only a
		## NULL ping was seen.
		auth: vector of string &log;
		## Other RPC programs the server answered on the same connection, e.g. MOUNTv3,
		## NFSACLv3, NLMv4; prog<N>v<V> for a program without a known name.
		rpc_programs: vector of string &log;
		## Server implementation from the EXCHANGE_ID reply (NFSv4.1+), as
		## "<domain> <name>", if the server sends one.
		server_impl: string &log &optional;
		## Server owner major id from the EXCHANGE_ID reply (NFSv4.1+); on many
		## servers this is the host name.
		server_owner: string &log &optional;
		## Server scope from the EXCHANGE_ID reply (NFSv4.1+).
		server_scope: string &log &optional;
		## pNFS role from the EXCHANGE_ID reply flags (NFSv4.1+): none, MDS, DS
		## or MDS+DS.
		pnfs_role: string &log &optional;
		## Client implementation from EXCHANGE_ID (NFSv4.1+), as
		## "<domain> <name>", e.g. "kernel.org Linux 6.1.0 ...". The client_*
		## columns are what the client sent, whatever the server replied.
		client_impl: string &log &optional;
		## Client owner string from EXCHANGE_ID (NFSv4.1+) or SETCLIENTID
		## (NFSv4.0); usually contains the client's host name.
		client_owner: string &log &optional;
	};

	global log_nfs_version: event(rec: Info);

	## Routed to the proxy that owns key (HRW); also raised locally.
	global dedup_and_log: event(rec: Info, key: string);
}

## What one connection has shown about one NFS version.
type VersionFacts: record {
	vers: count;
	minor: count &optional;
	## The server answered a call of this version successfully.
	confirmed: bool &default=F;
	## The server was seen to refuse a call of this version.
	refused: bool &default=F;
	## Flavors of calls the server answered successfully.
	auth: set[string];
	## Flavors of calls the client sent.
	auth_called: set[string];
};

## Facts collected on one connection.
type ConnFacts: record {
	first: time;
	## Keyed by version string ("NFSv3", "NFSv4.1", ...).
	versions: table[string] of VersionFacts;
	programs: set[string];
	server_impl: string &optional;
	server_owner: string &optional;
	server_scope: string &optional;
	pnfs_role: string &optional;
	client_impl: string &optional;
	client_owner: string &optional;
	## report_delay has passed (or the connection ended): confirmed facts are
	## reported at once from now on.
	settled: bool &default=F;
	## A settle event is scheduled.
	pending: bool &default=T;
	## Keys this connection has already sent for dedup.
	sent: set[string];
};

redef record connection += {
	nfs_inventory: ConnFacts &optional;
};

const PROG_NFS = 100003;
const NO_VALUE = 4294967295;

const program_names: table[count] of string = {
	[100000] = "PORTMAP",
	[100005] = "MOUNT",
	[100011] = "RQUOTA",
	[100021] = "NLM",
	[100024] = "NSM",
	[100227] = "NFSACL",
};

const EXCHGID4_FLAG_USE_NON_PNFS = 0x00010000;
const EXCHGID4_FLAG_USE_PNFS_MDS = 0x00020000;
const EXCHGID4_FLAG_USE_PNFS_DS = 0x00040000;

# Authoritative on proxies (HRW-partitioned) and in standalone mode; a
# non-authoritative pre-filter on workers, cleared on cluster membership change.
global seen: set[string] &create_expire=dedup_interval;
# "server|version" combinations with a confirmed row: unconfirmed rows for them are
# dropped.
global confirmed_seen: set[string] &create_expire=dedup_interval;

global settle: event(c: connection);

# For a connection picked up mid-stream, Zeek takes the sender of the first packet it
# sees as the originator unless the other port is a likely server port. Without this,
# such a connection whose first seen packet came from the server is parsed backwards
# and yields nothing.
redef likely_server_ports += { NFS4Det::ports };

event zeek_init() &priority=5
	{
	Log::create_stream(NFSVersion::LOG, [$columns=Info, $ev=log_nfs_version, $path="nfs_version"]);
	}

function auth_name(auth: count, gss_service: count): string
	{
	switch ( auth )
		{
		case 0: return "AUTH_NONE";
		case 1: return "AUTH_SYS";
		case 2: return "AUTH_SHORT";
		case 3: return "AUTH_DH";
		case 7: return "AUTH_TLS";
		case 6:
			switch ( gss_service )
				{
				case 1: return "RPCSEC_GSS/none";
				case 2: return "RPCSEC_GSS/integrity";
				case 3: return "RPCSEC_GSS/privacy";
				}
			return "RPCSEC_GSS";
		}
	return fmt("flavor%d", auth);
	}

function sorted(s: set[string]): vector of string
	{
	local v: vector of string = vector();
	for ( e in s )
		v += e;
	return sort(v, strcmp);
	}

function impl_string(domain: string, name: string): string
	{
	return domain == "" ? name : ( name == "" ? domain : fmt("%s %s", domain, name) );
	}

function facts(c: connection): ConnFacts
	{
	if ( ! c?$nfs_inventory )
		{
		c$nfs_inventory = ConnFacts($first=network_time());
		schedule report_delay { NFSVersion::settle(c) };
		}
	return c$nfs_inventory;
	}

function reportable(vf: VersionFacts): bool
	{
	return vf$confirmed || ! vf$refused;
	}

function server_version(server: addr, version: string): string
	{
	return fmt("%s|%s", server, version);
	}

# Send one row per NFS version this connection has shown, unless this connection
# already sent the same combination. Unconfirmed versions are included only when
# with_unconfirmed is set, i.e. after their replies have had report_delay to arrive.
function report(c: connection, with_unconfirmed: bool)
	{
	local f = c$nfs_inventory;

	# A bare "NFSv4" (NULL ping, RPCSEC_GSS context setup) adds nothing once the
	# connection has shown a minor version: fold its flavors into those rows.
	local have_minor = F;
	for ( v, vf in f$versions )
		if ( vf$vers == 4 && vf?$minor && reportable(vf) )
			have_minor = T;

	local programs = sorted(f$programs);

	for ( v, vf in f$versions )
		{
		if ( ! reportable(vf) )
			next;
		if ( ! vf$confirmed && ! with_unconfirmed )
			next;
		if ( vf$vers == 4 && ! vf?$minor && have_minor )
			next;

		local auth_set: set[string] = set();
		for ( a in ( vf$confirmed ? vf$auth : vf$auth_called ) )
			add auth_set[a];
		if ( vf$vers == 4 && vf?$minor && "NFSv4" in f$versions )
			{
			local bare = f$versions["NFSv4"];
			for ( a in ( vf$confirmed ? bare$auth : bare$auth_called ) )
				add auth_set[a];
			}

		local rec = Info($ts=f$first, $uid=c$uid, $id=c$id, $version=v,
		    $vers=vf$vers, $confirmed=vf$confirmed, $auth=sorted(auth_set),
		    $rpc_programs=programs);
		if ( vf?$minor )
			rec$minorversion = vf$minor;

		# Identity comes from EXCHANGE_ID / SETCLIENTID: NFSv4 only.
		if ( vf$vers == 4 )
			{
			if ( f?$client_impl )
				rec$client_impl = f$client_impl;
			if ( f?$client_owner )
				rec$client_owner = f$client_owner;
			}
		if ( vf$confirmed && vf$vers == 4 && vf?$minor && vf$minor >= 1 )
			{
			if ( f?$server_impl )
				rec$server_impl = f$server_impl;
			if ( f?$server_owner )
				rec$server_owner = f$server_owner;
			if ( f?$server_scope )
				rec$server_scope = f$server_scope;
			if ( f?$pnfs_role )
				rec$pnfs_role = f$pnfs_role;
			}

		# Client details are not part of the key: the inventory is of servers.
		local key = fmt("%s|%s|%s|%s|%s|%s|%s|%s|%s", c$id$resp_h, v,
		    vf$confirmed ? "T" : "F",
		    join_string_vec(rec$auth, ","), join_string_vec(programs, ","),
		    rec?$server_impl ? rec$server_impl : "-",
		    rec?$server_owner ? rec$server_owner : "-",
		    rec?$server_scope ? rec$server_scope : "-",
		    rec?$pnfs_role ? rec$pnfs_role : "-");

		if ( key in f$sent )
			next;
		add f$sent[key];

		if ( key in seen )
			next;
		if ( ! vf$confirmed && server_version(c$id$resp_h, v) in confirmed_seen )
			next;

		# All rows of one server + version go to the same proxy, so it can drop
		# an unconfirmed row once that server + version is confirmed.
		Cluster::publish_hrw(Cluster::proxy_pool, server_version(c$id$resp_h, v),
		    NFSVersion::dedup_and_log, rec, key);
		event NFSVersion::dedup_and_log(rec, key);
		}
	}

# A confirmed fact changed: report at once if the collection window is over.
function changed(c: connection)
	{
	if ( c$nfs_inventory$settled )
		report(c, F);
	}

function version_facts(f: ConnFacts, vers: count, minor: count): VersionFacts
	{
	local v = minor == NO_VALUE ? fmt("NFSv%d", vers) : fmt("NFSv%d.%d", vers, minor);
	if ( v !in f$versions )
		{
		f$versions[v] = VersionFacts($vers=vers);
		if ( minor != NO_VALUE )
			f$versions[v]$minor = minor;
		}
	return f$versions[v];
	}

# The server answered such a call successfully.
event NFS4Det::rpc_version(c: connection, prog: count, vers: count, minor: count,
    auth: count, gss_service: count)
	{
	local f = facts(c);

	if ( prog != PROG_NFS )
		{
		add f$programs[fmt("%sv%d", prog in program_names ? program_names[prog] : fmt("prog%d", prog), vers)];
		changed(c);
		return;
		}

	local vf = version_facts(f, vers, minor);
	vf$confirmed = T;
	if ( auth != NO_VALUE )
		add vf$auth[auth_name(auth, gss_service)];

	changed(c);
	}

# The client sent such a call. Kept only for NFS versions that exist, so that
# scanner noise (random version numbers) cannot become an unconfirmed row.
event NFS4Det::rpc_call(c: connection, prog: count, vers: count, minor: count,
    auth: count, gss_service: count)
	{
	if ( prog != PROG_NFS || vers < 2 || vers > 4 )
		return;
	if ( minor != NO_VALUE && ( vers != 4 || minor > 2 ) )
		return;

	local f = facts(c);
	local vf = version_facts(f, vers, minor);
	if ( auth != NO_VALUE )
		add vf$auth_called[auth_name(auth, gss_service)];

	# Give the reply report_delay to arrive before reporting this as unconfirmed.
	if ( f$settled && ! f$pending )
		{
		f$pending = T;
		schedule report_delay { NFSVersion::settle(c) };
		}
	}

# The server answered such a call and refused it.
event NFS4Det::rpc_refused(c: connection, prog: count, vers: count, minor: count,
    auth: count, gss_service: count)
	{
	if ( prog != PROG_NFS || ! c?$nfs_inventory )
		return;

	local v = minor == NO_VALUE ? fmt("NFSv%d", vers) : fmt("NFSv%d.%d", vers, minor);
	if ( v in c$nfs_inventory$versions )
		c$nfs_inventory$versions[v]$refused = T;
	}

event NFS4Det::client_id(c: connection, owner: string, impl_domain: string,
    impl_name: string)
	{
	local f = facts(c);
	if ( owner != "" )
		f$client_owner = owner;
	if ( impl_domain != "" || impl_name != "" )
		f$client_impl = impl_string(impl_domain, impl_name);
	changed(c);
	}

event NFS4Det::server_id(c: connection, flags: count, major_id: string,
    scope: string, impl_domain: string, impl_name: string)
	{
	local f = facts(c);
	if ( major_id != "" )
		f$server_owner = major_id;
	if ( scope != "" )
		f$server_scope = scope;
	if ( impl_domain != "" || impl_name != "" )
		f$server_impl = impl_string(impl_domain, impl_name);

	local mds = flags & EXCHGID4_FLAG_USE_PNFS_MDS != 0;
	local ds = flags & EXCHGID4_FLAG_USE_PNFS_DS != 0;
	if ( mds && ds )
		f$pnfs_role = "MDS+DS";
	else if ( mds )
		f$pnfs_role = "MDS";
	else if ( ds )
		f$pnfs_role = "DS";
	else if ( flags & EXCHGID4_FLAG_USE_NON_PNFS != 0 )
		f$pnfs_role = "none";

	changed(c);
	}

event NFSVersion::settle(c: connection)
	{
	if ( ! c?$nfs_inventory )
		return;
	c$nfs_inventory$settled = T;
	c$nfs_inventory$pending = F;
	report(c, T);
	}

event connection_state_remove(c: connection)
	{
	if ( ! c?$nfs_inventory )
		return;
	c$nfs_inventory$settled = T;
	report(c, T);
	}

event NFSVersion::dedup_and_log(rec: Info, key: string)
	{
	if ( key in seen )
		return;
	add seen[key];

	local sv = server_version(rec$id$resp_h, rec$version);
	if ( rec$confirmed )
		add confirmed_seen[sv];
	else if ( sv in confirmed_seen )
		return;

	if ( Cluster::is_enabled() && Cluster::local_node_type() != Cluster::PROXY )
		return;

	Log::write(NFSVersion::LOG, rec);
	}

@if ( Cluster::is_enabled() )
event Cluster::node_up(name: string, id: string)
	{
	if ( Cluster::local_node_type() == Cluster::WORKER )
		{
		clear_table(seen);
		clear_table(confirmed_seen);
		}
	}

event Cluster::node_down(name: string, id: string)
	{
	if ( Cluster::local_node_type() == Cluster::WORKER )
		{
		clear_table(seen);
		clear_table(confirmed_seen);
		}
	}
@endif

module NFS4Det;

const OP_SEQUENCE = 53;
const NFS4ERR_REP_TOO_BIG = 10066;
const NFS4ERR_REP_TOO_BIG_TO_CACHE = 10067;

type State: record {
	small_cs: bool &default=F;
	small_cs_value: count &default=0;
	seen_pattern: bool &default=F;
	pending: set[count];
};

redef record connection += {
	nfs4det: State &optional;
};

event zeek_init() &priority=5
	{
	Log::create_stream(NFS4Det::LOG, [$columns=Info, $ev=log_nfs4det, $path="nfs4det"]);
	# Analyzer::ANALYZER_NFS4DET exists only when nfs4det.hlto was loaded from the plugin
	# path, so a missing or unloadable analyzer stops Zeek at startup ("unknown
	# identifier") instead of letting these scripts run and log nothing.
	Analyzer::register_for_ports(Analyzer::ANALYZER_NFS4DET, ports);
	}

function state(c: connection): State
	{
	if ( ! c?$nfs4det )
		c$nfs4det = State();
	return c$nfs4det;
	}

function pair_id(c: connection): string
	{
	return fmt("%s-%s", c$id$orig_h, c$id$resp_h);
	}

event NFS4Det::compound_call(c: connection, xid: count, minorversion: count,
    taglen: count, numops: count, first_op: count, second_op: count,
    cachethis: bool, has_cs: bool, cs_maxresp_cached: count,
    cs_maxresp: count, cs_maxreq: count)
	{
	if ( has_cs )
		{
		Log::write(NFS4Det::LOG, [$ts=network_time(), $uid=c$uid, $id=c$id,
		    $kind="create_session", $xid=xid, $minorversion=minorversion,
		    $taglen=taglen, $numops=numops, $maxresp_cached=cs_maxresp_cached,
		    $maxresp=cs_maxresp, $maxreq=cs_maxreq]);

		if ( minorversion >= 1 && cs_maxresp_cached <= small_cached_threshold )
			{
			local s = state(c);
			s$small_cs = T;
			s$small_cs_value = cs_maxresp_cached;
			NOTICE([$note=Small_Cached_Reply, $conn=c,
			    $msg=fmt("NFSv4.%d CREATE_SESSION fore-channel ca_maxresponsesize_cached=%d (<= %d)",
			        minorversion, cs_maxresp_cached, small_cached_threshold),
			    $identifier=pair_id(c)]);
			}
		}

	if ( first_op != OP_SEQUENCE || ! cachethis || taglen < tag_threshold )
		return;

	Log::write(NFS4Det::LOG, [$ts=network_time(), $uid=c$uid, $id=c$id,
	    $kind="sequence", $xid=xid, $minorversion=minorversion, $taglen=taglen,
	    $numops=numops, $cachethis=cachethis]);

	local st = state(c);
	add st$pending[xid];

	NOTICE([$note=Tagged_Cachethis_Sequence, $conn=c,
	    $msg=fmt("NFSv4.%d SEQUENCE with sa_cachethis and %d-byte COMPOUND tag",
	        minorversion, taglen),
	    $identifier=pair_id(c)]);

	if ( st$small_cs && ! st$seen_pattern )
		{
		st$seen_pattern = T;
		NOTICE([$note=Overflow_Pattern, $conn=c,
		    $msg=fmt("CVE-2026-99362 request shape: CREATE_SESSION ca_maxresponsesize_cached=%d then SEQUENCE sa_cachethis with %d-byte tag",
		        st$small_cs_value, taglen),
		    $identifier=pair_id(c)]);
		}
	}

event NFS4Det::flagged_reply(c: connection, xid: count, reply_stat: count, status: count)
	{
	if ( c?$nfs4det )
		delete c$nfs4det$pending[xid];

	Log::write(NFS4Det::LOG, [$ts=network_time(), $uid=c$uid, $id=c$id,
	    $kind="reply", $xid=xid, $status=status, $reply_stat=reply_stat]);

	if ( status == NFS4ERR_REP_TOO_BIG || status == NFS4ERR_REP_TOO_BIG_TO_CACHE )
		NOTICE([$note=Rep_Too_Big, $conn=c,
		    $msg=fmt("server rejected tagged cachethis SEQUENCE (xid %d) with %s",
		        xid, status == NFS4ERR_REP_TOO_BIG ? "NFS4ERR_REP_TOO_BIG" : "NFS4ERR_REP_TOO_BIG_TO_CACHE"),
		    $identifier=pair_id(c)]);
	}

event connection_state_remove(c: connection)
	{
	if ( ! c?$nfs4det )
		return;

	local st = c$nfs4det;

	if ( ! st$seen_pattern || |st$pending| == 0 )
		return;

	for ( xid in st$pending )
		Log::write(NFS4Det::LOG, [$ts=network_time(), $uid=c$uid, $id=c$id,
		    $kind="no_reply", $xid=xid]);

	NOTICE([$note=No_Reply_After_Pattern, $conn=c,
	    $msg=fmt("%d flagged SEQUENCE call(s) unanswered when the connection ended (state %s, history %s)",
	        |st$pending|, c$conn?$conn_state ? c$conn$conn_state : "-",
	        c$conn?$history ? c$conn$history : "-"),
	    $identifier=pair_id(c)]);
	}
