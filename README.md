# nfs2root — Zeek detection for CVE-2026-99362

A Zeek package that watches NFS traffic for attempts to exploit **CVE-2026-99362**
(nicknamed *nfs2root*), a reply-cache overflow in the Linux kernel NFS server (`nfsd`).

> **Background reading:** [nfs2root: CVE-2026-99362](https://opensec.in/blog/nfs2root-cve-2026-99362)
> explains the vulnerability, which systems are affected, and how to patch.

As a side benefit it also writes `nfs_version.log`, an inventory of the NFS servers it sees:
which NFS versions each one serves, with which security flavors, and what the server says
about itself.

The package is **log-only**: it watches and reports, and never blocks traffic.

---

## The vulnerability in two minutes

NFSv4.1 introduced *sessions*. When a client opens a session, it tells the server how much
reply data the server should keep for each request slot so that a retried request can be
answered from cache. This value is `ca_maxresponsesize_cached`.

A client can then send a request (a `COMPOUND` that starts with a `SEQUENCE` operation) with
`sa_cachethis = TRUE`, which asks the server to cache this reply. Every COMPOUND also carries a
free-form **tag** string of up to 128 bytes, which the server echoes back in its reply.

The bug: an unpatched `nfsd` sizes each slot's cache buffer as `maxresp_cached − 80` bytes. A
client that asks for a very small `maxresp_cached` and then sends a tagged, cache-this
SEQUENCE can produce a reply that does not fit, and the server copies it into the slot
anyway. That is a kernel memory overflow, triggered by NFS client traffic.

A fixed server rejects the oversized reply with `NFS4ERR_REP_TOO_BIG_TO_CACHE` (10067) or
`NFS4ERR_REP_TOO_BIG` (10066). An unfixed one may answer normally, or stop answering
altogether.

So an attack looks like this on the wire:

```
client                                             nfsd (2049/tcp)
  │  CREATE_SESSION  ca_maxresponsesize_cached = tiny  │   ← step 1
  │ ─────────────────────────────────────────────────▶ │
  │  COMPOUND tag="AAAA…"  SEQUENCE sa_cachethis=TRUE  │   ← step 2
  │ ─────────────────────────────────────────────────▶ │
  │ ◀───── REP_TOO_BIG  (patched)                      │
  │ ◀───── NFS4_OK / silence  (possibly vulnerable)    │
```

This package detects each step, the combination, and how the server responded.

---

## What you get

### Notices

| Notice | What happened | What to do |
|---|---|---|
| `NFS4Det::Small_Cached_Reply` | A client opened an NFSv4.1+ session with `ca_maxresponsesize_cached` ≤ 256 bytes. | Step 1 alone. Normal Linux clients ask for kilobytes. Check who the client is. |
| `NFS4Det::Tagged_Cachethis_Sequence` | A SEQUENCE asked the server to cache its reply and carried a non-empty tag. | Step 2 alone. Uncommon but not proof of an attack. |
| `NFS4Det::Overflow_Pattern` | **Both steps on the same TCP connection.** | This is the exploit shape. Investigate the client and the server. |
| `NFS4Det::Rep_Too_Big` | The server rejected that request as too big to cache. | The attempt was blocked: the server is patched, or the request didn't fit. Still find out who sent it. |
| `NFS4Det::No_Reply_After_Pattern` | After the exploit shape, the server never answered and the connection ended. | **Check the server now** for a crash, hang, or kernel oops. |

Example (from the test traces):

```
NFS4Det::Small_Cached_Reply        NFSv4.1 CREATE_SESSION fore-channel ca_maxresponsesize_cached=200 (<= 256)
NFS4Det::Tagged_Cachethis_Sequence NFSv4.1 SEQUENCE with sa_cachethis and 16-byte COMPOUND tag
NFS4Det::Overflow_Pattern          CVE-2026-99362 request shape: CREATE_SESSION ca_maxresponsesize_cached=200 then SEQUENCE sa_cachethis with 16-byte tag
NFS4Det::Rep_Too_Big               server rejected tagged cachethis SEQUENCE (xid 514) with NFS4ERR_REP_TOO_BIG_TO_CACHE
```

### `nfs4det.log`

One row for **every** CREATE_SESSION, plus a row for each flagged SEQUENCE, its reply, and
any SEQUENCE left unanswered. The `kind` column is one of `create_session`, `sequence`,
`reply` or `no_reply`. Key columns are `maxresp_cached`, `taglen`, `cachethis` and `status`.

Because every session is logged, this log also gives you a baseline: within a day you will
see what `maxresp_cached` your real clients use.

### `nfs_version.log`

A side benefit: an inventory of the NFS servers on your network. Each row is one NFS
server (`id.resp_h`) speaking one NFS version, with what the traffic reveals about it. Use
it to find the servers that actually serve NFSv4.1+, since those are the ones exposed.

Example (from the test traces, connection columns left out):

```
version  confirmed  auth                  rpc_programs      server_impl                   server_owner        pnfs_role  client_impl
NFSv4.1  T          AUTH_SYS              (empty)           example.org ExampleFiler 9.1  filer1.example.org  MDS        kernel.org Linux 6.1.0-example x86_64
NFSv3    T          AUTH_SYS              MOUNTv3,NFSACLv3  -                             -                   -          -
NFSv4.2  T          RPCSEC_GSS/integrity  (empty)           -                             filer2.example.org  none       kernel.org Linux 6.1.0-example x86_64
NFSv4    T          RPCSEC_GSS/privacy    (empty)           -                             -                   -          -
NFSv3    F          AUTH_SYS              (empty)           -                             -                   -          -
```

| Column | Meaning |
|---|---|
| `version` | `NFSv2`, `NFSv3`, `NFSv4.0`, `NFSv4.1` or `NFSv4.2`. A bare `NFSv4` means the minor version could not be read: only a NULL ping was seen, or the calls are encrypted (`krb5p`). |
| `vers`, `minorversion` | The same as numbers; `minorversion` is unset when not known. |
| `confirmed` | `T`: the server answered a call of this version successfully. `F`: clients sent calls of this version and no reply to them was seen. |
| `auth` | RPC security flavors the server accepted (confirmed rows) or the client used (unconfirmed rows): `AUTH_SYS`, `AUTH_NONE`, `RPCSEC_GSS/none`, `RPCSEC_GSS/integrity`, `RPCSEC_GSS/privacy` (with Kerberos: `krb5`, `krb5i`, `krb5p`), `AUTH_TLS` (RPC-over-TLS probe). Empty when only a NULL ping was seen. |
| `rpc_programs` | Other RPC programs the server answered on the same connection: `MOUNTv3`, `NFSACLv3`, `NLMv4`, …; `prog<N>v<V>` for a program without a known name. |
| `server_impl` | NFSv4.1+: the implementation the server names in its EXCHANGE_ID reply (domain and name, e.g. vendor and release). Many servers send none. |
| `server_owner`, `server_scope` | NFSv4.1+: server owner major id and server scope from the EXCHANGE_ID reply. On many servers this is the host name. |
| `pnfs_role` | NFSv4.1+: `none`, `MDS`, `DS` or `MDS+DS`, from the EXCHANGE_ID reply flags. |
| `client_impl` | NFSv4.1+: the implementation the client names in EXCHANGE_ID, e.g. `kernel.org Linux 6.1.0 …`. |
| `client_owner` | NFSv4: the client owner string from EXCHANGE_ID or SETCLIENTID; usually contains the client host name. |

Things to know when reading it:

- **Only NFS gets a row.** MOUNT, NFSACL and other companion programs show up in
  `rpc_programs` of the NFS row for the same connection. A connection that carries only a
  companion program (say MOUNT calls to port 2049 and nothing else) is not logged.
- **One row per combination per day.** A server gets a new row only when the version,
  `confirmed`, `auth`, `rpc_programs` or server identity differs from what was already logged in the last
  24 hours. The client columns belong to the first connection that showed the combination.
- **Rows are written about 10 seconds after a connection's first call** (or when it ends),
  so the row can include what the first exchanges reveal and replies have time to arrive.
- **NFSv3 says little about the server.** The protocol carries no server identification, so
  NFSv3 rows have only `auth` and `rpc_programs`. Server identity needs an NFSv4.1+ client
  whose EXCHANGE_ID was seen, which happens once at mount time.
- **`confirmed = T` rows are backed by a reply.** The version, `auth` flavors and
  `rpc_programs` in them were answered successfully by the server (RPC accepted with
  SUCCESS, and for NFSv4 no `NFS4ERR_MINOR_VERS_MISMATCH`).
- **`confirmed = F` rows are client calls with no reply seen.** Typical causes: the sensor
  sees only the client side of that server, reply packets were lost, or nothing answered.
  Treat them as "a client believes this is an NFS server". To keep noise out:
  - calls the server was seen to refuse (wrong version, denied credential) give no row;
  - calls for NFS versions that do not exist give no row;
  - an unconfirmed row is not written if the same server and version was already
    confirmed in the last 24 hours.
- **`rpc_programs` and the `server_*` columns are filled only from replies**, so they are
  empty on unconfirmed rows.
- **The `client_*` columns are what the client sent**, taken from its EXCHANGE_ID or
  SETCLIENTID call.
- **A ping-only connection gets its own row with empty `auth`.** For example a
  connection that only sent NFSv3 NULL calls logs `NFSv3` with no flavor, next to the
  `NFSv3 AUTH_SYS` row from a connection doing real work.

```zeek
# How often a given combination may be logged again (default 24 h).
redef NFSVersion::dedup_interval = 24hr;
# How long to collect details on a connection before writing its rows (default 10 s).
redef NFSVersion::report_delay = 10sec;
```

---

## Install

Requirements: Zeek ≥ 7.0 built with Spicy, and `spicyz` on PATH on the host where you build.

The package has two parts, and both must be in place:

- the **scripts** (`scripts/`), which you load from `local.zeek`;
- the **compiled analyzer** (`build/nfs4det.hlto`), which Zeek loads by itself from its plugin
  directory. No script names the file's path.

If the analyzer is missing, Zeek refuses to start with an unknown-identifier error for
`Analyzer::ANALYZER_NFS4DET`. It never runs silently without it.

### With zkg

```sh
zkg install https://github.com/initconf/nfs2root
```

Then add to `site/local.zeek`:

```zeek
@load nfs2root
```

zkg runs `./build.sh` and copies the analyzer into Zeek's plugin directory, so there is
nothing else to do. To upgrade: `zkg refresh && zkg upgrade nfs2root`.

### Without zkg

Do this on the Zeek host (on a cluster: on the manager).

1. Get the package and build the analyzer:

   ```sh
   git clone https://github.com/initconf/nfs2root /path/to/nfs2root
   cd /path/to/nfs2root
   ./build.sh                  # or: ./build.sh /opt/zeek/bin/spicyz
   ```

2. Copy the analyzer into Zeek's plugin directory:

   ```sh
   mkdir -p $(zeek-config --plugin_dir)/nfs2root
   cp build/nfs4det.hlto $(zeek-config --plugin_dir)/nfs2root/
   ```

   Do this as the account that owns the Zeek installation.

3. Check that Zeek sees it. This must print a line with `ANALYZER_NFS4DET`:

   ```sh
   zeek -NN | grep -i nfs4det
   ```

4. Load the scripts from `local.zeek`:

   ```zeek
   @load /path/to/nfs2root/scripts
   ```

5. With ZeekControl, check first and then deploy:

   ```sh
   zeekctl check
   zeekctl deploy
   ```

   If `zeekctl check` reports an unknown identifier `Analyzer::ANALYZER_NFS4DET`, the analyzer
   is not in a plugin directory (step 2). Do not deploy until the check passes.

After an upgrade of the package or of Zeek, repeat steps 1 and 2: the copy in the plugin
directory is not updated by itself.

Instead of step 2 you can leave the analyzer where it was built and add that directory to
Zeek's plugin path: `export ZEEK_PLUGIN_PATH=/path/to/nfs2root/build`, or with ZeekControl
`env_vars = ZEEK_PLUGIN_PATH=/path/to/nfs2root/build` in `zeekctl.cfg` (add to an existing value
with `:`). On a cluster this works only if that directory, with the built file, exists at the
same path on every host.

### On a cluster

You install on the manager only. `zeekctl deploy` copies the scripts and Zeek's plugin
directory to the other hosts, so there is no need to build or to run zkg on each of them.

- Every host must run the same Zeek build as the manager: the analyzer is compiled for it.
- With zkg, this relies on zkg and ZeekControl using the same directories, which is the case
  with zkg's default configuration. If `zkg config` shows a `script_dir` or `plugin_dir` outside
  Zeek's own `site` and `plugins` directories, set `SitePolicyPath` and `SitePluginPath` in
  `zeekctl.cfg` to match.
- If ZeekControl runs in NFS mode (`zeekctl config | grep -i havenfs`), it does not copy the
  plugin directory, because it expects the Zeek installation to be shared. If it is not
  shared, copy the `nfs2root` plugin directory to the same path on each host.
- After the deploy, check a worker on another host, not only the manager:

  ```sh
  zeekctl status
  ssh <worker-host> 'zeek -NN | grep -i nfs4det'
  ```

  A worker that does not start shows the reason in `zeekctl diag <worker>`.
- Versions before 1.1.1 failed on the other hosts of a cluster; upgrade.

### After installing

`nfs_version.log` appears about 10 seconds after the first NFS call the sensor sees, and
`nfs4det.log` when a client opens an NFSv4.1 session. On a network with little NFS traffic,
empty logs right after a restart are not a failure; `zeek -NN | grep -i nfs4det` and
`loaded_scripts.log` show whether the package is in place.

## Tuning

```zeek
# Flag CREATE_SESSION when ca_maxresponsesize_cached is at or below this (default 256).
redef NFS4Det::small_cached_threshold = 256;

# Flag cache-this SEQUENCEs whose tag is at least this many bytes (default 1).
redef NFS4Det::tag_threshold = 1;
```

Both are `option`s, so you can also change them at runtime with the Config framework.

```zeek
# NFS servers on another TCP port: attach the analyzer there too (default 2049/tcp only).
redef NFS4Det::ports += { 12049/tcp };
```

`NFS4Det::ports` is read once, when Zeek starts: set it with `redef` in `local.zeek`. It
cannot be changed at runtime or from the site configuration file.

### Site configuration file

Instead of `redef`s you can keep your values in a config file, with no further line in
`local.zeek`: copy `scripts/site/site.cfg.example` to `scripts/site/site.cfg` and edit it.
Loading the package is then enough; its `__load__.zeek` sees the file and registers it with
Zeek's Config framework. `site.cfg` is ignored by git, and the public package never contains
one. The file has to exist when Zeek starts.

With `zkg`, keep the file outside the installed package (an upgrade replaces that directory)
and register it yourself:

```zeek
redef Config::config_files += { "/etc/zeek/nfs2root.cfg" };
```

What to know:

- It can set `NFS4Det::small_cached_threshold`, `NFS4Det::tag_threshold`,
  `NFSVersion::dedup_interval` and `NFSVersion::report_delay` (intervals in seconds).
- A value in the file replaces the option's value, including one set by `redef`.
- A line that is added or changed takes effect within seconds. A line that is removed or
  commented out does not: the option keeps its last value until Zeek restarts.
- Format: option name, a TAB, the value; no comment after a value. A line that cannot be read
  is skipped with a warning in `reporter.log`: check `config.log` after a change.
- Setting `NFS2ROOT_NO_SITE` in Zeek's environment switches the automatic loading off.

**Recommendation:** run for a few days, check the `maxresp_cached` values in `nfs4det.log`
`create_session` rows, and confirm your legitimate clients sit well above the threshold
before you route these notices to anyone's pager.

---

## How it works

A small [Spicy](https://docs.zeek.org/projects/spicy/) analyzer is attached to 2049/tcp
(`NFS4Det::ports`). It parses only what it needs: the ONC RPC call header with its credential,
and the first one or two operations of each NFSv4 COMPOUND. Everything else, including all
file data, is skipped. This keeps it cheap on busy NFS links.

Replies are looked at only when their outcome matters: the reply to a flagged SEQUENCE, the
first reply for each program, version and security flavor on a connection (this is what
confirms an `nfs_version.log` row), and the reply to EXCHANGE_ID (server identity). At most
the first 8 KB of such a reply is decoded. A malformed identification message is ignored; it
does not stop the analyzer.

**Recovery:** the analyzer does not give up on a connection when it loses its place. After
a lost packet, a record that is not an RPC message, or a connection picked up mid-stream,
it searches forward for the next RPC record header and carries on. Detection therefore
still works when junk is sent ahead of the exploit requests. The package also marks
its ports as likely server ports, so Zeek gets the direction right for a connection whose
first captured packet came from the server (`conn.log` shows `^` in `history` for these).

**In a cluster:** detection state is kept per connection, so each worker raises its own
notices with no coordination. `nfs_version.log` is different, because two workers can see
the same server. Each server + version + details combination is routed with HRW (highest
random weight) to one proxy. That proxy owns the authoritative "already logged" set and
writes the row, so a combination is logged once cluster-wide, not once per worker. Workers keep a local copy only as
a pre-filter, and clear it when cluster membership changes. A ZeroMQ cluster test in
`tests/` covers both paths.

## Blind spots

Know what this package **can't** see:

- **Cross-connection sessions:** a session created on one TCP connection and used on another
  (`BIND_CONN_TO_SESSION`). Step 1 and step 2 then look unrelated.
- **Encrypted NFS:** RPC-over-TLS (`xprtsec=tls`) and Kerberos privacy (`krb5p`). Kerberos
  integrity (`krb5i`) is read through, but that path is tested only on synthetic traces.
- **NFS over UDP:** the analyzer is attached to TCP ports only.
- **NFS on a port not in `NFS4Det::ports`:** the analyzer is attached by port, not by
  recognising the protocol. The default is 2049/tcp.
- **Multi-fragment RPC records:** only the first fragment of a call is parsed, and a
  fragmented reply is not parsed at all. Linux clients and servers send one fragment.
- **Calls and replies lost to packet drops:** the analyzer recovers afterwards, but what
  was in the lost packets is gone. A lost reply to a flagged SEQUENCE shows up as
  `No_Reply_After_Pattern`.
- **NFSv4.0 and NFSv3:** they have no sessions and are not affected by this bug. They
  still appear in `nfs_version.log`.
- **One-way capture:** if the sensor sees only the client side, the notices for steps 1 and
  2 still fire, `Rep_Too_Big` cannot, and `nfs_version.log` has only `confirmed = F` rows.
- Anything the sensor drops or never sees.

## Caveats

- The overflow arithmetic above (`maxresp_cached − 80`, 128-byte tag cap) comes from reading
  the `nfsd` source and the fix. It has **not** been reproduced against a live server.
- The default thresholds have not yet been checked against real NFSv4.1 client traffic.
- `nfs_version.log` parsing was checked against the RFC text and against Wireshark's
  dissector, and on the NFSv3 trace from Zeek's own test suite. It has not yet been run on
  real NFSv4.1 or Kerberos traffic.
- The test traces are synthetic (`tests/Traces/make-trace.py`). They stay deliberately
  *below* the overflow (`maxresp_cached`=200 with a 16-byte tag), so they are not a working
  exploit.

---

## Development

```
./build.sh
cd tests && btest -d                # or: make ZEEKBIN=/path/to/zeek/bin
```

The tests need only an installed Zeek and `btest`; they do not use Zeek's source tree, so
they run on a binary install or in a container (this is what `zkg install` runs). The seed
file, the baseline canonifier and the cluster test's helpers live under `tests/`. The
cluster test is skipped on a Zeek without the ZeroMQ cluster backend.

All 12 btests pass on Zeek 9.0.0. The cluster test checks that two workers seeing the same
server produce exactly one `nfs_version.log` row. The inventory test covers every
`nfs_version.log` column and the cases that must add no row (refused and denied calls). The
coverage test covers unconfirmed rows and parser recovery: one-way capture, lost reply
packets, a non-RPC record ahead of the exploit requests, and a connection picked up
mid-record. Three tests cover installation: `autoload` (the analyzer file alone in a plugin
directory is enough, as zkg leaves it), `no-analyzer` (without it Zeek refuses to start) and
`ports` (the analyzer follows `NFS4Det::ports`).

Not yet verified: an install on a multi-host cluster, and any Zeek older than 9.0.0.

To rebuild the test traces after editing the generator:

```
python3 tests/Traces/make-trace.py tests/Traces
```

**Known open issue:** in the cluster test, a worker replaying `pattern-noreply.pcap` delivers
none of its rows to the manager. Standalone works. Not yet explained.

**References:** RFC 8881 (NFSv4.1), RFC 7530 (NFSv4.0), RFC 5531 (ONC RPC), RFC 2203
(RPCSEC_GSS), RFC 9289 (RPC-over-TLS), Linux `nfsd` source and fix commit
`35ff1a7a`, and the [opensec.in write-up](https://opensec.in/blog/nfs2root-cve-2026-99362).

## License

BSD. See [COPYING](COPYING).
