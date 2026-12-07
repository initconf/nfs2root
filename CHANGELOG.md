# Changelog

Releases are git tags. Each section below is the public release note for that
tag.

## 1.0.1

Fixed:

- The analyzer is loaded from Zeek's plugin path, where zkg's `plugin_dir` copy puts it.
  `build.sh` no longer generates `scripts/analyzer-path.zeek`, which loaded the `.hlto` by the
  absolute path of the directory it was built in and stopped Zeek whenever that directory was
  moved or cleaned up after install (container images, staged installs, zkg bundles). A missing
  analyzer still stops Zeek at startup: `main.zeek` refers to `Analyzer::ANALYZER_NFS4DET`.
- Installing without zkg now means putting `build/` on `ZEEK_PLUGIN_PATH` (see README).

## 1.0.0

`nfs_version.log` is now an inventory of NFS servers, and the analyzer recovers
when it loses its place in a connection.

Breaking changes to `nfs_version.log`:

- Only the NFS program gets a row. MOUNT, NFSACL and other RPC programs no
  longer appear as `prog<N>v<V>` rows, and the `prog` column is gone.
- New columns: `confirmed`, `auth`, `rpc_programs`, `server_impl`,
  `server_owner`, `server_scope`, `pnfs_role`, `client_impl`, `client_owner`.
- Rows are written about 10 seconds after a connection's first call
  (`NFSVersion::report_delay`), and a server can have several rows per day when
  its details differ.

Added:

- `confirmed = T` rows are backed by a successful server reply. `confirmed = F`
  rows record client calls for which no reply was seen, for example with
  one-way capture. Calls the server refused, and calls for NFS versions that do
  not exist, give no row.
- Security flavor per version, including RPCSEC_GSS none, integrity and privacy.
- Server and client identity from NFSv4.1 EXCHANGE_ID and NFSv4.0 SETCLIENTID,
  and the pNFS role.
- RPCSEC_GSS integrity (krb5i) traffic is parsed; privacy (krb5p) is recognised
  and skipped.
- The analyzer resynchronizes after lost packets, records that are not RPC
  messages, and connections picked up mid-stream. Detection of the
  CVE-2026-99362 request shape still works when other data precedes it.
- 2049/tcp is registered as a likely server port, so Zeek assigns the right
  direction to connections picked up mid-stream.

Fixed:

- The tests no longer need Zeek's source tree, so `zkg install` can run them on
  a binary install or in a container.

Verification: field layouts were checked against RFC 8881, 7530, 5531, 2203 and
9289, and the test traces against Wireshark's dissector. Not yet run against
real NFSv4.1 or Kerberos traffic. 9 btests pass on Zeek 9.0.0.
