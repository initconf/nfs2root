# Changelog

Releases are git tags. Each section below is the public release note for that
tag.

## 1.2.2

Documentation only; the scripts and the analyzer are unchanged.

- README: the Install section is rewritten as steps. With zkg; without zkg (build, copy the
  analyzer into Zeek's plugin directory, check with `zeek -NN`, load the scripts, `zeekctl check`,
  `zeekctl deploy`); on a cluster (install on the manager only, what `zeekctl deploy` copies, NFS
  mode, how to check a worker on another host); and what to expect in the logs afterwards.

## 1.2.1

Documentation only; the scripts and the analyzer are unchanged.

- README: installing on a cluster managed by ZeekControl (install on the manager, then
  `zeekctl deploy`; `SitePolicyPath` and `SitePluginPath` when zkg uses other directories), how to
  upgrade, and how to set `ZEEK_PLUGIN_PATH` under ZeekControl for an install without zkg.
- README: `NFS4Det::ports` is described under Tuning. It is read once at startup and cannot be
  changed at runtime or from the site configuration file.
- README: states what has not been verified (a multi-host cluster install, Zeek older than 9.0.0).

## 1.2.0

The analyzer's ports can be changed.

- New `NFS4Det::ports` (default `{ 2049/tcp }`). The script attaches the analyzer to these ports
  and marks them as likely server ports; the port is no longer fixed in the analyzer's `.evt`
  file. For NFS servers on another port: `redef NFS4Det::ports += { 12049/tcp };`
- Nothing changes for an install that uses the default port.
- The scripts and the analyzer must be from the same release: an older script with the 1.2.0
  `.hlto` attaches the analyzer to no port. zkg always installs them together.
- New test `ports`.

## 1.1.1

The analyzer is loaded from Zeek's plugin path. Contributed by Seth Grover (@mmguero).

- `build.sh` no longer generates `scripts/analyzer-path.zeek`. That file loaded the `.hlto` by the
  absolute path of the directory it was built in, and Zeek stopped at startup whenever that
  directory was moved or cleaned up after install (container images, staged installs, zkg
  bundles).
- With zkg nothing changes for the user: `plugin_dir` copies the analyzer into Zeek's plugin
  directory, and Zeek loads it from there.
- Installing without zkg now means putting `build/` on `ZEEK_PLUGIN_PATH`, or copying
  `build/nfs4det.hlto` into a directory already on the plugin path (see README).
- A missing analyzer still stops Zeek at startup: `main.zeek` refers to
  `Analyzer::ANALYZER_NFS4DET`. New test `no-analyzer` checks this, and `autoload` now tests the
  zkg install layout.

## 1.1.0

Site configuration without a second `@load`.

- New `scripts/site/site.cfg.example`. Saved as `scripts/site/site.cfg`, it is read through Zeek's
  Config framework whenever the package is loaded; the package's `__load__.zeek` checks for the
  file. It sets the thresholds and the `nfs_version.log` intervals, and a line that is added or
  changed takes effect without a restart.
- Without the file nothing changes.
- `NFS2ROOT_NO_SITE` in Zeek's environment switches this off; the tests set it so that they give
  the same results with and without a site file.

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
