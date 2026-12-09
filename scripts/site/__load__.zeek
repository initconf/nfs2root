##! nfs2root: site add-on. Loaded by the package's __load__.zeek when site.cfg exists next to this
##! file; nothing else has to be loaded. It registers site.cfg with Zeek's Config framework. The file
##! sets the package's options: NFS4Det::small_cached_threshold, NFS4Det::tag_threshold,
##! NFSVersion::dedup_interval and NFSVersion::report_delay.
##!
##! site.cfg.example is the template: copy it to site.cfg and fill it in. git ignores *.cfg, so a
##! site file is not committed by accident. A line that is added or changed takes effect without a
##! restart; a line that is removed does not. Never set the same option in two config files: the
##! Config framework does not order files.
##!
##! To use a config file kept somewhere else, this add-on is not needed: register the file in
##! local.zeek with
##!
##!     redef Config::config_files += { "/path/to/nfs2root.cfg" };

@load base/frameworks/config

@if ( file_size(fmt("%s/site.cfg", @DIR)) >= 0 )
redef Config::config_files += { fmt("%s/site.cfg", @DIR) };
@endif
