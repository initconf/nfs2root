# The Spicy analyzer (nfs4det.hlto) is not loaded from here: Zeek loads it from its plugin path
# at startup (zkg installs it there through plugin_dir). main.zeek refers to the analyzer's tag,
# so if the analyzer is missing, Zeek stops at startup instead of running without it.
@load ./main.zeek

# Site configuration, picked up without a second @load: if scripts/site/site.cfg exists, the site
# add-on is loaded and registers it (Zeek Config framework). The package ships only
# site/site.cfg.example, so a fresh install runs with the defaults. Setting NFS2ROOT_NO_SITE in the
# environment skips this (the tests use it, so that they give the same results with and without a
# site file).
@if ( getenv("NFS2ROOT_NO_SITE") == "" && file_size(fmt("%s/site/site.cfg", @DIR)) >= 0 )
@load ./site
@endif
