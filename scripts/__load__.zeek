# Loading this package loads the Spicy analyzer too. Zeek cannot @load an .hlto by a
# relative path, so ./build.sh writes analyzer-path.zeek with the absolute path of the
# analyzer it built. If that file is missing, Zeek stops at startup: run ./build.sh
# (zkg does this through build_command). Keep this a generated file: a path written
# here by hand is specific to one machine.
@load ./analyzer-path.zeek
@load ./main.zeek

# Site configuration, picked up without a second @load: if scripts/site/site.cfg exists, the site
# add-on is loaded and registers it (Zeek Config framework). The package ships only
# site/site.cfg.example, so a fresh install runs with the defaults. Setting NFS2ROOT_NO_SITE in the
# environment skips this (the tests use it, so that they give the same results with and without a
# site file).
@if ( getenv("NFS2ROOT_NO_SITE") == "" && file_size(fmt("%s/site/site.cfg", @DIR)) >= 0 )
@load ./site
@endif
