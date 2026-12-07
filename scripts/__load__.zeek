# The Spicy analyzer (nfs4det.hlto) is not loaded from here: Zeek loads it from its plugin path
# at startup (zkg installs it there through plugin_dir). main.zeek refers to the analyzer's tag,
# so if the analyzer is missing, Zeek stops at startup instead of running without it.
@load ./main.zeek
