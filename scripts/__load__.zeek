# Loading this package loads the Spicy analyzer too. Zeek cannot @load an .hlto by a
# relative path, so ./build.sh writes analyzer-path.zeek with the absolute path of the
# analyzer it built. If that file is missing, Zeek stops at startup: run ./build.sh
# (zkg does this through build_command). Keep this a generated file: a path written
# here by hand is specific to one machine.
@load ./analyzer-path.zeek
@load ./main.zeek
