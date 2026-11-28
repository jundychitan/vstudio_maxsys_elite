Maxsys Elite runtime directory configuration
===========================================

Install the appropriate *.cfg.example as /etc/maxsys_elite.cfg on the device.
Alternatively, set MAXSYS_ELITE_CONFIG to an absolute config filename.

The libconfig setting working_directory must be an absolute directory:
  CP2B:          working_directory = "/projects";
  Orange Pi:     working_directory = "/home/admin/projects";

The configured directory must already exist and be accessible. Relative -o
directories are resolved from it; output subdirectories are created as needed.
Absolute -o paths are unchanged. With no -o, files go into the working directory.

If the optional default config is absent, the program keeps the caller's
current directory. An invalid config, missing explicitly selected config, or
inaccessible working directory fails before serial access. -h and -T work
without any device config. Actual maxsys_elite.cfg files are ignored by Git.

Build requirements: Visual Studio 2026 C++ tools, VisualGDB, and a Linux build
host with GCC, GNU Make and libconfig development files. Deployed devices need
a compatible CPU/ABI, dynamic loader and runtime libraries including libconfig.
Changing directory settings alone does not establish binary compatibility.

After building, run offline protocol/config/report/CSV tests on Linux:
  make -f tests/tests.mak CONFIG=Debug
  make -f tests/tests.mak CONFIG=Release

Tests do not open serial devices or perform live MAXCOM probe operations.
