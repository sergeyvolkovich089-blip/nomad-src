#pragma once
#define _SC_NPROCESSORS_ONLN 1
extern "C" long __nomad_cxx_sysconf(int);
#define sysconf __nomad_cxx_sysconf
