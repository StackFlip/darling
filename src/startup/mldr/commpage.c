#include "commpage.h"
#include <stdint.h>
#include <sys/mman.h>
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#include <stdio.h>
#include <errno.h>
#include <tgmath.h>
#include <string.h>
#include <stdlib.h>
#if defined(__i386__) || defined(__x86_64__)
#include <cpuid.h>
#endif
#include <unistd.h>
#include <sys/sysinfo.h>
#if defined(__aarch64__)
#include <sys/auxv.h>
#include <asm/hwcap.h>
#endif

// Include commpage definitions
#define PRIVATE
#if defined(__aarch64__)
#include <arm/cpu_capabilities.h>
#else
#include <i386/cpu_capabilities.h>
#endif

static const char* SIGNATURE32 = "commpage 32-bit";
static const char* SIGNATURE64 = "commpage 64-bit";

static uint64_t get_cpu_caps(void);

static unsigned get_cache_line_size(void)
{
#if defined(__i386__) || defined(__x86_64__)
	uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
	__cpuid(1, eax, ebx, ecx, edx);
	if (edx & (1u << 19)) {
		unsigned cl = ((ebx >> 8) & 0xffu) * 8u;
		if (cl >= 32u)
			return cl;
	}
#endif
	long sc = sysconf(_SC_LEVEL1_DCACHE_LINESIZE);
	if (sc > 0)
		return (unsigned)sc;
	return 0;
}

#define CGET(p) (commpage + ((p)-_COMM_PAGE_START_ADDRESS))

void commpage_setup(bool _64bit)
{
	uint8_t* commpage;
	uint64_t* cpu_caps64;
	uint32_t* cpu_caps;
	uint16_t* version;
	char* signature;
	uint64_t my_caps;
	uint8_t *ncpus, *nactivecpus;
	uint8_t *physcpus, *logcpus;
	uint8_t *user_page_shift, *kernel_page_shift;
	struct sysinfo si;

	uintptr_t target_addr = _64bit ? (uintptr_t)_COMM_PAGE64_BASE_ADDRESS : (uintptr_t)_COMM_PAGE32_BASE_ADDRESS;
	size_t area_len = _64bit ? (size_t)_COMM_PAGE64_AREA_LENGTH : (size_t)_COMM_PAGE32_AREA_LENGTH;
	commpage = (uint8_t*) mmap((void*)target_addr, area_len,
			PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE, -1, 0);
	if (commpage == MAP_FAILED && errno == EOPNOTSUPP) {
		commpage = (uint8_t*) mmap((void*)target_addr, area_len,
				PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
	}
	if (commpage != MAP_FAILED && (uintptr_t)commpage != target_addr) {
		munmap(commpage, area_len);
		errno = EEXIST;
		commpage = MAP_FAILED;
	}
	if (commpage == MAP_FAILED)
	{
		fprintf(stderr, "Cannot mmap commpage at 0x%lx: %s\n",
				(unsigned long)target_addr, strerror(errno));
		exit(1);
	}

	signature = (char*)CGET(_COMM_PAGE_SIGNATURE);
	version = (uint16_t*)CGET(_COMM_PAGE_VERSION);
	cpu_caps64 = (uint64_t*)CGET(_COMM_PAGE_CPU_CAPABILITIES64);
   	cpu_caps = (uint32_t*)CGET(_COMM_PAGE_CPU_CAPABILITIES);

	strcpy(signature, _64bit ? SIGNATURE64 : SIGNATURE32);
	*version = _COMM_PAGE_THIS_VERSION;

	ncpus = (uint8_t*)CGET(_COMM_PAGE_NCPUS);
	long conf_cpus = sysconf(_SC_NPROCESSORS_CONF);
	if (conf_cpus < 1)
		conf_cpus = 1;
	if (conf_cpus > 255)
		conf_cpus = 255;
	*ncpus = (uint8_t)conf_cpus;

	nactivecpus = (uint8_t*)CGET(_COMM_PAGE_ACTIVE_CPUS);
	long onln_cpus = sysconf(_SC_NPROCESSORS_ONLN);
	if (onln_cpus < 1)
		onln_cpus = conf_cpus;
	if (onln_cpus > 255)
		onln_cpus = 255;
	*nactivecpus = (uint8_t)onln_cpus;

	// Better imprecise information than no information
	physcpus = (uint8_t*)CGET(_COMM_PAGE_PHYSICAL_CPUS);
	logcpus = (uint8_t*)CGET(_COMM_PAGE_LOGICAL_CPUS);
	*physcpus = *logcpus = *ncpus;

	// I'm not sure if Linux has separate page sizes for kernel and user space.
	// Apple's code uses left shift logical (1 << user_page_shift) to get the page size value.
	// Since it's very unlikely that the page size won't be a power of 2, we can use __builtin_ctzl()
	// as a substitute for log2().
	user_page_shift = (uint8_t*)CGET(_64bit ? _COMM_PAGE_USER_PAGE_SHIFT_64 : _COMM_PAGE_USER_PAGE_SHIFT_32);
	kernel_page_shift = (uint8_t*)CGET(_COMM_PAGE_KERNEL_PAGE_SHIFT);
	*kernel_page_shift = *user_page_shift = (uint8_t)__builtin_ctzl(sysconf(_SC_PAGESIZE));

	my_caps = get_cpu_caps();
	if (*ncpus == 1)
		my_caps |= kUP;

	unsigned cl = get_cache_line_size();
	if (cl == 128u)
		my_caps |= kCache128;
	else if (cl == 64u)
		my_caps |= kCache64;
	else if (cl == 32u)
		my_caps |= kCache32;
	my_caps |= ((uint64_t)*ncpus << kNumCPUsShift) & kNumCPUs;

	*cpu_caps = (uint32_t) my_caps;
	*cpu_caps64 = my_caps;
	if (cl > 0) {
		uint16_t* cache_linesize = (uint16_t*)CGET(_COMM_PAGE_CACHE_LINESIZE);
		*cache_linesize = (uint16_t)cl;
	}

	if (sysinfo(&si) == 0)
	{
		uint64_t* memsize = (uint64_t*)CGET(_COMM_PAGE_MEMORY_SIZE);
		*memsize = si.totalram * si.mem_unit;
	}

	// The commpage is only written here; guest code only reads it.
	if (mprotect(commpage, area_len, PROT_READ) != 0)
	{
		fprintf(stderr, "Cannot protect commpage: %s\n", strerror(errno));
		exit(1);
	}
}

uint64_t get_cpu_caps(void)
{
	uint64_t caps = 0;

#if defined(__aarch64__)
	unsigned long hwcap = getauxval(AT_HWCAP);

	// NEON/Advanced SIMD is always present on ARM64
	caps |= kHasNeon;
	caps |= kHasVfp;
	caps |= kHasFMA;

	if (hwcap & HWCAP_FP)
		caps |= kHasVfp;
	if (hwcap & HWCAP_FPHP)
		caps |= kHasNeonFP16;
	if (hwcap & HWCAP_ASIMDHP)
		caps |= kHasNeonHPFP;
	if (hwcap & HWCAP_ATOMICS)
		caps |= kHasARMv81Atomics;
	if (hwcap & HWCAP_CRC32)
		caps |= kHasARMv8Crc32;
	if (hwcap & HWCAP_AES)
		caps |= kHasARMv8Crypto;
	if (hwcap & HWCAP_SHA2)
		caps |= kHasARMv8Crypto;
#ifdef HWCAP_SHA512
	if (hwcap & HWCAP_SHA512)
		caps |= kHasARMv82SHA512;
#endif
#ifdef HWCAP_SHA3
	if (hwcap & HWCAP_SHA3)
		caps |= kHasARMv82SHA3;
#endif
	if (hwcap & HWCAP_EVTSTRM)
		caps |= kHasEvent;

#else /* x86 */
	{
		union cpu_flags1 eax;
		union cpu_flags3 ecx;
		union cpu_flags2 edx;
		uint32_t ebx = 0;

		eax.reg = ecx.reg = edx.reg = 0;
		__cpuid(1, eax.reg, ebx, ecx.reg, edx.reg);

		if (edx.mmx)
			caps |= kHasMMX;
		if (edx.sse)
			caps |= kHasSSE;
		if (edx.sse2)
			caps |= kHasSSE2;
		if (ecx.sse3)
			caps |= kHasSSE3;
		if (ecx.ssse3)
			caps |= kHasSupplementalSSE3;
		if (ecx.sse41)
			caps |= kHasSSE4_1;
		if (ecx.sse42)
			caps |= kHasSSE4_2;
		if (ecx.aes)
			caps |= kHasAES;
		if (ecx.rdrnd)
			caps |= kHasRDRAND;
		if (ecx.osxsave) {
			if (ecx.avx)
				caps |= kHasAVX1_0;
			if (ecx.fma)
				caps |= kHasFMA;
			if (ecx.f16c)
				caps |= kHasF16C;
		}
	}
	{
		uint32_t ext_max = 0, ext_ebx = 0, ext_ecx = 0, ext_edx = 0;
		__cpuid(0x80000000u, ext_max, ext_ebx, ext_ecx, ext_edx);
		if (ext_max >= 0x80000001u) {
			uint32_t ext_eax = 0;
			__cpuid(0x80000001u, ext_eax, ext_ebx, ext_ecx, ext_edx);
			if (ext_edx & (1u << 29))
				caps |= k64Bit;
		}
	}
	{
		uint32_t max_leaf = 0, leaf0_b = 0, leaf0_c = 0, leaf0_d = 0;
		__cpuid(0u, max_leaf, leaf0_b, leaf0_c, leaf0_d);
		if (max_leaf >= 7u) {
			union cpu_flags4 ebx;
			union cpu_flags5 ecx;
			uint32_t edx = 0, eax = 0;

			ebx.reg = 0;
			ecx.reg = 0;
			__cpuid_count(7u, 0u, eax, ebx.reg, ecx.reg, edx);

			if (ebx.erms)
				caps |= kHasENFSTRG;
			if (ebx.avx2 && (caps & kHasAVX1_0))
				caps |= kHasAVX2_0;
			if (ebx.bmi1)
				caps |= kHasBMI1;
			if (ebx.bmi2)
				caps |= kHasBMI2;
			if (ebx.rtm)
				caps |= kHasRTM;
			if (ebx.hle)
				caps |= kHasHLE;
			if (ebx.rdseed)
				caps |= kHasRDSEED;
			if (ebx.adx)
				caps |= kHasADX;
			if (ebx.mpx)
				caps |= kHasMPX;
			if (ebx.sgx)
				caps |= kHasSGX;
		}
	}
#endif /* __aarch64__ */

	return caps;
}

unsigned long commpage_address(bool _64bit)
{
	return _64bit ? _COMM_PAGE64_BASE_ADDRESS : _COMM_PAGE32_BASE_ADDRESS;
}

