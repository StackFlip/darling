/*
 * Copyright (C) 2026 Lubos Dolezel
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * FEAT_FP16 vector, pairwise, by-element and integer conversion instructions
 * against an oracle that computes in binary64 and rounds to binary16 once in
 * integer arithmetic (Arm ARM, FPRound and FPToFixed), and FEAT_RDM against
 * the formula in the Arm ARM in 128-bit integers, with the cumulative
 * saturation flag. FEAT_FRINTTS and FEAT_JSCVT against the C library, the
 * former with the invalid and inexact flags.
 */

#include "emu_arm64_backend.h"

#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { CODE = 0x1000, ROUNDS = 1500 };
enum rounding { NEAREST_EVEN, UP, DOWN, ZERO, NEAREST_AWAY };
enum operation {
	ADD, SUB, MUL, DIV, SQRT, MAX, MIN, MAXNM, MINNM, ABD, MULX,
	CMP_GE, CMP_GT, CMP_ABS_GE, CMP_ABS_GT, CMP_LE_ZERO, CMP_LT_ZERO,
	FROM_SIGNED, FROM_UNSIGNED, TO_SIGNED, TO_UNSIGNED,
};
enum shape { LANES, PAIRS, ACROSS, BY_ELEMENT, FROM_X, FROM_W };

struct test {
	uint32_t instruction;
	const char* name;
	enum shape shape;
	enum operation operation;
	unsigned int lanes;
	unsigned int parameter; /* fraction bits, or the element index */
	enum rounding rounding; /* of a conversion to an integer */
};

static const struct test tests[] = {
	{0x4e421420, "fadd v0.8h, v1.8h, v2.8h", LANES, ADD, 8, 0, 0},
	{0x4ec21420, "fsub v0.8h, v1.8h, v2.8h", LANES, SUB, 8, 0, 0},
	{0x6e421c20, "fmul v0.8h, v1.8h, v2.8h", LANES, MUL, 8, 0, 0},
	{0x6e423c20, "fdiv v0.8h, v1.8h, v2.8h", LANES, DIV, 8, 0, 0},
	{0x6ef9f820, "fsqrt v0.8h, v1.8h", LANES, SQRT, 8, 0, 0},
	{0x4e423420, "fmax v0.8h, v1.8h, v2.8h", LANES, MAX, 8, 0, 0},
	{0x4ec23420, "fmin v0.8h, v1.8h, v2.8h", LANES, MIN, 8, 0, 0},
	{0x4e420420, "fmaxnm v0.8h, v1.8h, v2.8h", LANES, MAXNM, 8, 0, 0},
	{0x4ec20420, "fminnm v0.8h, v1.8h, v2.8h", LANES, MINNM, 8, 0, 0},
	{0x6ec21420, "fabd v0.8h, v1.8h, v2.8h", LANES, ABD, 8, 0, 0},
	{0x4e421c20, "fmulx v0.8h, v1.8h, v2.8h", LANES, MULX, 8, 0, 0},
	{0x6e421420, "faddp v0.8h, v1.8h, v2.8h", PAIRS, ADD, 8, 0, 0},
	{0x6e423420, "fmaxp v0.8h, v1.8h, v2.8h", PAIRS, MAX, 8, 0, 0},
	{0x6e422420, "fcmge v0.8h, v1.8h, v2.8h", LANES, CMP_GE, 8, 0, 0},
	{0x6ec22420, "fcmgt v0.8h, v1.8h, v2.8h", LANES, CMP_GT, 8, 0, 0},
	{0x6e422c20, "facge v0.8h, v1.8h, v2.8h", LANES, CMP_ABS_GE, 8, 0, 0},
	{0x6ec22c20, "facgt v0.8h, v1.8h, v2.8h", LANES, CMP_ABS_GT, 8, 0, 0},
	{0x6ef8d820, "fcmle v0.8h, v1.8h, #0.0", LANES, CMP_LE_ZERO, 8, 0, 0},
	{0x4ef8e820, "fcmlt v0.8h, v1.8h, #0.0", LANES, CMP_LT_ZERO, 8, 0, 0},
	{0x4e79d820, "scvtf v0.8h, v1.8h", LANES, FROM_SIGNED, 8, 0, 0},
	{0x6f19e420, "ucvtf v0.8h, v1.8h, #7", LANES, FROM_UNSIGNED, 8, 7, 0},
	{0x4e79a820, "fcvtns v0.8h, v1.8h", LANES, TO_SIGNED, 8, 0, NEAREST_EVEN},
	{0x4e79c820, "fcvtas v0.8h, v1.8h", LANES, TO_SIGNED, 8, 0, NEAREST_AWAY},
	{0x6f1dfc20, "fcvtzu v0.8h, v1.8h, #3", LANES, TO_UNSIGNED, 8, 3, ZERO},
	{0x4f329820, "fmul v0.8h, v1.8h, v2.h[7]", BY_ELEMENT, MUL, 8, 7, 0},
	{0x0e421420, "fadd v0.4h, v1.4h, v2.4h", LANES, ADD, 4, 0, 0},
	{0x2e421420, "faddp v0.4h, v1.4h, v2.4h", PAIRS, ADD, 4, 0, 0},
	{0x4e30f820, "fmaxv h0, v1.8h", ACROSS, MAX, 8, 0, 0},
	{0x0eb0c820, "fminnmv h0, v1.4h", ACROSS, MINNM, 4, 0, 0},
	{0x5e30d820, "faddp h0, v1.2h", ACROSS, ADD, 2, 0, 0},
	{0x7ec21420, "fabd h0, h1, h2", LANES, ABD, 1, 0, 0},
	{0x5f129820, "fmul h0, h1, v2.h[5]", BY_ELEMENT, MUL, 1, 5, 0},
	{0x7ec22420, "fcmgt h0, h1, h2", LANES, CMP_GT, 1, 0, 0},
	{0x5ef8e820, "fcmlt h0, h1, #0.0", LANES, CMP_LT_ZERO, 1, 0, 0},
	{0x5e79d820, "scvtf h0, h1", LANES, FROM_SIGNED, 1, 0, 0},
	{0x5e79b820, "fcvtms h0, h1", LANES, TO_SIGNED, 1, 0, DOWN},
	{0x7f10e420, "ucvtf h0, h1, #16", LANES, FROM_UNSIGNED, 1, 16, 0},
	{0x9ee20000, "scvtf h0, x0", FROM_X, FROM_SIGNED, 1, 0, 0},
	{0x9ee30000, "ucvtf h0, x0", FROM_X, FROM_UNSIGNED, 1, 0, 0},
	{0x9ec20000, "scvtf h0, x0, #64", FROM_X, FROM_SIGNED, 1, 64, 0},
	{0x9ec34000, "ucvtf h0, x0, #48", FROM_X, FROM_UNSIGNED, 1, 48, 0},
	{0x1ee20000, "scvtf h0, w0", FROM_W, FROM_SIGNED, 1, 0, 0},
	{0x1ec38000, "ucvtf h0, w0, #32", FROM_W, FROM_UNSIGNED, 1, 32, 0},
};

struct code { uint32_t words[2]; };

static bool read_code(void* context, uint64_t address, void* data, size_t size, bool execute)
{
	const struct code* code = context;
	(void)execute;
	if (address < CODE || size > sizeof(*code) || address - CODE > sizeof(*code) - size)
		return false;
	memcpy(data, (const char*)code + (address - CODE), size);
	return true;
}

static bool write_none(void* context, uint64_t address, const void* data, size_t size)
{
	(void)context, (void)address, (void)data, (void)size;
	return false;
}

static enum darling_emu_arm64_exchange exchange_none(void* context, uint64_t address,
	void* expected, const void* replacement, size_t size)
{
	(void)context, (void)address, (void)expected, (void)replacement, (void)size;
	return DARLING_EMU_ARM64_EXCHANGE_FAULT;
}

static bool is_nan(uint16_t half)
{
	return (half & 0x7fff) > 0x7c00;
}

static double from_half(uint16_t half)
{
	const unsigned int exponent = half >> 10 & 31, fraction = half & 0x3ff;
	double value;
	if (exponent == 31)
		value = fraction ? NAN : INFINITY;
	else if (exponent == 0)
		value = ldexp(fraction, -24);
	else
		value = ldexp(fraction + 1024, (int)exponent - 25);
	return half & 0x8000 ? -value : value;
}

/* Rounds magnitude * 2^exponent, plus something smaller when sticky, to an integer. */
static uint64_t round_integer(uint64_t magnitude, int exponent, bool sticky, bool negative, enum rounding rounding)
{
	uint64_t whole, rest = 0, middle = 1;
	if (exponent >= 0)
		return exponent < 12 ? magnitude << exponent : UINT64_MAX;
	if (exponent <= -64) {
		whole = 0;
		rest = magnitude != 0;
		middle = 2;
	} else {
		whole = magnitude >> -exponent;
		rest = magnitude & ((UINT64_C(1) << -exponent) - 1);
		middle = UINT64_C(1) << (-exponent - 1);
	}
	const bool inexact = rest || sticky;
	const bool above = rest > middle || (rest == middle && sticky);
	const bool tie = rest == middle && !sticky;
	switch (rounding) {
	case NEAREST_EVEN: return whole + (above || (tie && (whole & 1)));
	case NEAREST_AWAY: return whole + (above || tie);
	case UP: return whole + (inexact && !negative);
	case DOWN: return whole + (inexact && negative);
	case ZERO: return whole;
	}
	return whole;
}

/* The binary16 value of magnitude * 2^exponent (plus sticky), rounded once. */
static uint16_t half_from_parts(uint64_t magnitude, int exponent, bool sticky, bool negative, enum rounding rounding)
{
	const uint16_t sign = negative ? 0x8000 : 0;
	if (magnitude == 0)
		return sign;
	const int top = 63 - __builtin_clzll(magnitude) + exponent;
	int unit = top - 10;
	if (unit < -24)
		unit = -24;
	uint64_t fraction = round_integer(magnitude, exponent - unit, sticky, negative, rounding);
	if (fraction == 2048) {
		fraction = 1024;
		++unit;
	}
	if (fraction >= 1024 && unit > 5) {
		const bool infinite = rounding == NEAREST_EVEN || rounding == (negative ? DOWN : UP);
		return sign | (infinite ? 0x7c00 : 0x7bff);
	}
	return sign | (uint16_t)(fraction < 1024 ? fraction : ((uint64_t)(unit + 25) << 10) + fraction - 1024);
}

static uint16_t to_half(double value, enum rounding rounding)
{
	if (isnan(value))
		return 0x7e00;
	const bool negative = signbit(value);
	if (isinf(value))
		return negative ? 0xfc00 : 0x7c00;
	int exponent;
	const double fraction = frexp(fabs(value), &exponent);
	return half_from_parts((uint64_t)ldexp(fraction, 53), exponent - 53, false, negative, rounding);
}

static uint16_t to_integer(uint16_t half, const struct test* test)
{
	if (is_nan(half))
		return 0;
	const bool negative = half & 0x8000, to_signed = test->operation == TO_SIGNED;
	const uint64_t limit = to_signed ? (negative ? 32768 : 32767) : (negative ? 0 : 65535);
	uint64_t magnitude = UINT64_MAX;
	if ((half & 0x7fff) != 0x7c00) {
		const uint64_t units = (uint64_t)ldexp(fabs(from_half(half)), 24);
		magnitude = round_integer(units, (int)test->parameter - 24, false, negative, test->rounding);
	}
	if (magnitude > limit)
		magnitude = limit;
	return (uint16_t)(negative ? 0 - magnitude : magnitude);
}

static uint16_t from_integer(uint64_t value, bool negative, unsigned int fraction_bits, enum rounding rounding)
{
	return half_from_parts(negative ? 0 - value : value, -(int)fraction_bits, false, negative, rounding);
}

static uint16_t extreme(uint16_t a, uint16_t b, bool maximum)
{
	const double x = from_half(a), y = from_half(b);
	if (is_nan(a) || is_nan(b))
		return 0x7e00;
	if (x == y) /* only the signs of zeros can differ */
		return maximum ? a & b : a | b;
	return (x > y) == maximum ? a : b;
}

static uint16_t compute(const struct test* test, uint16_t a, uint16_t b, enum rounding rounding)
{
	const double x = from_half(a), y = from_half(b);
	switch (test->operation) {
	case ADD: case SUB: case ABD: {
		const double other = test->operation == ADD ? y : -y;
		double sum = x + other;
		if (sum == 0 && !(x == 0 && other == 0 && signbit(x) == signbit(other)))
			sum = rounding == DOWN ? -0.0 : 0.0;
		return to_half(sum, rounding) & (test->operation == ABD ? 0x7fff : 0xffff);
	}
	case MULX:
		if ((x == 0 && isinf(y)) || (isinf(x) && y == 0))
			return signbit(x) != signbit(y) ? 0xc000 : 0x4000;
		return to_half(x * y, rounding);
	case MUL: return to_half(x * y, rounding);
	case DIV: return to_half(x / y, rounding);
	case SQRT: return to_half(sqrt(x), rounding);
	case MAX: case MIN: return extreme(a, b, test->operation == MAX);
	case MAXNM: case MINNM:
		if (is_nan(a) != is_nan(b))
			return is_nan(a) ? b : a;
		return extreme(a, b, test->operation == MAXNM);
	case CMP_GE: return x >= y ? 0xffff : 0;
	case CMP_GT: return x > y ? 0xffff : 0;
	case CMP_ABS_GE: return fabs(x) >= fabs(y) ? 0xffff : 0;
	case CMP_ABS_GT: return fabs(x) > fabs(y) ? 0xffff : 0;
	case CMP_LE_ZERO: return x <= 0 ? 0xffff : 0;
	case CMP_LT_ZERO: return x < 0 ? 0xffff : 0;
	case FROM_SIGNED: return from_integer((uint64_t)(int64_t)(int16_t)a, a & 0x8000, test->parameter, rounding);
	case FROM_UNSIGNED: return from_integer(a, false, test->parameter, rounding);
	case TO_SIGNED: case TO_UNSIGNED: return to_integer(a, test);
	}
	abort();
}

static void expect(const struct test* test, uint64_t x0, const uint16_t n[8], const uint16_t m[8],
	enum rounding rounding, uint16_t result[8])
{
	memset(result, 0, 8 * sizeof(result[0]));
	switch (test->shape) {
	case LANES:
		for (unsigned int i = 0; i < test->lanes; ++i)
			result[i] = compute(test, n[i], m[i], rounding);
		return;
	case BY_ELEMENT:
		for (unsigned int i = 0; i < test->lanes; ++i)
			result[i] = compute(test, n[i], m[test->parameter], rounding);
		return;
	case PAIRS:
		for (unsigned int i = 0; i < test->lanes / 2; ++i) {
			result[i] = compute(test, n[2 * i], n[2 * i + 1], rounding);
			result[test->lanes / 2 + i] = compute(test, m[2 * i], m[2 * i + 1], rounding);
		}
		return;
	case ACROSS: {
		uint16_t values[8];
		memcpy(values, n, sizeof(values));
		for (unsigned int count = test->lanes; count > 1; count /= 2)
			for (unsigned int i = 0; i < count / 2; ++i)
				values[i] = compute(test, values[2 * i], values[2 * i + 1], rounding);
		result[0] = values[0];
		return;
	}
	case FROM_X: case FROM_W: {
		uint64_t value = x0;
		if (test->shape == FROM_W)
			value = test->operation == FROM_SIGNED ? (uint64_t)(int64_t)(int32_t)x0 : (uint32_t)x0;
		const bool negative = test->operation == FROM_SIGNED && (int64_t)value < 0;
		result[0] = from_integer(value, negative, test->parameter, rounding);
		return;
	}
	}
}

static uint64_t next_random(void)
{
	static uint64_t state = UINT64_C(0x9e3779b97f4a7c15);
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return state;
}

/* Signalling NaNs become quiet: the *NM operations are documented to differ for them. */
static uint16_t random_half(void)
{
	static const uint16_t special[] = {
		0x0000, 0x8000, 0x7c00, 0xfc00, 0x7e00, 0x0001, 0x8001, 0x03ff, 0x0400, 0x7bff, 0xfbff, 0x3c00, 0x3c01, 0xbc00, 0x3bff,
	};
	const uint64_t random = next_random();
	uint16_t half = random % 4 == 0 ? special[(random >> 8) % (sizeof(special) / sizeof(special[0]))] : (uint16_t)(random >> 16);
	return is_nan(half) ? half | 0x200 : half;
}

/* Integers of every width, many of them next to a rounding boundary. */
static uint64_t random_integer(void)
{
	const uint64_t random = next_random();
	uint64_t value = next_random() >> (random & 63);
	if (random & 64)
		value = (UINT64_C(0x801) << (random >> 8) % 53) + (random >> 16) % 3 - 1;
	return random & 128 ? 0 - value : value;
}

static bool same(const struct test* test, uint16_t actual, uint16_t expected)
{
	const bool is_float = test->operation <= MULX;
	return actual == expected || (is_float && is_nan(actual) && is_nan(expected));
}

static bool run(struct darling_emu_arm64* cpu, const struct test* test, enum rounding rounding)
{
	uint16_t n[8], m[8], expected[8], actual[8];
	for (unsigned int i = 0; i < 8; ++i) {
		n[i] = random_half();
		m[i] = random_half();
	}
	struct darling_emu_arm64_state state = {.pc = CODE, .x = {random_integer()}, .fpcr = (uint32_t)rounding << 22};
	memset(state.v[0], 0xa5, sizeof(state.v[0]));
	memcpy(state.v[1], n, sizeof(n));
	memcpy(state.v[2], m, sizeof(m));
	const uint64_t x0 = state.x[0];
	expect(test, x0, n, m, rounding, expected);
	const struct darling_emu_arm64_exit stop = darling_emu_arm64_run(cpu, &state);
	if (stop.reason != DARLING_EMU_ARM64_SVC) {
		fprintf(stderr, "%s: stopped with reason %d\n", test->name, (int)stop.reason);
		return false;
	}
	memcpy(actual, state.v[0], sizeof(actual));
	for (unsigned int i = 0; i < 8; ++i) {
		if (!same(test, actual[i], expected[i])) {
			fprintf(stderr, "%s, rounding %d, element %u: %04x, expected %04x (n %04x, m %04x, x0 %#llx)\n",
				test->name, (int)rounding, i, actual[i], expected[i], n[i], m[i], (unsigned long long)x0);
			return false;
		}
	}
	return true;
}

struct rdm_test {
	uint32_t instruction;
	const char* name;
	unsigned int width; /* bits of an element */
	unsigned int lanes;
	int element; /* of v2, or -1 for lane by lane */
	bool subtract;
};

static const struct rdm_test rdm_tests[] = {
	{0x6e428420, "sqrdmlah v0.8h, v1.8h, v2.8h", 16, 8, -1, false},
	{0x6e428c20, "sqrdmlsh v0.8h, v1.8h, v2.8h", 16, 8, -1, true},
	{0x6e828420, "sqrdmlah v0.4s, v1.4s, v2.4s", 32, 4, -1, false},
	{0x6e828c20, "sqrdmlsh v0.4s, v1.4s, v2.4s", 32, 4, -1, true},
	{0x2e428420, "sqrdmlah v0.4h, v1.4h, v2.4h", 16, 4, -1, false},
	{0x2e828c20, "sqrdmlsh v0.2s, v1.2s, v2.2s", 32, 2, -1, true},
	{0x6f72d820, "sqrdmlah v0.8h, v1.8h, v2.h[7]", 16, 8, 7, false},
	{0x6fa2f820, "sqrdmlsh v0.4s, v1.4s, v2.s[3]", 32, 4, 3, true},
	{0x7e428420, "sqrdmlah h0, h1, h2", 16, 1, -1, false},
	{0x7e828c20, "sqrdmlsh s0, s1, s2", 32, 1, -1, true},
	{0x7f82d820, "sqrdmlah s0, s1, v2.s[2]", 32, 1, 2, false},
	{0x7f52f820, "sqrdmlsh h0, h1, v2.h[5]", 16, 1, 5, true},
};

static int64_t get_lane(const uint64_t v[2], unsigned int width, unsigned int lane)
{
	const uint64_t bits = v[lane * width / 64] >> (lane * width % 64);
	return width == 16 ? (int64_t)(int16_t)bits : (int64_t)(int32_t)bits;
}

static void set_lane(uint64_t v[2], unsigned int width, unsigned int lane, int64_t value)
{
	const uint64_t mask = (UINT64_C(1) << width) - 1;
	v[lane * width / 64] |= ((uint64_t)value & mask) << (lane * width % 64);
}

static uint64_t random_lanes(void)
{
	/* Every fourth halfword is an end of the range, where products and sums saturate. */
	uint64_t value = next_random();
	for (unsigned int i = 0; i < 4; ++i) {
		const uint64_t choice = next_random();
		if (choice % 4 == 0)
			value = (value & ~(UINT64_C(0xffff) << (16 * i))) | (uint64_t)(choice & 16 ? 0x7fff : 0x8000) << (16 * i);
	}
	return value;
}

static bool run_rdm(struct darling_emu_arm64* cpu, const struct rdm_test* test)
{
	struct darling_emu_arm64_state state = {.pc = CODE};
	for (unsigned int i = 0; i < 3; ++i) {
		state.v[i][0] = random_lanes();
		state.v[i][1] = random_lanes();
	}
	const int64_t limit = (INT64_C(1) << (test->width - 1)) - 1;
	uint64_t expected[2] = {0, 0};
	bool saturated = false;
	for (unsigned int i = 0; i < test->lanes; ++i) {
		const int64_t m = get_lane(state.v[2], test->width, test->element < 0 ? i : (unsigned int)test->element);
		const __int128 product = 2 * (__int128)get_lane(state.v[1], test->width, i) * m;
		const __int128 sum = (__int128)get_lane(state.v[0], test->width, i) * ((__int128)1 << test->width) +
			(test->subtract ? -product : product) + ((__int128)1 << (test->width - 1));
		__int128 value = sum >> test->width;
		if (value > limit || value < -limit - 1) {
			value = value > limit ? limit : -limit - 1;
			saturated = true;
		}
		set_lane(expected, test->width, i, (int64_t)value);
	}
	const struct darling_emu_arm64_exit stop = darling_emu_arm64_run(cpu, &state);
	const bool flag = state.fpsr >> 27 & 1;
	if (stop.reason == DARLING_EMU_ARM64_SVC && flag == saturated && memcmp(state.v[0], expected, sizeof(expected)) == 0)
		return true;
	fprintf(stderr, "%s: reason %d, QC %d, expected %d; %016llx%016llx, expected %016llx%016llx\n", test->name,
		(int)stop.reason, flag, saturated, (unsigned long long)state.v[0][1], (unsigned long long)state.v[0][0],
		(unsigned long long)expected[1], (unsigned long long)expected[0]);
	return false;
}

/* FRINT32Z, FRINT32X, FRINT64Z, FRINT64X */
struct frint_test {
	uint32_t instruction;
	const char* name;
	unsigned int width; /* bits of an element */
	unsigned int lanes;
	unsigned int range; /* bits of the integer */
	bool current; /* rounds as FPCR says, not towards zero */
};

static const struct frint_test frint_tests[] = {
	{0x1e684020, "frint32z d0, d1", 64, 1, 32, false},
	{0x1e68c020, "frint32x d0, d1", 64, 1, 32, true},
	{0x1e694020, "frint64z d0, d1", 64, 1, 64, false},
	{0x1e69c020, "frint64x d0, d1", 64, 1, 64, true},
	{0x1e284020, "frint32z s0, s1", 32, 1, 32, false},
	{0x1e29c020, "frint64x s0, s1", 32, 1, 64, true},
	{0x4e21e820, "frint32z v0.4s, v1.4s", 32, 4, 32, false},
	{0x6e21e820, "frint32x v0.4s, v1.4s", 32, 4, 32, true},
	{0x4e21f820, "frint64z v0.4s, v1.4s", 32, 4, 64, false},
	{0x6e21f820, "frint64x v0.4s, v1.4s", 32, 4, 64, true},
	{0x2e21e820, "frint32x v0.2s, v1.2s", 32, 2, 32, true},
	{0x4e61e820, "frint32z v0.2d, v1.2d", 64, 2, 32, false},
	{0x6e61e820, "frint32x v0.2d, v1.2d", 64, 2, 32, true},
	{0x4e61f820, "frint64z v0.2d, v1.2d", 64, 2, 64, false},
	{0x6e61f820, "frint64x v0.2d, v1.2d", 64, 2, 64, true},
};

/* Values around the ends of both integer ranges, halves, zeros, infinities, NaNs, and any others. */
static double random_double(void)
{
	static const double special[] = {
		0.0, -0.0, INFINITY, -INFINITY, NAN, 0.5, -0.5, 1.5, -2.5, 0x1p31, -0x1p31, 0x1p63, -0x1p63, 0x1p32, 0x1p-1060,
		0x1.fffffffcp30, -0x1.00000001p31, 0x1.fffffffep30, 0x1.ffffffffffffcp30, 0x1.fffffep30, 0x1.fffffep62, 0x1p84,
	};
	const uint64_t random = next_random();
	if (random % 4 == 0)
		return special[(random >> 8) % (sizeof(special) / sizeof(special[0]))];
	const double value = ldexp((double)(int64_t)next_random(), -(int)(random >> 8) % 80);
	return random & 4 ? value * 0x1p30 : value;
}

static double to_integral(double value, enum rounding rounding)
{
	switch (rounding) {
	case UP: return ceil(value);
	case DOWN: return floor(value);
	case ZERO: return trunc(value);
	default: return nearbyint(value); /* to the even one in the default environment */
	}
}

static bool run_frint(struct darling_emu_arm64* cpu, const struct frint_test* test, enum rounding rounding)
{
	struct darling_emu_arm64_state state = {.pc = CODE, .fpcr = (uint32_t)rounding << 22};
	const double limit = ldexp(1, (int)test->range - 1);
	uint64_t expected[2] = {0, 0};
	uint32_t flags = 0;
	memset(state.v[0], 0xa5, sizeof(state.v[0]));
	/* What is above the operand must not matter. */
	state.v[1][0] = state.v[1][1] = UINT64_C(0x7ff0000000000001);
	for (unsigned int i = 0; i < test->lanes; ++i) {
		double value = random_double();
		if (test->width == 32) {
			const float narrow = (float)value;
			value = narrow;
			memcpy((char*)state.v[1] + 4 * i, &narrow, 4);
		} else {
			memcpy(&state.v[1][i], &value, 8);
		}
		double result = to_integral(value, test->current ? rounding : ZERO);
		if (!(result >= -limit && result < limit)) {
			result = -limit;
			flags |= 1; /* IOC */
		} else if (result != value) {
			flags |= 16; /* IXC */
		}
		const float narrow = (float)result;
		memcpy((char*)expected + test->width / 8 * i, test->width == 32 ? (const void*)&narrow : &result, test->width / 8);
	}
	const uint64_t n[2] = {state.v[1][0], state.v[1][1]};
	const struct darling_emu_arm64_exit stop = darling_emu_arm64_run(cpu, &state);
	if (stop.reason == DARLING_EMU_ARM64_SVC && (state.fpsr & 0x1f) == flags && memcmp(state.v[0], expected, sizeof(expected)) == 0)
		return true;
	fprintf(stderr, "%s, rounding %d: reason %d, flags %#x, expected %#x; %016llx%016llx, expected %016llx%016llx (n %016llx%016llx)\n",
		test->name, (int)rounding, (int)stop.reason, (unsigned int)state.fpsr & 0x1f, (unsigned int)flags,
		(unsigned long long)state.v[0][1], (unsigned long long)state.v[0][0], (unsigned long long)expected[1],
		(unsigned long long)expected[0], (unsigned long long)n[1], (unsigned long long)n[0]);
	return false;
}

/* fjcvtzs w0, d1: the integer part modulo 2^32, and Z if the result is the operand */
static bool run_jscvt(struct darling_emu_arm64* cpu)
{
	struct darling_emu_arm64_state state = {.pc = CODE, .x = {UINT64_MAX}, .pstate = UINT32_C(0xb0000000)};
	const double value = random_double();
	memcpy(state.v[1], &value, 8);
	uint32_t expected = 0;
	if (isfinite(value))
		expected = (uint32_t)(int64_t)fmod(trunc(value), 0x1p32);
	const bool exact = (double)(int32_t)expected == value && !(value == 0 && signbit(value));
	const struct darling_emu_arm64_exit stop = darling_emu_arm64_run(cpu, &state);
	if (stop.reason == DARLING_EMU_ARM64_SVC && state.x[0] == expected && state.pstate >> 28 == (exact ? 4 : 0))
		return true;
	fprintf(stderr, "fjcvtzs w0, d1 of %a: reason %d, %#llx, expected %#x; flags %#x, expected %d\n", value, (int)stop.reason,
		(unsigned long long)state.x[0], (unsigned int)expected, (unsigned int)(state.pstate >> 28), exact ? 4 : 0);
	return false;
}

int main(void)
{
	struct code code = {.words = {0, 0xd4000001 /* svc #0 */}};
	const struct darling_emu_arm64_memory callbacks = {&code, read_code, write_none, exchange_none, NULL};
	struct darling_emu_arm64_process* process = darling_emu_arm64_create_process(1, DARLING_EMU_ARM64_MEMORY_CALLBACKS);
	struct darling_emu_arm64* cpu = process ? darling_emu_arm64_create(process, &callbacks) : NULL;
	if (!cpu)
		return 1;
	unsigned int failures = 0;
	for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); ++i) {
		code.words[0] = tests[i].instruction;
		darling_emu_arm64_invalidate(process, CODE, sizeof(code));
		bool passed = true;
		for (unsigned int round = 0; passed && round < ROUNDS; ++round)
			passed = run(cpu, &tests[i], (enum rounding)(round % 4));
		failures += !passed;
	}
	for (size_t i = 0; i < sizeof(rdm_tests) / sizeof(rdm_tests[0]); ++i) {
		code.words[0] = rdm_tests[i].instruction;
		darling_emu_arm64_invalidate(process, CODE, sizeof(code));
		bool passed = true;
		for (unsigned int round = 0; passed && round < ROUNDS; ++round)
			passed = run_rdm(cpu, &rdm_tests[i]);
		failures += !passed;
	}
	for (size_t i = 0; i < sizeof(frint_tests) / sizeof(frint_tests[0]); ++i) {
		code.words[0] = frint_tests[i].instruction;
		darling_emu_arm64_invalidate(process, CODE, sizeof(code));
		bool passed = true;
		for (unsigned int round = 0; passed && round < ROUNDS; ++round)
			passed = run_frint(cpu, &frint_tests[i], (enum rounding)(round % 4));
		failures += !passed;
	}
	code.words[0] = 0x1e7e0020;
	darling_emu_arm64_invalidate(process, CODE, sizeof(code));
	bool passed = true;
	for (unsigned int round = 0; passed && round < ROUNDS; ++round)
		passed = run_jscvt(cpu);
	failures += !passed;
	darling_emu_arm64_destroy(cpu);
	darling_emu_arm64_destroy_process(process);
	return failures != 0;
}
