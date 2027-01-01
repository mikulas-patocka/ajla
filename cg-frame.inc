/*
 * Copyright (C) 2024 - 2027 Mikulas Patocka
 *
 * This file is part of Ajla.
 *
 * Ajla is free software: you can redistribute it and/or modify it under the
 * terms of the GNU General Public License as published by the Free Software
 * Foundation, either version 3 of the License, or (at your option) any later
 * version.
 *
 * Ajla is distributed in the hope that it will be useful, but WITHOUT ANY
 * WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
 * A PARTICULAR PURPOSE. See the GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along with
 * Ajla. If not, see <https://www.gnu.org/licenses/>.
 */

#define frame_offs(x)	((ssize_t)offsetof(struct frame_struct, x) - (ssize_t)frame_offset)

#if defined(C_LITTLE_ENDIAN)
#define lo_word(size)		(0)
#define hi_word(size)		((size_t)1 << (size))
#elif defined(C_BIG_ENDIAN)
#define lo_word(size)		((size_t)1 << (size))
#define hi_word(size)		(0)
#else
endian not defined
#endif


static bool attr_w gen_load_raw(struct codegen_context *ctx, unsigned size, enum extend ex, unsigned base, frame_t slot, int64_t offset, bool dual, unsigned reg);
static bool attr_w gen_store_raw(struct codegen_context *ctx, unsigned size, unsigned base, frame_t slot, int64_t offset, unsigned reg);


static const struct type *get_type_of_local(struct codegen_context *ctx, frame_t pos)
{
	const struct type *t;
	const struct data *function = ctx->fn;
	t = da(function,function)->local_variables[pos].type;
	if (t)
		TYPE_TAG_VALIDATE(t->tag);
	return t;
}

static unsigned real_type_to_op_size(unsigned real_type)
{
	switch (real_type) {
		case 0:	return OP_SIZE_2;
		case 1:	return OP_SIZE_4;
		case 2:	return OP_SIZE_8;
		case 3:	return OP_SIZE_10;
		case 4:	return OP_SIZE_16;
		default:
			internal(file_line, "real_type_to_op_size: invalid type %u", real_type);
			return 0;
	}
}

static unsigned spill_size(const struct type *t)
{
	if (!TYPE_TAG_IS_BUILTIN(t->tag)) {
		return OP_SIZE_SLOT;
	} else if (TYPE_TAG_IS_REAL(t->tag)) {
		return real_type_to_op_size(TYPE_TAG_IDX_REAL(t->tag));
	} else {
		return log_2(t->size);
	}
}

static bool attr_w spill(struct codegen_context *ctx, frame_t v)
{
	const struct type *t = get_type_of_local(ctx, v);
	unsigned size = spill_size(t);
#if defined(C_LITTLE_ENDIAN)
	if (TYPE_IS_FLAT(t) && t->tag != TYPE_TAG_bool && t->tag != TYPE_TAG_flat_opt && TYPE_TAG_IS_REAL(t->tag) < ARCH_HAS_FUSED_MEMORY_ACCESSES)
		size = maximum(OP_SIZE_SLOT, size);
#endif
	g(gen_store_raw(ctx, size, R_FRAME, v, 0, ctx->registers[v]));
	return true;
}

static bool attr_w unspill(struct codegen_context *ctx, frame_t v)
{
	const struct type *t = get_type_of_local(ctx, v);
	unsigned size = spill_size(t);
	enum extend ex = garbage;
#if defined(C_LITTLE_ENDIAN)
	if (TYPE_IS_FLAT(t) && t->tag != TYPE_TAG_bool && t->tag != TYPE_TAG_flat_opt && TYPE_TAG_IS_REAL(t->tag) < ARCH_HAS_FUSED_MEMORY_ACCESSES)
		size = maximum(OP_SIZE_SLOT, size);
#endif
	if (t->tag == TYPE_TAG_bool || t->tag == TYPE_TAG_flat_opt)
		ex = zero;
	else if (!TYPE_IS_FLAT(t))
		ex = native;
	g(gen_load_raw(ctx, size, ex, R_FRAME, v, 0, false, ctx->registers[v]));
	return true;
}


static bool attr_w gen_pool_address(struct codegen_context *ctx, unsigned attr_unused size, frame_t idx, unsigned *reg, int64_t *offset)
{
#if defined(ARCH_M68K)
	if (size == OP_SIZE_4 || size == OP_SIZE_8) {
		uint8_t *ptr = cast_ptr(uint8_t *, ctx->fn) + idx;
		*reg = ARG_IMM;
		memset(offset, 0, 8);
		memcpy(cast_ptr(uint8_t *, offset) + 8 - (1U << size), ptr, 1U << size);
		return true;
	}
#endif
#if defined(R_PCN)
	if (ctx->pc_relative_addressing
#if defined(ARCH_POWER)
	    && size != OP_SIZE_2
#endif
	    ) {
		*reg = R_PCN;
		*offset = (uint64_t)idx - (uint64_t)function_real_pool_offset(ctx->fn);
		return true;
	}
#endif
	g(gen_load_raw(ctx, OP_SIZE_ADDRESS, zero_x, R_FRAME, 0, frame_offs(function), false, R_SCRATCH_2));
	*reg = R_SCRATCH_2;
	*offset = idx;
	return true;
}

static bool attr_w gen_pool_address_in_reg(struct codegen_context *ctx, frame_t idx, unsigned reg, int64_t *offset)
{
#if defined(R_PCN)
	if (ctx->pc_relative_addressing) {
#if defined(ARCH_M68K)
		if (!R_IS_A(reg)) {
			g(gen_pool_address_in_reg(ctx, idx, R_SCRATCH_A, offset));
			g(gen_mov(ctx, OP_SIZE_ADDRESS, reg, R_SCRATCH_A));
			return true;
		}
#endif
		gen_insn(INSN_ALU, OP_SIZE_ADDRESS, ALU_ADD, 0);
		gen_one(reg);
		gen_one(R_PCN);
		gen_one(ARG_IMM);
		gen_eight((uint64_t)idx - (uint64_t)function_real_pool_offset(ctx->fn));
		*offset = 0;
		return true;
	}
#endif
	g(gen_load_raw(ctx, OP_SIZE_ADDRESS, zero_x, R_FRAME, 0, frame_offs(function), false, reg));
	*offset = idx;
	return true;
}

static bool attr_w gen_frame_address(struct codegen_context *ctx, frame_t slot, int64_t offset, unsigned reg)
{
	offset += (size_t)slot * slot_size;
	g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, reg, R_FRAME, offset, 0));
	return true;
}

static int64_t get_constant(unsigned size, enum extend ex, frame_t slot, int64_t offset, bool dual)
{
	if (ex == garbage)
		ex = sign_x;
	if (ex == native)
		ex = ARCH_PREFERS_SX(size) ? sign_x : zero_x;
	if (!dual) {
		int64_t c;
		if (unlikely(offset != 0))
			goto crash;
		c = frame_t_get_const(slot);
		if (ex == zero_x) {
			if (size == OP_SIZE_1) c &= 0xFFUL;
			if (size == OP_SIZE_2) c &= 0xFFFFUL;
			if (size == OP_SIZE_4) c &= 0xFFFFFFFFUL;
		}
		return c;
	}
	if (offset == (int64_t)lo_word(size))
		return frame_t_get_const(slot);
	if (offset == (int64_t)hi_word(size))
		return frame_t_get_const(slot) < 0 ? -1 : 0;
crash:
	internal(file_line, "get_constant: invalid offset %"PRIdMAX"", (intmax_t)offset);
	return 0;
}

static int get_known_constant(struct codegen_context attr_unused *ctx, unsigned attr_unused size, frame_t attr_unused c)
{
#if defined(ARCH_ALPHA) || defined(ARCH_ARM) || defined(ARCH_PARISC)
	uint8_t *ptr = cast_ptr(uint8_t *, ctx->fn) + c;
	uint64_t val;
	unsigned bits, i;
	bool nb;
	int res;
#if defined(ARCH_ARM32)
	if (unlikely(!cpu_test_feature(CPU_FEATURE_vfpv3)))
		return -1;
#endif
	if (size == OP_SIZE_2) {
		uint16_t x;
		memcpy(&x, ptr, 2);
		val = (uint64_t)x << 48;
		bits = 2;
	} else if (size == OP_SIZE_4) {
		uint32_t x;
		memcpy(&x, ptr, 4);
		val = (uint64_t)x << 32;
		bits = 5;
	} else if (size == OP_SIZE_8) {
		memcpy(&val, ptr, 8);
		bits = 8;
	} else {
		return -1;
	}
#if defined(ARCH_ALPHA)
	if (!val)
		return 0;
	if (val == 0x8000000000000000ULL)
		return 1;
	if (val == 0x4000000000000000ULL)
		return 2;
	return -1;
#endif
#if defined(ARCH_PARISC)
	if (!val)
		return 0;
	if (val == 0x8000000000000000ULL)
		return 1;
	return -1;
#endif
#if defined(ARCH_ARM64)
	if (!val && likely(cpu_test_feature(CPU_FEATURE_neon)))
		return 0x100;
#endif
	if (val & ((1ULL << (56 - bits)) - 1))
		return -1;
	nb = !((val >> 62) & 1);
	for (i = 0; i < bits; i++) {
		bool b = (val >> (61 - i)) & 1;
		if (b != nb)
			return -1;
	}
	res = (val >> (56 - bits)) & 0x7f;
	res |= (val >> 56) & 0x80;
	return res;
#endif
#if defined(ARCH_LOONGARCH64) || defined(ARCH_POWER) || defined(ARCH_S390)
	static const uint8_t z[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
	uint8_t *ptr = cast_ptr(uint8_t *, ctx->fn) + c;
#if defined(ARCH_POWER)
	if (unlikely(!cpu_test_feature(CPU_FEATURE_ppc)))
		return -1;
#endif
	if (size == OP_SIZE_2 || size == OP_SIZE_4 || size == OP_SIZE_8 || size == OP_SIZE_16) {
		if (!memcmp(ptr, z, 1U << size))
			return 0;
	}
#endif
#if defined(ARCH_RISCV64)
static const long double constants[31] = {
	-1.0L,
	0.0L,
	1.0L / 65536,
	1.0L / 32768,
	1.0L / 256,
	1.0L / 128,
	0.0625L,
	0.125L,
	0.25L,
	0.3125L,
	0.375L,
	0.4375L,
	0.5L,
	0.625L,
	0.75L,
	0.875L,
	1.0L,
	1.25L,
	1.5L,
	1.75L,
	2.0L,
	2.5L,
	3.0L,
	4.0L,
	8.0L,
	16.0L,
	128.0L,
	256.0L,
	32768.0L,
	65536.0L,
	HUGE_VALL,
};
	static const uint8_t z[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
	uint8_t *ptr = cast_ptr(uint8_t *, ctx->fn) + c;
	long double val;
	if (size == OP_SIZE_2) {
		uint16_t x;
		memcpy(&x, ptr, 2);
		val = half_to_float(x);
	} else if (size == OP_SIZE_4) {
		float f;
		memcpy(&f, ptr, 4);
		val = f;
	} else if (size == OP_SIZE_8) {
		double f;
		memcpy(&f, ptr, 8);
		val = f;
	} else if (size == OP_SIZE_16) {
		long double f;
		memcpy(&f, ptr, 16);
		val = f;
	} else {
		return -1;
	}
	if (cpu_test_feature(CPU_FEATURE_zfa)) {
		unsigned i;
		for (i = 0; i < n_array_elements(constants); i++) {
			if (i != 1 && constants[i] == val)
				return i;
		}
	}
	if (!memcmp(ptr, z, 1U << size))
		return 32;
#endif
#if defined(ARCH_SH4)
static const uint32_t x87_builtin_consts_real32[] = {
	0x00000000UL,
	0x3f800000UL,
};
	uint8_t *ptr = cast_ptr(uint8_t *, ctx->fn) + c;
	unsigned i;
	if (size == OP_SIZE_4) {
		for (i = 0; i < n_array_elements(x87_builtin_consts_real32); i++) {
			if (!memcmp(ptr, &x87_builtin_consts_real32[i], 4)) {
				return i;
			}
		}
	}
#endif
#if defined(ARCH_X86)
static const uint32_t x87_builtin_consts_real32[] = {
	0x3f800000UL,
	0x40549a78UL,
	0x3fb8aa3bUL,
	0x40490fdbUL,
	0x3e9a209bUL,
	0x3f317218UL,
	0x00000000UL,
};
static const uint64_t x87_builtin_consts_real64[] = {
	0x3ff0000000000000ULL,
	0x400a934f0979a371ULL,
	0x3ff71547652b82feULL,
	0x400921fb54442d18ULL,
	0x3fd34413509f79ffULL,
	0x3fe62e42fefa39efULL,
	0x0000000000000000ULL,
};
static const struct {
	uint64_t hi, lo;
} x87_builtin_consts_real80[] = {
	{ 0x8000000000000000ULL, 0x0000000000003fffULL },
	{ 0xd49a784bcd1b8afeULL, 0x0000000000004000ULL },
	{ 0xb8aa3b295c17f0bcULL, 0x0000000000003fffULL },
	{ 0xc90fdaa22168c235ULL, 0x0000000000004000ULL },
	{ 0x9a209a84fbcff799ULL, 0x0000000000003ffdULL },
	{ 0xb17217f7d1cf79acULL, 0x0000000000003ffeULL },
	{ 0x0000000000000000ULL, 0x0000000000000000ULL },
};
	uint8_t *ptr = cast_ptr(uint8_t *, ctx->fn) + c;
	unsigned i;
	if (size == OP_SIZE_4) {
		for (i = 0; i < n_array_elements(x87_builtin_consts_real32); i++) {
			if (!memcmp(ptr, &x87_builtin_consts_real32[i], 4)) {
				return i;
			}
		}
	}
	if (size == OP_SIZE_8) {
		for (i = 0; i < n_array_elements(x87_builtin_consts_real64); i++) {
			if (!memcmp(ptr, &x87_builtin_consts_real64[i], 8)) {
				return i;
			}
		}
	}
	if (size == OP_SIZE_10) {
		for (i = 0; i < n_array_elements(x87_builtin_consts_real80); i++) {
			if (!memcmp(ptr, &x87_builtin_consts_real80[i], 10)) {
				return i;
			}
		}
	}
#endif
	return -1;
}

static bool attr_w gen_load_raw(struct codegen_context *ctx, unsigned size, enum extend ex, unsigned base, frame_t slot, int64_t offset, bool dual, unsigned reg)
{
	int64_t x_offset;
	bool skip_extend = ex == garbage;
	ajla_assert_lo(ex < max_x, (file_line, "gen_load_raw: invalid extension %u", (unsigned)ex));
	if (frame_t_is_const(slot)) {
		if (reg_is_fp(reg)) {
			unsigned attr_unused real_type;
			unsigned addr_reg;
			int64_t addr_offset;
			int const_idx;
			switch (size) {
				case OP_SIZE_2: real_type = 0; break;
				case OP_SIZE_4: real_type = 1; break;
				case OP_SIZE_8: real_type = 2; break;
				case OP_SIZE_10: real_type = 3; break;
				case OP_SIZE_16: real_type = 4; break;
				default:
					internal(file_line, "gen_load_raw: invalid size %u", size);
			}
			const_idx = get_known_constant(ctx, size, frame_t_get_const(slot));
#if defined(ARCH_X86)
			if (const_idx == 6) {
				g(gen_3address_alu(ctx, OP_SIZE_16, ALU_XOR, reg, reg, reg, 0));
				return true;
			}
#else
			if (const_idx >= 0 && (SUPPORTED_FP >> real_type) & 1) {
				SET_FP_PRECISION(real_type);
				gen_insn(INSN_FP_LDC, size, const_idx, 0);
				gen_one(reg);
				return true;
			}
#endif
			g(gen_pool_address(ctx, size, frame_t_get_const(slot), &addr_reg, &addr_offset));
			g(gen_load_raw(ctx, size, native, addr_reg, 0, addr_offset, false, reg));
			return true;
		}
#if defined(SUPPORTED_FP_X87)
		if (unlikely(reg_is_x87(reg))) {
			unsigned addr_reg;
			int64_t addr_offset;
			int const_idx = get_known_constant(ctx, size, frame_t_get_const(slot));
			if (const_idx >= 0) {
				gen_insn(INSN_X87_FLDC, OP_SIZE_10, const_idx, 0);
				gen_insn(INSN_X87_FSTP, OP_SIZE_10, 0, 0);
				gen_one(reg + 1);
				return true;
			}
			g(gen_pool_address(ctx, size, frame_t_get_const(slot), &addr_reg, &addr_offset));
			g(gen_address(ctx, addr_reg, addr_offset, IMM_PURPOSE_VLDR_VSTR_OFFSET, size));
			gen_insn(INSN_X87_FLD, size, 0, 0);
			gen_address_offset();
			gen_insn(INSN_X87_FSTP, OP_SIZE_10, 0, 0);
			gen_one(reg + 1);
			return true;
		}
#endif
		g(gen_load_constant(ctx, reg, get_constant(size, ex, slot, offset, dual)));
		return true;
	}
	if (ex == garbage || ex == native) {
		if (!reg_is_fp(reg))
			ex = ARCH_PREFERS_SX(size) ? sign_x : zero_x;
		else
			ex = zero_x;
	}
	x_offset = offset + (size_t)slot * slot_size;
#if defined(SUPPORTED_FP_X87)
	if (unlikely(reg_is_x87(reg))) {
		g(gen_address(ctx, base, x_offset, IMM_PURPOSE_LDR_OFFSET, size));
		gen_insn(INSN_X87_FLD, size, 0, 0);
		gen_address_offset();
		gen_insn(INSN_X87_FSTP, OP_SIZE_10, 0, 0);
		gen_one(reg + 1);
		return true;
	}
#endif
	if (!ARCH_HAS_BWX && size < OP_SIZE_4) {
		g(gen_address(ctx, base, x_offset, reg_is_fp(reg) ? IMM_PURPOSE_VLDR_VSTR_OFFSET : IMM_PURPOSE_LDR_SX_OFFSET, OP_SIZE_4));
		gen_insn(INSN_MOVSX, OP_SIZE_4, 0, MOV_WRITES_FLAGS(reg, ARG_ADDRESS_1));
		gen_one(reg);
		gen_address_offset();

		g(gen_extend(ctx, size, ex, reg, reg));

		return true;
	}
#if defined(ARCH_ALPHA)
	if (size < OP_SIZE_4) {
		g(gen_address(ctx, base, x_offset, reg_is_fp(reg) ? IMM_PURPOSE_VLDR_VSTR_OFFSET : IMM_PURPOSE_LDR_OFFSET, size));
		gen_insn(INSN_MOV, size, 0, MOV_WRITES_FLAGS(reg, ARG_ADDRESS_1));
		gen_one(reg);
		gen_address_offset();

		if (ex != zero_x)
			g(gen_extend(ctx, size, ex, reg, reg));

		return true;
	}
	if (size == OP_SIZE_4 && !reg_is_fp(reg) && ex == zero_x) {
		g(gen_load_raw(ctx, size, sign_x, base, slot, offset, false, reg));
		g(gen_extend(ctx, size, ex, reg, reg));

		return true;
	}
#endif
	if (!reg_is_fp(reg) && ARCH_REQUIRES_MOV_MASK(size)) {
		g(gen_address(ctx, base, x_offset, IMM_PURPOSE_LDR_OFFSET, size));
		gen_insn(INSN_MOV_MASK, OP_SIZE_NATIVE, size == OP_SIZE_1 ? MOV_MASK_0_8 : MOV_MASK_0_16, MOV_WRITES_FLAGS(reg, ARG_ADDRESS_1));
		gen_one(reg);
		gen_one(reg);
		gen_address_offset();

		if (!skip_extend)
			g(gen_extend(ctx, size, ex, reg, reg));

		return true;
	}
#if defined(ARCH_MIPS)
	if (FP_SPLIT_LOAD_STORE(1U << size) && reg_is_fp(reg)) {
#if defined(C_LITTLE_ENDIAN)
		g(gen_load_raw(ctx, OP_SIZE_4, zero_x, base, slot, offset, true, reg));
		g(gen_load_raw(ctx, OP_SIZE_4, zero_x, base, slot, offset + 4, true, reg + 1));
#else
		g(gen_load_raw(ctx, OP_SIZE_4, zero_x, base, slot, offset, true, reg + 1));
		g(gen_load_raw(ctx, OP_SIZE_4, zero_x, base, slot, offset + 4, true, reg));
#endif
		return true;
	}
#endif
#if defined(ARCH_IA64) || defined(ARCH_PARISC)
	if (ex == sign_x) {
		g(gen_address(ctx, base, x_offset, IMM_PURPOSE_LDR_OFFSET, size));
		gen_insn(INSN_MOV, size, 0, MOV_WRITES_FLAGS(reg, ARG_ADDRESS_1));
		gen_one(reg);
		gen_address_offset();

		g(gen_extend(ctx, size, ex, reg, reg));

		return true;
	}
#endif
#if defined(ARCH_POWER)
	if (size == OP_SIZE_1 && ex == sign_x) {
		g(gen_address(ctx, base, x_offset, IMM_PURPOSE_LDR_OFFSET, size));
		gen_insn(INSN_MOV, size, 0, MOV_WRITES_FLAGS(reg, ARG_ADDRESS_1));
		gen_one(reg);
		gen_address_offset();

		g(gen_extend(ctx, size, ex, reg, reg));

		return true;
	}
#endif
#if defined(ARCH_S390)
	if (size <= OP_SIZE_2 && ex == zero_x && !cpu_test_feature(CPU_FEATURE_extended_imm)) {
		g(gen_address(ctx, base, x_offset, IMM_PURPOSE_LDR_SX_OFFSET, size));
		gen_insn(INSN_MOVSX, size, 0, MOV_WRITES_FLAGS(reg, ARG_ADDRESS_1));
		gen_one(reg);
		gen_address_offset();

		g(gen_extend(ctx, size, ex, reg, reg));

		return true;
	}
	if (FP_SPLIT_LOAD_STORE(1U << size) && reg_is_fp(reg)) {
		g(gen_load_raw(ctx, OP_SIZE_8, zero_x, base, 0, x_offset, true, reg));
		g(gen_load_raw(ctx, OP_SIZE_8, zero_x, base, 0, x_offset + 8, true, reg + 2));

		return true;
	}
#endif
#if defined(ARCH_SH4)
	if (FP_SPLIT_LOAD_STORE(1U << size) && reg_is_fp(reg)) {
#if defined(C_LITTLE_ENDIAN)
		const unsigned first_idx = 1;
#else
		const unsigned first_idx = 0;
#endif
		g(gen_3address_alu_imm(ctx, OP_SIZE_4, ALU_ADD, R_OFFSET_IMM, base, x_offset, 0));

		gen_insn(INSN_MOV, OP_SIZE_4, 0, 0);
		gen_one(reg ^ first_idx);
		gen_one(ARG_ADDRESS_1_POST_I);
		gen_one(R_OFFSET_IMM);
		gen_eight(4);

		gen_insn(INSN_MOV, OP_SIZE_4, 0, 0);
		gen_one(reg ^ first_idx ^ 1);
		gen_one(ARG_ADDRESS_1);
		gen_one(R_OFFSET_IMM);
		gen_eight(0);

		return true;
	}
	if (base == R_GBR && !(x_offset & 3) && x_offset >= 0 && x_offset < 0x100 << size) {
		gen_insn(ARCH_PREFERS_SX(size) ? INSN_MOVSX : INSN_MOV, size, 0, 0);
		gen_one(R_0);
		gen_one(ARG_ADDRESS_1);
		gen_one(R_GBR);
		gen_eight(x_offset);

		if (reg != R_0 || (size < OP_SIZE_4 && ex != sign_x)) {
			gen_insn(size < OP_SIZE_4 && ex == sign_x ? INSN_MOVSX : INSN_MOV, size, 0, 0);
			gen_one(reg);
			gen_one(R_0);
		}

		return true;
	}
	if (size <= OP_SIZE_2 && ex == zero_x) {
		g(gen_load_raw(ctx, size, sign_x, base, 0, x_offset, true, reg));

		g(gen_extend(ctx, size, ex, reg, reg));

		return true;
	}
#endif
	g(gen_address(ctx, base, x_offset, reg_is_fp(reg) ? IMM_PURPOSE_VLDR_VSTR_OFFSET : ex ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, size));
	gen_insn(unlikely(ex == sign_x) && size < OP_SIZE_NATIVE ? INSN_MOVSX : INSN_MOV, size, 0, MOV_WRITES_FLAGS(reg, ARG_ADDRESS_1));
	gen_one(reg);
	gen_address_offset();

	return true;
}

static bool attr_w gen_frame_load(struct codegen_context *ctx, unsigned size, enum extend ex, frame_t slot, int64_t offset, bool dual, unsigned reg)
{
	ajla_assert_lo(ex < max_x, (file_line, "gen_load_raw: invalid extension %u", (unsigned)ex));
	ajla_assert_lo((slot >= MIN_USEABLE_SLOT && slot < function_n_variables(ctx->fn)) || frame_t_is_const(slot), (file_line, "gen_frame_load: invalid slot: %lu >= %lu", (unsigned long)slot, (unsigned long)function_n_variables(ctx->fn)));
	if (slot_is_register(ctx, slot)) {
		if (unlikely(offset != 0))
			internal(file_line, "gen_frame_load: offset is non-zero: %"PRIdMAX"", (intmax_t)offset);
		if (ex != garbage && size < OP_SIZE_NATIVE && !reg_is_fp(reg)) {
			g(gen_extend(ctx, size, ex, reg, ctx->registers[slot]));
			return true;
		}
		g(gen_mov(ctx, !reg_is_fp(reg) ? OP_SIZE_NATIVE : size, reg, ctx->registers[slot]));
		goto ret;
	}

	g(gen_load_raw(ctx, size, ex, R_FRAME, slot, offset, dual, reg));
ret:
#ifdef DEBUG_GARBAGE
	if (size < OP_SIZE_NATIVE && ex == garbage) {
		uint64_t mask;
		g(gen_extend(ctx, size, zero_x, reg, reg));
		mask = (rand()) | ((uint64_t)rand() << 31) | ((uint64_t)rand() << 62);
		mask <<= 8ULL << size;
		g(gen_imm(ctx, mask, IMM_PURPOSE_OR, OP_SIZE_NATIVE));
		gen_insn(INSN_ALU, OP_SIZE_NATIVE, ALU_OR, ALU_WRITES_FLAGS(OP_SIZE_NATIVE, ALU_OR, false, is_imm(), ctx->const_imm));
		gen_one(reg);
		gen_one(reg);
		gen_imm_offset();
	}
#endif
	return true;
}

static bool attr_w gen_frame_get(struct codegen_context *ctx, unsigned size, enum extend ex, frame_t slot, unsigned reg, unsigned *dest)
{
	const struct type *t;
	ajla_assert_lo(ex < max_x, (file_line, "gen_load_raw: invalid extension %u", (unsigned)ex));
	if (frame_t_is_const(slot)) {
#if defined(R_ZERO) && (!defined(ARCH_MIPS) || !MIPS_R6)
		if (!frame_t_get_const(slot)) {
			*dest = R_ZERO;
			return true;
		}
#endif
		g(gen_frame_load(ctx, size, ex, slot, 0, false, reg));
		*dest = reg;
		return true;
	}
	t = get_type_of_local(ctx, slot);
	ajla_assert_lo(slot >= MIN_USEABLE_SLOT && slot < function_n_variables(ctx->fn), (file_line, "gen_frame_get: invalid slot: %lu >= %lu", (unsigned long)slot, (unsigned long)function_n_variables(ctx->fn)));
	if (slot_is_register(ctx, slot)) {
		unsigned sreg = ctx->registers[slot];
		if (ex != garbage && size < OP_SIZE_NATIVE && !reg_is_fp(sreg)) {
			if ((t->tag == TYPE_TAG_bool || t->tag == TYPE_TAG_flat_opt) && OP_SIZE_NATIVE == ARCH_BOOL_SIZE)
				goto skip_extend;
			g(gen_extend(ctx, size, ex, sreg, sreg));
		}
skip_extend:
		if (reg_is_fp(reg) != reg_is_fp(sreg)) {
			g(gen_mov(ctx, size, reg, sreg));
			*dest = reg;
			goto ret;
		}
		*dest = sreg;
		goto ret;
	}
	*dest = reg;
	g(gen_frame_load(ctx, size, ex, slot, 0, false, reg));
ret:
#ifdef DEBUG_GARBAGE
	if (!reg_is_fp(*dest) && size < OP_SIZE_NATIVE && ex == garbage && t->tag != TYPE_TAG_bool && t->tag != TYPE_TAG_flat_opt) {
		uint64_t mask;
		g(gen_extend(ctx, size, zero_x, *dest, *dest));
		mask = (rand()) | ((uint64_t)rand() << 31) | ((uint64_t)rand() << 62);
		mask <<= 8ULL << size;
		g(gen_imm(ctx, mask, IMM_PURPOSE_OR, OP_SIZE_NATIVE));
		gen_insn(INSN_ALU, OP_SIZE_NATIVE, ALU_OR, ALU_WRITES_FLAGS(OP_SIZE_NATIVE, ALU_OR, false, is_imm(), ctx->const_imm));
		gen_one(*dest);
		gen_one(*dest);
		gen_imm_offset();
	}
#endif
	return true;
}

#if defined(ARCH_X86)
static bool attr_w gen_frame_load_x87_raw(struct codegen_context *ctx, unsigned insn, unsigned size, unsigned alu, frame_t slot)
{
	if (frame_t_is_const(slot)) {
		unsigned addr_reg;
		int64_t addr_offset;
		if (insn == INSN_X87_FLD) {
			int const_idx = get_known_constant(ctx, size, frame_t_get_const(slot));
			if (const_idx >= 0) {
				gen_insn(INSN_X87_FLDC, OP_SIZE_10, const_idx, 0);
				return true;
			}
		}
		g(gen_pool_address(ctx, size, frame_t_get_const(slot), &addr_reg, &addr_offset));
		g(gen_address(ctx, addr_reg, addr_offset, IMM_PURPOSE_VLDR_VSTR_OFFSET, size));
	} else {
		g(gen_address(ctx, R_FRAME, (size_t)slot * slot_size, IMM_PURPOSE_LDR_OFFSET, size));
	}
	gen_insn(insn, size, alu, 0);
	gen_address_offset();
	return true;
}

static bool attr_w gen_frame_store_x87_raw(struct codegen_context *ctx, unsigned insn, unsigned size, frame_t slot)
{
	g(gen_address(ctx, R_FRAME, (size_t)slot * slot_size, IMM_PURPOSE_STR_OFFSET, size));
	gen_insn(insn, size, 0, 0);
	gen_address_offset();
	return true;
}
static bool attr_w gen_frame_load_x87(struct codegen_context *ctx, unsigned insn, unsigned size, unsigned alu, frame_t slot, unsigned stkpos)
{
	if (slot_is_register(ctx, slot) && reg_is_x87(ctx->registers[slot])) {
		gen_insn(insn, OP_SIZE_10, alu, 0);
		gen_one(ctx->registers[slot] + stkpos);
		return true;
	}
	if (slot_is_register(ctx, slot) && !reg_is_x87(ctx->registers[slot]))
		g(spill(ctx, slot));
	g(gen_frame_load_x87_raw(ctx, insn, size, alu, slot));
	return true;
}
static bool attr_w gen_frame_store_x87(struct codegen_context *ctx, unsigned insn, unsigned size, frame_t slot, unsigned stkpos)
{
	if (slot_is_register(ctx, slot) && reg_is_x87(ctx->registers[slot])) {
		gen_insn(insn, size, 0, 0);
		gen_one(ctx->registers[slot] + stkpos);
		return true;
	}
	g(gen_frame_store_x87_raw(ctx, insn, size, slot));
	if (slot_is_register(ctx, slot) && !reg_is_x87(ctx->registers[slot]))
		g(unspill(ctx, slot));
	return true;
}
#endif

static bool attr_w gen_frame_load_op(struct codegen_context *ctx, unsigned size, enum extend ex, unsigned alu, unsigned writes_flags, frame_t slot, int64_t offset, bool dual, unsigned reg)
{
	ajla_assert_lo((slot >= MIN_USEABLE_SLOT && slot < function_n_variables(ctx->fn)) || frame_t_is_const(slot), (file_line, "gen_frame_load_op: invalid slot: %lu >= %lu", (unsigned long)slot, (unsigned long)function_n_variables(ctx->fn)));
	if (slot_is_register(ctx, slot)) {
		if (size != i_size(size) + (unsigned)zero && ex != garbage)
			goto fallback;
		g(gen_3address_alu(ctx, i_size(size), alu, reg, reg, ctx->registers[slot], writes_flags));
		return true;
	}
	if (frame_t_is_const(slot)) {
		int64_t cnst = get_constant(size, ex, slot, offset, dual);
		if (!cnst && !writes_flags && (ARCH_PARTIAL_ALU(size) || i_size(size) == OP_SIZE_NATIVE) && (alu == ALU_ADD || alu == ALU_OR || alu == ALU_SUB || alu == ALU_XOR || alu == ALU_ANDN))
			return true;
		g(gen_imm(ctx, cnst, alu_purpose(alu), i_size(size)));
		gen_insn(INSN_ALU + ARCH_PARTIAL_ALU(size), i_size(size), alu, ALU_WRITES_FLAGS(i_size(size), alu, false, is_imm(), ctx->const_imm) | writes_flags);
		gen_one(reg);
		gen_one(reg);
		gen_imm_offset();
		return true;
	}
#if defined(ARCH_M68K) || defined(ARCH_S390) || defined(ARCH_X86)
#if defined(ARCH_S390)
	if (size >= OP_SIZE_4)
#endif
	{
		offset += (size_t)slot * slot_size;
		g(gen_address(ctx, R_FRAME, offset, IMM_PURPOSE_LDR_OFFSET, size));
		gen_insn(INSN_ALU + ARCH_PARTIAL_ALU(size), size, alu, ALU_WRITES_FLAGS(size, alu, true, false, 0) | writes_flags);
		gen_one(reg);
		gen_one(reg);
		gen_address_offset();
		return true;
	}
#endif
fallback:
#if defined(R_SCRATCH_NA_1)
	g(gen_frame_load(ctx, size, ex, slot, offset, dual, R_SCRATCH_NA_1));
	g(gen_3address_alu(ctx, i_size(size), alu, reg, reg, R_SCRATCH_NA_1, writes_flags));
#endif
	return true;
}

static bool attr_w attr_unused gen_frame_load_op1(struct codegen_context *ctx, unsigned size, unsigned alu, unsigned writes_flags, frame_t slot, unsigned reg)
{
	ajla_assert_lo(slot >= MIN_USEABLE_SLOT && slot < function_n_variables(ctx->fn), (file_line, "gen_frame_load_op1: invalid slot: %lu >= %lu", (unsigned long)slot, (unsigned long)function_n_variables(ctx->fn)));
	if (slot_is_register(ctx, slot)) {
		g(gen_2address_alu1(ctx, size, alu, reg, ctx->registers[slot], writes_flags));
		return true;
	}
#if defined(ARCH_X86)
	{
		int64_t offset = (size_t)slot * slot_size;
		g(gen_address(ctx, R_FRAME, offset, IMM_PURPOSE_LDR_OFFSET, size));
		gen_insn(INSN_ALU1 + ARCH_PARTIAL_ALU(size), size, alu, ALU1_WRITES_FLAGS(alu) | writes_flags);
		gen_one(reg);
		gen_address_offset();
		return true;
	}
#endif
#if !defined(ARCH_X86)
	g(gen_frame_load(ctx, size, garbage, slot, 0, false, reg));
	g(gen_2address_alu1(ctx, size, alu, reg, reg, writes_flags));
	return true;
#endif
}

#if ARCH_HAS_FLAGS
static bool attr_w gen_frame_load_cmp(struct codegen_context *ctx, unsigned size, bool logical, enum extend attr_unused ex, bool swap, frame_t slot, int64_t offset, bool dual, unsigned reg)
{
	if (slot_is_register(ctx, slot)) {
		if (size != i_size_cmp(size) + (unsigned)zero && ex != garbage)
			goto fallback;
		gen_insn(INSN_CMP, i_size_cmp(size), 0, 1 + logical);
		if (!swap) {
			gen_one(reg);
			gen_one(ctx->registers[slot]);
		} else {
			gen_one(ctx->registers[slot]);
			gen_one(reg);
		}
		return true;
	}
	if (frame_t_is_const(slot)) {
		if (!swap) {
			g(gen_imm(ctx, get_constant(size, ex, slot, offset, dual), !logical ? IMM_PURPOSE_CMP : IMM_PURPOSE_CMP_LOGICAL, size));
			gen_insn(INSN_CMP, i_size_cmp(size), 0, 1 + logical);
			gen_one(reg);
			gen_imm_offset();
		} else {
			g(gen_load_constant(ctx, R_SCRATCH_3, get_constant(size, ex, slot, offset, dual)));
			gen_insn(INSN_CMP, i_size_cmp(size), 0, 1 + logical);
			gen_one(R_SCRATCH_3);
			gen_one(reg);
		}
		return true;
	}
#if defined(ARCH_M68K) || defined(ARCH_S390) || defined(ARCH_X86)
#if defined(ARCH_S390)
	if (size < OP_SIZE_4)
		goto fallback;
#endif
	offset += (size_t)slot * slot_size;
	g(gen_address(ctx, R_FRAME, offset, IMM_PURPOSE_LDR_OFFSET, size));
	gen_insn(INSN_CMP, size, 0, 1 + logical);
	if (!swap) {
		gen_one(reg);
		gen_address_offset();
	} else {
		gen_address_offset();
		gen_one(reg);
	}
	return true;
#endif
fallback:
#if defined(R_SCRATCH_NA_1)
	g(gen_frame_load(ctx, size, ex, slot, offset, false, R_SCRATCH_NA_1));
	gen_insn(INSN_CMP, i_size_cmp(size), 0, 1 + logical);
	if (!swap) {
		gen_one(reg);
		gen_one(R_SCRATCH_NA_1);
	} else {
		gen_one(R_SCRATCH_NA_1);
		gen_one(reg);
	}
#endif
	return true;
}

static bool attr_w gen_frame_load_cmp_imm(struct codegen_context *ctx, unsigned size, bool logical, enum extend attr_unused ex, frame_t slot, int64_t offset, int64_t value)
{
	if (slot_is_register(ctx, slot)) {
#if defined(ARCH_M68K) || defined(ARCH_X86)
		g(gen_imm(ctx, value, logical ? IMM_PURPOSE_CMP_LOGICAL : IMM_PURPOSE_CMP, size));
		gen_insn(INSN_CMP, size, 0, 1 + logical);
		gen_one(ctx->registers[slot]);
		gen_imm_offset();
#else
		if (size != i_size_cmp(size) + (unsigned)zero && size < OP_SIZE_4 && ex != garbage)
			goto fallback;
		g(gen_imm(ctx, value, logical ? IMM_PURPOSE_CMP_LOGICAL : IMM_PURPOSE_CMP, size));
		gen_insn(INSN_CMP, i_size_cmp(size), 0, 1 + logical);
		gen_one(ctx->registers[slot]);
		gen_imm_offset();
#endif
		return true;
	}
#if defined(ARCH_M68K) || defined(ARCH_X86)
	offset += (size_t)slot * slot_size;
	g(gen_address(ctx, R_FRAME, offset, IMM_PURPOSE_MVI_CLI_OFFSET, size));
	g(gen_imm(ctx, value, logical ? IMM_PURPOSE_CMP_LOGICAL : IMM_PURPOSE_CMP, size));
	gen_insn(INSN_CMP, size, 0, 1 + logical);
	gen_address_offset();
	gen_imm_offset();
	return true;
#endif
#if defined(ARCH_S390)
	if (size != OP_SIZE_1 || !logical)
		goto fallback;
	offset += (size_t)slot * slot_size;
	g(gen_address(ctx, R_FRAME, offset, IMM_PURPOSE_MVI_CLI_OFFSET, size));
	gen_insn(INSN_CMP, size, 0, 1 + logical);
	gen_address_offset();
	gen_one(ARG_IMM);
	gen_eight((int8_t)value);
	return true;
#endif
#if defined(R_SCRATCH_NA_1)
	goto fallback;
fallback:
	g(gen_frame_load(ctx, size, ex, slot, offset, false, R_SCRATCH_NA_1));
	g(gen_imm(ctx, value, logical ? IMM_PURPOSE_CMP_LOGICAL : IMM_PURPOSE_CMP, size));
	gen_insn(INSN_CMP, i_size(size), 0, 1 + logical);
	gen_one(R_SCRATCH_NA_1);
	gen_imm_offset();
	return true;
#endif
}
#endif

static bool attr_w gen_frame_load_2(struct codegen_context *ctx, unsigned size, frame_t slot, int64_t offset, unsigned reg1, unsigned reg2)
{
	g(gen_frame_load(ctx, size, garbage, slot, offset + lo_word(size), true, reg1));
	g(gen_frame_load(ctx, size, garbage, slot, offset + hi_word(size), true, reg2));
	return true;
}

static bool attr_w gen_store_raw(struct codegen_context *ctx, unsigned size, unsigned base, frame_t slot, int64_t offset, unsigned reg)
{
	offset += (size_t)slot * slot_size;
	if (!ARCH_HAS_BWX)
		size = maximum(OP_SIZE_4, size);
#if defined(ARCH_MIPS)
	if (FP_SPLIT_LOAD_STORE(1U << size) && reg_is_fp(reg)) {
#if defined(C_LITTLE_ENDIAN)
		g(gen_store_raw(ctx, OP_SIZE_4, base, 0, offset, reg));
		g(gen_store_raw(ctx, OP_SIZE_4, base, 0, offset + 4, reg + 1));
#else
		g(gen_store_raw(ctx, OP_SIZE_4, base, 0, offset, reg + 1));
		g(gen_store_raw(ctx, OP_SIZE_4, base, 0, offset + 4, reg));
#endif
		return true;
	}
#endif
#if defined(ARCH_S390)
	if (FP_SPLIT_LOAD_STORE(1U << size) && reg_is_fp(reg)) {
		g(gen_store_raw(ctx, OP_SIZE_8, base, 0, offset, reg));
		g(gen_store_raw(ctx, OP_SIZE_8, base, 0, offset + 8, reg + 2));
		return true;
	}
#endif
#if defined(ARCH_SH4)
	if (FP_SPLIT_LOAD_STORE(1U << size) && reg_is_fp(reg)) {
#if defined(C_LITTLE_ENDIAN)
		const unsigned first_idx = 0;
#else
		const unsigned first_idx = 1;
#endif
		g(gen_3address_alu_imm(ctx, OP_SIZE_4, ALU_ADD, R_OFFSET_IMM, base, offset + 4, 0));

		gen_insn(INSN_MOV, OP_SIZE_4, 0, 0);
		gen_one(ARG_ADDRESS_1);
		gen_one(R_OFFSET_IMM);
		gen_eight(0);
		gen_one(reg ^ first_idx);

		gen_insn(INSN_MOV, OP_SIZE_4, 0, 0);
		gen_one(ARG_ADDRESS_1_PRE_I);
		gen_one(R_OFFSET_IMM);
		gen_eight(-4);
		gen_one(reg ^ first_idx ^ 1);

		return true;
	}
	if (base == R_GBR && !(offset & 3) && offset >= 0 && offset < 0x100 << size) {
		if (reg != R_0)
			g(gen_mov(ctx, OP_SIZE_4, R_0, reg));
		gen_insn(INSN_MOV, size, 0, 0);
		gen_one(ARG_ADDRESS_1);
		gen_one(R_GBR);
		gen_eight(offset);
		gen_one(R_0);

		return true;
	}
#endif
#if defined(SUPPORTED_FP_X87)
	if (unlikely(reg_is_x87(reg))) {
		if (reg == R_ST0 && size <= OP_SIZE_8) {
			g(gen_address(ctx, base, offset, IMM_PURPOSE_STR_OFFSET, size));
			gen_insn(INSN_X87_FST, size, 0, 0);
			gen_address_offset();
			return true;
		}
		gen_insn(INSN_X87_FLD, OP_SIZE_10, 0, 0);
		gen_one(reg);
		g(gen_address(ctx, base, offset, IMM_PURPOSE_STR_OFFSET, size));
		gen_insn(INSN_X87_FSTP, size, 0, 0);
		gen_address_offset();
		return true;
	}
#endif
	g(gen_address(ctx, base, offset, reg_is_fp(reg) ? IMM_PURPOSE_VLDR_VSTR_OFFSET : IMM_PURPOSE_STR_OFFSET, size));
	gen_insn(INSN_MOV, size, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, reg));
	gen_address_offset();
	gen_one(reg);
	return true;
}

static bool attr_w gen_frame_store(struct codegen_context *ctx, unsigned size, frame_t slot, int64_t offset, unsigned reg)
{
	ajla_assert_lo(slot >= MIN_USEABLE_SLOT && slot < function_n_variables(ctx->fn), (file_line, "gen_frame_store: invalid slot: %lu >= %lu", (unsigned long)slot, (unsigned long)function_n_variables(ctx->fn)));
	if (slot_is_register(ctx, slot)) {
		if (unlikely(offset != 0))
			internal(file_line, "gen_frame_store: offset is non-zero: %"PRIdMAX"", (intmax_t)offset);
		g(gen_mov(ctx, !reg_is_fp(reg) ? OP_SIZE_NATIVE : size, ctx->registers[slot], reg));
		return true;
	}
	return gen_store_raw(ctx, size, R_FRAME, slot, offset, reg);
}

static unsigned gen_frame_target(struct codegen_context *ctx, frame_t slot_r, frame_t slot_na_1, frame_t slot_na_2, unsigned reg)
{
	if (slot_is_register(ctx, slot_r)) {
		short d = ctx->registers[slot_r];
		if (slot_na_1 != NO_FRAME_T && slot_is_register(ctx, slot_na_1) && ctx->registers[slot_na_1] == d)
			return reg;
		if (slot_na_2 != NO_FRAME_T && slot_is_register(ctx, slot_na_2) && ctx->registers[slot_na_2] == d)
			return reg;
		return d;
	}
	return reg;
}

static bool attr_w gen_frame_store_2(struct codegen_context *ctx, unsigned size, frame_t slot, int64_t offset, unsigned reg1, unsigned reg2)
{
	g(gen_frame_store(ctx, size, slot, offset + lo_word(size), reg1));
	g(gen_frame_store(ctx, size, slot, offset + hi_word(size), reg2));
	return true;
}

static bool attr_w gen_frame_store_imm_raw(struct codegen_context *ctx, unsigned size, frame_t slot, int64_t offset, int64_t imm)
{
	offset += (size_t)slot * slot_size;
	if (!ARCH_HAS_BWX)
		size = maximum(OP_SIZE_4, size);
#if !defined(R_CONST_IMM) || defined(ARCH_SH4)
	if (!is_direct_const(imm, IMM_PURPOSE_STORE_VALUE, size)) {
		g(gen_load_constant(ctx, R_SCRATCH_3, imm));
		g(gen_store_raw(ctx, size, R_FRAME, 0, offset, R_SCRATCH_3));
		return true;
	}
#endif
#if defined(ARCH_S390)
	if (size != OP_SIZE_1 && (offset < 0 || offset >= 4096)) {
		g(gen_load_constant(ctx, R_SCRATCH_3, imm));
		g(gen_store_raw(ctx, size, R_FRAME, 0, offset, R_SCRATCH_3));
		return true;
	}
#endif
	g(gen_address(ctx, R_FRAME, offset, IMM_PURPOSE_MVI_CLI_OFFSET, size));
	g(gen_imm(ctx, imm, IMM_PURPOSE_STORE_VALUE, size));
	gen_insn(INSN_MOV, size, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, ARG_IMM));
	gen_address_offset();
	gen_imm_offset();
	return true;
}

static bool attr_w gen_frame_store_imm(struct codegen_context *ctx, unsigned size, frame_t slot, int64_t offset, int64_t imm)
{
	ajla_assert_lo(slot >= MIN_USEABLE_SLOT && slot < function_n_variables(ctx->fn), (file_line, "gen_frame_store_imm: invalid slot: %lu >= %lu", (unsigned long)slot, (unsigned long)function_n_variables(ctx->fn)));
	if (slot_is_register(ctx, slot)) {
		if (unlikely(offset != 0))
			internal(file_line, "gen_frame_store_imm: offset is non-zero: %"PRIdMAX"", (intmax_t)offset);
		if (size == OP_SIZE_1)
			imm = ARCH_PREFERS_SX(size) ? (int64_t)(int8_t)imm : (int64_t)(uint8_t)imm;
		if (size == OP_SIZE_2)
			imm = ARCH_PREFERS_SX(size) ? (int64_t)(int16_t)imm : (int64_t)(uint16_t)imm;
		if (size == OP_SIZE_4)
			imm = ARCH_PREFERS_SX(size) ? (int64_t)(int32_t)imm : (int64_t)(uint32_t)imm;
		g(gen_load_constant(ctx, ctx->registers[slot], imm));
		return true;
	}
	return gen_frame_store_imm_raw(ctx, size, slot, offset, imm);
}

static bool attr_w gen_frame_store_imm_dual(struct codegen_context *ctx, frame_t slot, uintbig_t c)
{
	unsigned shift = (8U << OP_SIZE_NATIVE) - 1;
	int64_t c_low = c & (((uint64_t)2 << shift) - 1);
	int64_t c_high = c >> 1 >> shift;
#if defined(ARCH_ARM64)
	unsigned reg_low, reg_high;
	if (!c_low) {
		reg_low = R_ZR;
	} else {
		g(gen_load_constant(ctx, R_SCRATCH_1, c_low));
		reg_low = R_SCRATCH_1;
	}
	if (!c_high) {
		reg_high = R_ZR;
	} else {
		g(gen_load_constant(ctx, R_SCRATCH_2, c_high));
		reg_high = R_SCRATCH_2;
	}
	g(gen_frame_store_2(ctx, OP_SIZE_NATIVE, slot, 0, reg_low, reg_high));
	return true;
#endif
	g(gen_frame_store_imm_raw(ctx, OP_SIZE_NATIVE, slot, lo_word(OP_SIZE_NATIVE), c_low));
	g(gen_frame_store_imm_raw(ctx, OP_SIZE_NATIVE, slot, hi_word(OP_SIZE_NATIVE), c_high));
	return true;
}

static bool attr_w gen_frame_clear_raw(struct codegen_context *ctx, unsigned size, frame_t slot)
{
	g(gen_frame_store_imm_raw(ctx, size, slot, 0, 0));
	return true;
}

static bool attr_w gen_frame_clear(struct codegen_context *ctx, unsigned size, frame_t slot)
{
	g(gen_frame_store_imm(ctx, size, slot, 0, 0));
	if (slot_is_register(ctx, slot))
		g(spill(ctx, slot));
	return true;
}

#if defined(ARCH_M68K) || defined(ARCH_X86)
static bool attr_w gen_frame_set_cond(struct codegen_context *ctx, unsigned attr_unused size, unsigned cond, frame_t slot)
{
	size_t offset;
	unsigned writes_flags = 0;
#if defined(ARCH_M68K)
	writes_flags = 1;
#endif
	if (slot_is_register(ctx, slot)) {
		unsigned reg = ctx->registers[slot];
#if defined(ARCH_X86_32)
		if (reg >= 4) {
			gen_insn(INSN_SET_COND_PARTIAL, OP_SIZE_1, cond, writes_flags);
			gen_one(R_SCRATCH_1);
			gen_one(R_SCRATCH_1);

			g(gen_mov(ctx, OP_SIZE_1, reg, R_SCRATCH_1));
			return true;
		}
#endif
#if defined(ARCH_X86)
		if (cpu_test_feature(CPU_FEATURE_apx)) {
			gen_insn(INSN_SET_COND, OP_SIZE_8, cond, writes_flags);
			gen_one(reg);
			return true;
		}
#endif
		gen_insn(INSN_SET_COND_PARTIAL, OP_SIZE_1, cond, writes_flags);
		gen_one(reg);
		gen_one(reg);
		if (sizeof(ajla_flat_option_t) > 1)
			g(gen_mov(ctx, OP_SIZE_1, reg, reg));
		return true;
	}
	offset = (size_t)slot * slot_size;
	if (sizeof(ajla_flat_option_t) > 1) {
		gen_insn(INSN_SET_COND_PARTIAL, OP_SIZE_1, cond, writes_flags);
		gen_one(R_SCRATCH_1);
		gen_one(R_SCRATCH_1);

		g(gen_mov(ctx, OP_SIZE_1, R_SCRATCH_1, R_SCRATCH_1));

		g(gen_frame_store(ctx, log_2(sizeof(ajla_flat_option_t)), slot, 0, R_SCRATCH_1));
	} else {
		g(gen_address(ctx, R_FRAME, offset, IMM_PURPOSE_STR_OFFSET, OP_SIZE_1));
		gen_insn(INSN_SET_COND, OP_SIZE_1, cond, writes_flags);
		gen_address_offset();
	}
	return true;
}
#elif ARCH_HAS_FLAGS
static bool attr_w gen_frame_set_cond(struct codegen_context *ctx, unsigned size, unsigned cond, frame_t slot)
{
	unsigned target = gen_frame_target(ctx, slot, NO_FRAME_T, NO_FRAME_T, R_SCRATCH_1);
#if defined(ARCH_ARM64)
	goto gen_insn_set_cond;
#endif
#if defined(ARCH_POWER)
	if (cpu_test_feature(CPU_FEATURE_v31) || reg_is_cr(target))
		goto gen_insn_set_cond;
#endif
#if defined(ARCH_S390)
	if (Z) {
		if (cond == COND_A || cond == COND_G) {
			g(gen_load_constant(ctx, target, 0));
			g(gen_3address_alu(ctx, OP_SIZE_NATIVE, ALU_ADC, target, target, target, 0));
			goto do_store;
		}
		if (cond == COND_BE || cond == COND_LE) {
			g(gen_3address_alu(ctx, OP_SIZE_NATIVE, ALU_SBB, target, target, target, 0));
			g(gen_2address_alu1(ctx, OP_SIZE_NATIVE, ALU1_NEG, target, target, 0));
			goto do_store;
		}
	}
#endif
	if (!(ARCH_HAS_CMOV & 0x1)) {
		uint32_t label;
		g(gen_load_constant(ctx, target, 1));
		label = alloc_label(ctx, 0);
		if (unlikely(!label))
			return false;
		gen_insn(INSN_JMP_COND, i_size_cmp(size), cond, 0);
		gen_label_ref(label);
		g(gen_load_constant(ctx, target, 0));
		gen_label(label);
		goto do_store;
	}
	g(gen_load_constant(ctx, target, 1));
	g(gen_imm(ctx, 0, IMM_PURPOSE_CMOV, OP_SIZE_NATIVE));
	if (cond & COND_FP) {
		gen_insn(INSN_CMOV, OP_SIZE_NATIVE, cond ^ 1, 0);
	} else {
		gen_insn(size == OP_SIZE_8 ? INSN_CMOV_XCC : INSN_CMOV, OP_SIZE_NATIVE, cond ^ 1, 0);
	}
	gen_one(target);
	gen_one(target);
	gen_imm_offset();
do_store:
	g(gen_frame_store(ctx, log_2(sizeof(ajla_flat_option_t)), slot, 0, target));
	return true;

	goto gen_insn_set_cond;
gen_insn_set_cond:
	gen_insn(INSN_SET_COND, OP_SIZE_NATIVE, cond, 0);
	gen_one(target);
	goto do_store;
}
#endif

#if !ARCH_HAS_FLAGS
#if defined(ARCH_IA64) || defined(ARCH_SH4)
static bool attr_w gen_frame_cmp_imm_set_cond_reg(struct codegen_context *ctx, unsigned size, unsigned reg, int64_t imm, unsigned cond, frame_t slot_r)
{
	unsigned final_cond = COND_NE;
	g(gen_cmp_dest_reg(ctx, size, reg, (unsigned)-1, R_CMP_RESULT, imm, cond, &final_cond));
	g(gen_mov(ctx, OP_SIZE_NATIVE, R_SCRATCH_NA_1, R_CMP_RESULT));
	if (final_cond != COND_NE)
		g(gen_3address_alu_imm(ctx, i_size(log_2(sizeof(ajla_flat_option_t))), ALU_XOR, R_SCRATCH_NA_1, R_SCRATCH_NA_1, 1, 0));
	g(gen_frame_store(ctx, log_2(sizeof(ajla_flat_option_t)), slot_r, 0, R_SCRATCH_NA_1));

	return true;
}
#else
static bool attr_w gen_frame_cmp_imm_set_cond_reg(struct codegen_context *ctx, unsigned size, unsigned reg, int64_t imm, unsigned cond, frame_t slot_r)
{
	unsigned final_cond = COND_NE;
	unsigned dest_reg;
	dest_reg = gen_frame_target(ctx, slot_r, NO_FRAME_T, NO_FRAME_T, R_SCRATCH_NA_1);
	g(gen_cmp_dest_reg(ctx, size, reg, (unsigned)-1, dest_reg, imm, cond, &final_cond));
	if (final_cond != COND_NE)
		g(gen_3address_alu_imm(ctx, i_size(log_2(sizeof(ajla_flat_option_t))), ALU_XOR, dest_reg, dest_reg, 1, 0));
	g(gen_frame_store(ctx, log_2(sizeof(ajla_flat_option_t)), slot_r, 0, dest_reg));

	return true;
}
#endif
#endif

static bool attr_w gen_frame_load_cmp_set_cond(struct codegen_context *ctx, unsigned size, enum extend ex, frame_t slot, unsigned reg, unsigned cond, frame_t slot_r)
{
#if ARCH_HAS_FLAGS
	bool logical = COND_IS_LOGICAL(cond);
	g(gen_frame_load_cmp(ctx, size, logical, ex, false, slot, 0, false, reg));
	g(gen_frame_set_cond(ctx, size, cond, slot_r));
#else
	unsigned src_reg, dest_reg;
	unsigned final_cond = COND_NE;
	g(gen_frame_get(ctx, size, ex, slot, R_SCRATCH_NA_1, &src_reg));
	dest_reg = gen_frame_target(ctx, slot_r, NO_FRAME_T, NO_FRAME_T, R_SCRATCH_NA_1);
	g(gen_cmp_dest_reg(ctx, size, reg, src_reg, dest_reg, 0, cond, &final_cond));
	if (final_cond != COND_NE)
		g(gen_3address_alu_imm(ctx, i_size(log_2(sizeof(ajla_flat_option_t))), ALU_XOR, dest_reg, dest_reg, 1, 0));
	g(gen_frame_store(ctx, log_2(sizeof(ajla_flat_option_t)), slot_r, 0, dest_reg));
#endif
	return true;
}

static bool attr_w gen_frame_load_cmp_imm_set_cond(struct codegen_context *ctx, unsigned size, enum extend ex, frame_t slot, int64_t value, unsigned cond, frame_t slot_r)
{
#if ARCH_HAS_FLAGS
	bool logical = COND_IS_LOGICAL(cond);
#if defined(ARCH_S390)
	if (cond == COND_E)
		logical = true;
#endif
	g(gen_frame_load_cmp_imm(ctx, size, logical, ex, slot, 0, value));
	g(gen_frame_set_cond(ctx, size, cond, slot_r));
#else
	unsigned src_reg;
	g(gen_frame_get(ctx, size, ex, slot, R_SCRATCH_NA_1, &src_reg));
	g(gen_frame_cmp_imm_set_cond_reg(ctx, size, src_reg, value, cond, slot_r));
#endif
	return true;
}

static bool attr_w gen_spill_multiple(struct codegen_context *ctx, frame_t *v, size_t l)
{
	bool call_spill = false;
	size_t i;
	for (i = 0; i < l; i++) {
		if (ctx->spill_label && !reg_is_saved(ctx->registers[v[i]])) {
			call_spill = true;
			continue;
		}
		g(spill(ctx, v[i]));
	}
	if (call_spill) {
		gen_insn(INSN_CALL, 0, CALL_SPILL, 0);
		gen_label_ref(ctx->spill_label);
	}
	return true;
}

static bool attr_w gen_unspill_multiple(struct codegen_context *ctx, frame_t *v, size_t l)
{
	bool call_spill = false;
	size_t i;
	for (i = l; i--;) {
		if (ctx->unspill_label && !reg_is_saved(ctx->registers[v[i]])) {
			call_spill = true;
			continue;
		}
		g(unspill(ctx, v[i]));
	}
	if (call_spill) {
		gen_insn(INSN_CALL, 0, CALL_UNSPILL, 0);
		gen_label_ref(ctx->unspill_label);
	}
	return true;
}

static bool attr_w gen_spill_all(struct codegen_context *ctx)
{
	frame_t v, n_vars;
	bool call_spill = !!ctx->spill_label;

	for (v = MIN_USEABLE_SLOT; v < function_n_variables(ctx->fn); v++) {
		if (slot_is_register(ctx, v) && reg_is_x87(ctx->registers[v])) {
			call_spill = false;
			break;
		}
	}

	n_vars = 0;
	for (v = MIN_USEABLE_SLOT; v < function_n_variables(ctx->fn); v++) {
		if (!slot_is_register(ctx, v))
			continue;
		if (call_spill && !reg_is_saved(ctx->registers[v]))
			continue;
		if (!reg_is_x87(ctx->registers[v]))
			ctx->var_aux[n_vars++] = v;
	}
	g(gen_spill_multiple(ctx, ctx->var_aux, n_vars));

	if (call_spill) {
		gen_insn(INSN_CALL, 0, CALL_SPILL, 0);
		gen_label_ref(ctx->spill_label);
	}
	return true;
}

static bool attr_w gen_unspill_all(struct codegen_context *ctx)
{
	frame_t v, n_vars;

	bool call_unspill = !!ctx->unspill_label;

	for (v = MIN_USEABLE_SLOT; v < function_n_variables(ctx->fn); v++) {
		if (slot_is_register(ctx, v) && reg_is_x87(ctx->registers[v])) {
			call_unspill = false;
			break;
		}
	}

	n_vars = 0;
	for (v = MIN_USEABLE_SLOT; v < function_n_variables(ctx->fn); v++) {
		if (!slot_is_register(ctx, v))
			continue;
		if (call_unspill && !reg_is_saved(ctx->registers[v]))
			continue;
		if (!reg_is_x87(ctx->registers[v]))
			ctx->var_aux[n_vars++] = v;
	}
	g(gen_unspill_multiple(ctx, ctx->var_aux, n_vars));

	if (call_unspill) {
		gen_insn(INSN_CALL, 0, CALL_UNSPILL, 0);
		gen_label_ref(ctx->unspill_label);
	}

	return true;
}

static bool attr_w gen_spill_x87(struct codegen_context attr_unused *ctx)
{
#ifdef SUPPORTED_FP_X87
	size_t i;
	for (i = 0; i < ctx->x87_spill_l; i++) {
		frame_t v = ctx->x87_spill[i];
		const struct type *t = get_type_of_local(ctx, v);
		unsigned size = spill_size(t);
		g(gen_frame_store_x87_raw(ctx, INSN_X87_FSTP, size, v));
	}
#endif
	return true;
}

static bool attr_w gen_unspill_x87(struct codegen_context attr_unused *ctx)
{
#ifdef SUPPORTED_FP_X87
	size_t i = ctx->x87_spill_l;
	while (i--) {
		frame_t v = ctx->x87_spill[i];
		const struct type *t = get_type_of_local(ctx, v);
		unsigned size = spill_size(t);
		g(gen_frame_load_x87_raw(ctx, INSN_X87_FLD, size, 0, v));
	}
#endif
	return true;
}

static bool attr_w gen_upcall_start(struct codegen_context *ctx, unsigned offset, unsigned args, bool do_spill)
{
	unsigned idx;
	size_t attr_unused i;
	int attr_unused reg_to_push = -1;
	ajla_assert_lo(ctx->upcall_args == -1, (file_line, "gen_upcall_start: gen_upcall_end not called"));
	ajla_assert_lo(ctx->upcall_offset == -1, (file_line, "gen_upcall_start: gen_upcall_end not called"));
	ctx->upcall_args = (int)args;
	ctx->upcall_offset = (int)offset;
	idx = offset / sizeof(void *);
	ctx->upcall_hacked_abi = false;
	if (idx < 32 && (hacked_upcall_map >> idx) & 1)
		ctx->upcall_hacked_abi = true;

	if (do_spill) {
		if (ctx->spill_label) {
			gen_insn(INSN_CALL, 0, CALL_SPILL, 0);
			gen_label_ref(ctx->spill_label);
			goto spill_x87;
		}
#if (defined(ARCH_X86_64) || defined(ARCH_X86_X32)) && !defined(ARCH_X86_WIN_ABI)
		for (i = 0; i < ctx->need_spill_l; i++) {
			unsigned reg = ctx->registers[ctx->need_spill[i]];
			if (reg_is_fp(reg))
				g(spill(ctx, ctx->need_spill[i]));
		}
		ctx->n_pushes = 0;
		for (i = 0; i < ctx->need_spill_l; i++) {
			unsigned reg = ctx->registers[ctx->need_spill[i]];
			if (!reg_is_fp(reg)) {
				if (ctx->upcall_hacked_abi && !reg_is_saved(reg))
					continue;
				if (reg_to_push < 0) {
					reg_to_push = reg;
				} else {
					g(gen_x86_push2(ctx, reg_to_push, reg, true));
					reg_to_push = -1;
				}
				ctx->n_pushes++;
			}
		}
		if (ctx->n_pushes & 1) {
			g(gen_x86_push2(ctx, reg_to_push, R_CX, true));
		}
#else
		g(gen_spill_multiple(ctx, ctx->need_spill, ctx->need_spill_l));
#endif
spill_x87:
		g(gen_spill_x87(ctx));
	}
	return true;
}

static bool attr_w gen_upcall_end(struct codegen_context *ctx, unsigned attr_unused offset, unsigned attr_unused args, bool do_unspill)
{
	size_t attr_unused i;
	int attr_unused reg_to_pop = -1;
	ajla_assert_lo(ctx->upcall_args == (int)args, (file_line, "gen_upcall_end: gen_upcall_start args mismatch: %d != %d", ctx->upcall_args, (int)args));
	ajla_assert_lo(ctx->upcall_offset == (int)offset, (file_line, "gen_upcall_end: gen_upcall_start offset mismatch: %d != %d", ctx->upcall_offset, (int)offset));

	if (do_unspill) {
		g(gen_unspill_x87(ctx));
		if (ctx->unspill_label) {
			gen_insn(INSN_CALL, 0, CALL_UNSPILL, 0);
			gen_label_ref(ctx->unspill_label);
			goto upcall_end;
		}
#if (defined(ARCH_X86_64) || defined(ARCH_X86_X32)) && !defined(ARCH_X86_WIN_ABI)
		if (ctx->n_pushes & 1) {
			reg_to_pop = R_CX;
		}
		for (i = ctx->need_spill_l; i--;) {
			unsigned reg = ctx->registers[ctx->need_spill[i]];
			if (!reg_is_fp(reg)) {
				if (ctx->upcall_hacked_abi && !reg_is_saved(reg))
					continue;
				if (reg_to_pop < 0) {
					reg_to_pop = reg;
				} else {
					g(gen_x86_pop2(ctx, reg_to_pop, reg, true));
					reg_to_pop = -1;
				}
			}
		}
		ajla_assert_lo(reg_to_pop == -1, (file_line, "gen_upcall_end: reg_to_pop mismatch"));
		for (i = ctx->need_spill_l; i--;) {
			unsigned reg = ctx->registers[ctx->need_spill[i]];
			if (reg_is_fp(reg))
				g(unspill(ctx, ctx->need_spill[i]));
		}
#else
		g(gen_unspill_multiple(ctx, ctx->need_spill, ctx->need_spill_l));
#endif
	}
upcall_end:
	ctx->upcall_args = -1;
	ctx->upcall_offset = -1;
	ctx->upcall_hacked_abi = false;
	return true;
}

static bool attr_w gen_memcpy_raw(struct codegen_context *ctx, unsigned dest_base, int64_t dest_offset, unsigned src_base, int64_t src_offset, size_t size, size_t align, bool attr_unused can_modify_dest, bool do_spill)
{
	unsigned step_bits;
	bool need_vzeroupper = false;
	if (!size)
		return true;
#if 0
	goto call_memcpy;
#endif
	if (!ARCH_HAS_BWX) {
		if (align < 4 || (size & 3))
			goto call_memcpy;
	}
#if defined(ARCH_S390)
	if (size <= 0x100 && dest_offset >= 0 && dest_offset < 0x1000 && src_offset >= 0 && src_offset < 0x1000) {
		gen_insn(INSN_MEMCPY, 0, 0, 0);
		gen_one(ARG_ADDRESS_1);
		gen_one(dest_base);
		gen_eight(dest_offset);
		gen_one(ARG_ADDRESS_1);
		gen_one(src_base);
		gen_eight(src_offset);
		gen_one(ARG_IMM);
		gen_eight(size);
		return true;
	}
#endif
	step_bits = OP_SIZE_NATIVE;
	if (UNALIGNED_TRAP)
		step_bits = minimum(step_bits, log_2(align));
#if defined(ARCH_ARM64)
	step_bits = OP_SIZE_16;
	if (likely(cpu_test_feature(CPU_FEATURE_neon)))
		step_bits = OP_SIZE_32;
#endif
#if defined(ARCH_X86)
	if (cpu_test_feature(CPU_FEATURE_sse))
		step_bits = OP_SIZE_16;
	if (cpu_test_feature(CPU_FEATURE_avx))
		step_bits = OP_SIZE_32;
	if (cpu_test_feature(CPU_FEATURE_avx512))
		step_bits = OP_SIZE_64;
#endif
	if (size <= 0x10 || size >> step_bits <= INLINE_COPY_STEPS) {
#if defined(ARCH_M68K)
		bool inc_src = false;
		bool inc_dest = false;
		if ((R_IS_A(src_base) || src_base == R_PCN) && R_IS_D(dest_base)) {
			g(gen_address_register(ctx, dest_base, &dest_base));
		} else if (R_IS_D(src_base) && R_IS_A(dest_base)) {
			g(gen_address_register(ctx, src_base, &src_base));
		}
		if (R_IS_A(src_base) && !reg_is_saved(src_base) && size > 0x10) {
			g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, src_base, src_base, src_offset, 0));
			src_offset = 0;
			inc_src = true;
		}
		if (R_IS_A(dest_base) && (!reg_is_saved(dest_base) || can_modify_dest) && size > 0x10) {
			g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, dest_base, dest_base, dest_offset, 0));
			dest_offset = 0;
			inc_dest = true;
		}
#endif
		while (size) {
			unsigned attr_unused reg;
			unsigned this_step;
			unsigned this_op_size;
			unsigned in_op_size;
			bool attr_unused x86_unaligned = false;
#if defined(ARCH_ARM)
#if defined(ARCH_ARM64)
			if (size >= 2U << OP_SIZE_16 && cpu_test_feature(CPU_FEATURE_neon) && src_base != R_PCN) {
				g(gen_address(ctx, src_base, src_offset, IMM_PURPOSE_LDP_STP_OFFSET, OP_SIZE_16));
				gen_insn(INSN_LDP, OP_SIZE_16, 0, 0);
				gen_one(FR_SCRATCH_1);
				gen_one(FR_SCRATCH_2);
				gen_address_offset();

				g(gen_address(ctx, dest_base, dest_offset, IMM_PURPOSE_LDP_STP_OFFSET, OP_SIZE_16));
				gen_insn(INSN_STP, OP_SIZE_16, 0, 0);
				gen_address_offset();
				gen_one(FR_SCRATCH_1);
				gen_one(FR_SCRATCH_2);

				size -= 2U << OP_SIZE_16;
				src_offset += 2U << OP_SIZE_16;
				dest_offset += 2U << OP_SIZE_16;

				continue;
			}
#endif
			if (size >= 2U << OP_SIZE_NATIVE && src_base != R_PCN
#if defined(ARCH_ARM32)
				&& align >= 1U << OP_SIZE_NATIVE && ARM_T2
#endif
			) {
				g(gen_address(ctx, src_base, src_offset, IMM_PURPOSE_LDP_STP_OFFSET, OP_SIZE_NATIVE));
				gen_insn(INSN_LDP, OP_SIZE_NATIVE, 0, 0);
				gen_one(R_SCRATCH_NA_1);
				gen_one(R_CONST_IMM);
				gen_address_offset();

				g(gen_address(ctx, dest_base, dest_offset, IMM_PURPOSE_LDP_STP_OFFSET, OP_SIZE_NATIVE));
				gen_insn(INSN_STP, OP_SIZE_NATIVE, 0, 0);
				gen_address_offset();
				gen_one(R_SCRATCH_NA_1);
				gen_one(R_CONST_IMM);

				size -= 2U << OP_SIZE_NATIVE;
				src_offset += 2U << OP_SIZE_NATIVE;
				dest_offset += 2U << OP_SIZE_NATIVE;

				continue;
			}
#endif
			reg = R_SCRATCH_1;
#if defined(ARCH_X86)
			if (size >= 64 && cpu_test_feature(CPU_FEATURE_avx512)) {
				x86_unaligned = align < 64;
				this_step = 64;
				reg = FR_SCRATCH_16;
				if (reg < R_XMM16)
					need_vzeroupper = true;
			} else if (size >= 32 && ARCH_HAS_32_FP_REGS) {
				x86_unaligned = align < 32;
				this_step = 32;
				reg = FR_SCRATCH_16;
				if (reg < R_XMM16)
					need_vzeroupper = true;
			} else if (size >= 32 && cpu_test_feature(CPU_FEATURE_avx)) {
				x86_unaligned = align < 32;
				this_step = 32;
				reg = FR_SCRATCH_1;
				need_vzeroupper = true;
			} else if (size >= 16 && cpu_test_feature(CPU_FEATURE_sse)) {
				x86_unaligned = align < 16;
				this_step = 16;
				reg = FR_SCRATCH_1;
			} else
#endif
			if (size >= 8 && OP_SIZE_NATIVE >= OP_SIZE_8)
				this_step = 8;
			else if (size >= 4)
				this_step = 4;
			else if (size >= 2)
				this_step = 2;
			else
				this_step = 1;
			if (UNALIGNED_TRAP)
				this_step = minimum(this_step, align);
			this_op_size = log_2(this_step);

#if defined(ARCH_M68K)
			if (R_IS_A(dest_base) && R_IS_A(src_base)) {
				gen_insn(INSN_MOV, this_op_size, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, ARG_ADDRESS_1));
				if (inc_dest) {
					gen_one(ARG_ADDRESS_1_POST_I);
					gen_one(dest_base);
					gen_eight(this_step);
				} else {
					gen_one(ARG_ADDRESS_1);
					gen_one(dest_base);
					gen_eight(dest_offset);
				}
				if (inc_src) {
					gen_one(ARG_ADDRESS_1_POST_I);
					gen_one(src_base);
					gen_eight(this_step);
				} else {
					gen_one(ARG_ADDRESS_1);
					gen_one(src_base);
					gen_eight(src_offset);
				}
				goto next_unit;
			}
#endif
			in_op_size = this_op_size;
#if defined(ARCH_ARM64)
			if (src_base == R_PCN)
				in_op_size = maximum(in_op_size, OP_SIZE_4);
#endif
			if (ARCH_REQUIRES_MOV_MASK(in_op_size)) {
				g(gen_address(ctx, src_base, src_offset, IMM_PURPOSE_LDR_OFFSET, in_op_size));
				gen_insn(INSN_MOV_MASK, OP_SIZE_NATIVE, in_op_size == OP_SIZE_1 ? MOV_MASK_0_8 : MOV_MASK_0_16, MOV_WRITES_FLAGS(reg, ARG_ADDRESS_1));
				gen_one(reg);
				gen_one(reg);
				gen_address_offset();
			} else {
				g(gen_address(ctx, src_base, src_offset, ARCH_PREFERS_SX(in_op_size) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, in_op_size));
				gen_insn(ARCH_PREFERS_SX(in_op_size) ? INSN_MOVSX : INSN_MOV, in_op_size, x86_unaligned, MOV_WRITES_FLAGS(reg, ARG_ADDRESS_1));
				gen_one(reg);
				gen_address_offset();
			}
			g(gen_address(ctx, dest_base, dest_offset, IMM_PURPOSE_STR_OFFSET, this_op_size));
			gen_insn(INSN_MOV, this_op_size, x86_unaligned, MOV_WRITES_FLAGS(ARG_ADDRESS_1, reg));
			gen_address_offset();
			gen_one(reg);

			goto next_unit;
next_unit:
			size -= this_step;
			src_offset += this_step;
			dest_offset += this_step;
		}
		if (need_vzeroupper)
			gen_insn(INSN_VZEROUPPER, 0, 0, 0);
		return true;
	}

call_memcpy:
#if defined(ARCH_X86)
	if (cpu_test_feature(CPU_FEATURE_erms)) {
		g(gen_x86_push2(ctx, R_DI, R_SI, true));

		if (unlikely(R_DI == src_base)) {
			if (unlikely(R_SI == dest_base))
				internal(file_line, "gen_memcpy_raw: swapped registers: %u, %u", src_base, dest_base);
			g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, R_SI, src_base, src_offset, 0));
		}

		g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, R_DI, dest_base, dest_offset, 0));

		if (R_DI != src_base) {
			g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, R_SI, src_base, src_offset, 0));
		}

		g(gen_load_constant(ctx, R_CX, size));

		gen_insn(INSN_MEMCPY, 0, 0, 0);
		gen_one(ARG_ADDRESS_1_POST_I);
		gen_one(R_DI);
		gen_eight(0);
		gen_one(ARG_ADDRESS_1_POST_I);
		gen_one(R_SI);
		gen_eight(0);
		gen_one(R_CX);

		g(gen_x86_pop2(ctx, R_SI, R_DI, true));

		return true;
	}
#endif

	g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, mem_copy), 3, do_spill));
	if (unlikely(R_ARG0 == src_base)) {
		if (unlikely(R_ARG1 == dest_base))
			internal(file_line, "gen_memcpy_raw: swapped registers: %u, %u", src_base, dest_base);
		g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, R_ARG1, src_base, src_offset, 0));
		g(gen_upcall_argument(ctx, 1));
	}

	g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, R_ARG0, dest_base, dest_offset, 0));
	g(gen_upcall_argument(ctx, 0));

	if (R_ARG0 != src_base) {
		g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, R_ARG1, src_base, src_offset, 0));
		g(gen_upcall_argument(ctx, 1));
	}

	g(gen_load_constant(ctx, R_ARG2, size));
	g(gen_upcall_argument(ctx, 2));

	g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, mem_copy), 3, do_spill));

	return true;
}

static bool attr_w gen_memcpy_to_slot(struct codegen_context *ctx, frame_t dest_slot, unsigned src_base, int64_t src_offset)
{
	const struct type *t = get_type_of_local(ctx, dest_slot);
	unsigned size = spill_size(t);
	short dest_reg = ctx->registers[dest_slot];
	if (dest_reg >= 0) {
		g(gen_load_raw(ctx, size, size == i_size(size) ? garbage : native, src_base, 0, src_offset, false, dest_reg));
		return true;
	}
	g(gen_memcpy_raw(ctx, R_FRAME, (size_t)dest_slot * slot_size, src_base, src_offset, t->size, t->align, false, true));
	return true;
}

static bool attr_w gen_memcpy_from_slot(struct codegen_context *ctx, unsigned dest_base, int64_t dest_offset, frame_t src_slot)
{
	const struct type *t = get_type_of_local(ctx, src_slot);
	short src_reg = ctx->registers[src_slot];
	if (src_reg >= 0) {
		unsigned size = spill_size(t);
		g(gen_store_raw(ctx, size, dest_base, 0, dest_offset, src_reg));
		return true;
	}
	g(gen_memcpy_raw(ctx, dest_base, dest_offset, R_FRAME, (size_t)src_slot * slot_size, t->size, t->align, false, true));
	return true;
}

static bool attr_w gen_memcpy_slots(struct codegen_context *ctx, frame_t dest_slot, frame_t src_slot)
{
	const struct type *t = get_type_of_local(ctx, src_slot);
	short dest_reg = ctx->registers[dest_slot];
	short src_reg = ctx->registers[src_slot];
	if (dest_slot == src_slot)
		return true;
	if (dest_reg >= 0 && src_reg >= 0) {
		unsigned size = spill_size(t);
		g(gen_mov(ctx, reg_is_fp(src_reg) ? size : OP_SIZE_NATIVE, dest_reg, src_reg));
		return true;
	}
	if (dest_reg >= 0) {
		unsigned size = spill_size(t);
		g(gen_frame_load(ctx, size, garbage, src_slot, 0, false, dest_reg));
		return true;
	}
	if (src_reg >= 0) {
		unsigned size = spill_size(t);
		g(gen_frame_store(ctx, size, dest_slot, 0, src_reg));
		return true;
	}
	g(gen_memcpy_raw(ctx, R_FRAME, (size_t)dest_slot * slot_size, R_FRAME, (size_t)src_slot * slot_size, t->size, maximum(slot_size, t->align), false, true));
	return true;
}

static bool attr_w gen_clear_bitmap(struct codegen_context *ctx, int64_t additional_offset, unsigned dest_base, int64_t dest_offset, frame_t bitmap_slots)
{
#if defined(ARCH_S390)
	if (bitmap_slots * slot_size > 8 && (size_t)bitmap_slots * slot_size <= 0x100) {
		if (likely(dest_offset < 0) || dest_offset >= 0x1000) {
			g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, R_SCRATCH_1, dest_base, dest_offset, 0));
			dest_base = R_SCRATCH_1;
			dest_offset = 0;
		}

		gen_insn(INSN_MEMSET, 0, 0, 0);
		gen_one(ARG_ADDRESS_1);
		gen_one(dest_base);
		gen_eight(dest_offset);
		gen_one(ARG_IMM);
		gen_eight((size_t)bitmap_slots * slot_size);
		gen_one(ARG_IMM);
		gen_eight(0);

		return true;
	}
#endif
#if defined(ARCH_M68K)
	if (bitmap_slots >= 3 && bitmap_slots <= INLINE_BITMAP_SLOTS) {
		frame_t i;
		g(gen_3address_alu_imm(ctx, OP_SIZE_ADDRESS, ALU_ADD, R_SCRATCH_A, dest_base, dest_offset, 0));
		for (i = 0; i < bitmap_slots; i++) {
			gen_insn(INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1_POST_I, ARG_IMM));
			gen_one(ARG_ADDRESS_1_POST_I);
			gen_one(R_SCRATCH_A);
			gen_eight(4);
			gen_one(ARG_IMM);
			gen_eight(0);
		}
		return true;
	}
#endif
#if defined(ARCH_SH4)
	if (bitmap_slots >= 2 && bitmap_slots <= INLINE_BITMAP_SLOTS) {
		frame_t i;
		g(gen_3address_alu_imm(ctx, OP_SIZE_ADDRESS, ALU_ADD, R_SCRATCH_2, dest_base, dest_offset + (bitmap_slots << OP_SIZE_SLOT), 0));
		g(gen_load_constant(ctx, R_SCRATCH_1, 0));
		for (i = 0; i < bitmap_slots; i++) {
			gen_insn(INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1_PRE_I, ARG_IMM));
			gen_one(ARG_ADDRESS_1_PRE_I);
			gen_one(R_SCRATCH_2);
			gen_eight(-(1 << OP_SIZE_SLOT));
			gen_one(R_SCRATCH_1);
		}
		return true;
	}
#endif
	if (bitmap_slots <= INLINE_BITMAP_SLOTS) {
		bool attr_unused scratch_1_zeroed = false;
		bool attr_unused scratch_2_zeroed = false;
		size_t bitmap_length = (size_t)bitmap_slots * slot_size;
		size_t clear_offset = 0;
		additional_offset += dest_offset;
		while (clear_offset < bitmap_length) {
			size_t len = bitmap_length - clear_offset;
			if (len > frame_align)
				len = frame_align;
			if (additional_offset)
				len = minimum(len, (uint64_t)additional_offset & -(uint64_t)additional_offset);
#if defined(ARCH_ARM32) || defined(ARCH_S390)
			len = minimum(len, 2U << OP_SIZE_NATIVE);
			if (len == 2U << OP_SIZE_NATIVE) {
				if (!scratch_1_zeroed) {
					g(gen_load_constant(ctx, R_SCRATCH_1, 0));
					scratch_1_zeroed = true;
				}
#if defined(ARCH_ARM32)
				if (ARM_T2) {
					g(gen_address(ctx, dest_base, dest_offset + clear_offset, IMM_PURPOSE_LDP_STP_OFFSET, OP_SIZE_NATIVE));
					gen_insn(INSN_STP, OP_SIZE_NATIVE, 0, 0);
					gen_address_offset();
					gen_one(R_SCRATCH_1);
					gen_one(R_SCRATCH_1);
					goto next_loop;
				}
#endif
				if (!scratch_2_zeroed) {
					g(gen_load_constant(ctx, R_SCRATCH_2, 0));
					scratch_2_zeroed = true;
				}
				g(gen_address(ctx, dest_base, dest_offset + clear_offset, IMM_PURPOSE_LDP_STP_OFFSET, OP_SIZE_NATIVE));
				gen_insn(INSN_STP, OP_SIZE_NATIVE, 0, 0);
				gen_address_offset();
				gen_one(R_SCRATCH_1);
				gen_one(R_SCRATCH_2);
				goto next_loop;
			}
#elif defined(ARCH_ARM64)
			len = minimum(len, 1U << OP_SIZE_16);
			if (len == 1U << OP_SIZE_16) {
				g(gen_address(ctx, dest_base, dest_offset + clear_offset, IMM_PURPOSE_LDP_STP_OFFSET, OP_SIZE_8));
				g(gen_imm(ctx, 0, IMM_PURPOSE_STORE_VALUE, OP_SIZE_8));
				gen_insn(INSN_STP, OP_SIZE_NATIVE, 0, 0);
				gen_address_offset();
				gen_imm_offset();
				gen_imm_offset();
				goto next_loop;
			}
#elif defined(ARCH_X86)
			len = minimum(len, 1U << OP_SIZE_16);
			if (len == 1U << OP_SIZE_16 && cpu_test_feature(CPU_FEATURE_sse)) {
				if (!scratch_2_zeroed) {
					g(gen_3address_alu(ctx, OP_SIZE_16, ALU_XOR, FR_SCRATCH_1, FR_SCRATCH_1, FR_SCRATCH_1, 0));
					scratch_2_zeroed = true;
				}
				g(gen_address(ctx, dest_base, dest_offset + clear_offset, IMM_PURPOSE_VLDR_VSTR_OFFSET, OP_SIZE_16));
				gen_insn(INSN_MOV, OP_SIZE_16, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, FR_SCRATCH_1));
				gen_address_offset();
				gen_one(FR_SCRATCH_1);
				goto next_loop;
			}
#endif
			len = minimum(len, 1U << OP_SIZE_NATIVE);
			len = (size_t)1 << high_bit(len);
#if defined(ARCH_ARM32) || defined(ARCH_S390) || defined(ARCH_X86)
			if (!scratch_1_zeroed) {
				g(gen_load_constant(ctx, R_SCRATCH_1, 0));
				scratch_1_zeroed = true;
			}
			g(gen_address(ctx, dest_base, dest_offset + clear_offset, IMM_PURPOSE_STR_OFFSET, log_2(len)));
			gen_insn(INSN_MOV, log_2(len), 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, R_SCRATCH_1));
			gen_address_offset();
			gen_one(R_SCRATCH_1);
#else
			g(gen_address(ctx, dest_base, dest_offset + clear_offset, IMM_PURPOSE_STR_OFFSET, log_2(len)));
			g(gen_imm(ctx, 0, IMM_PURPOSE_STORE_VALUE, log_2(len)));
			gen_insn(INSN_MOV, log_2(len), 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, ARG_IMM));
			gen_address_offset();
			gen_imm_offset();
#endif
			goto next_loop;
next_loop:
			clear_offset += len;
			additional_offset += len;
		}
		return true;
	}
#if defined(ARCH_X86)
	if (cpu_test_feature(CPU_FEATURE_erms)) {
		g(gen_x86_push(ctx, R_DI, true));

		g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, R_DI, dest_base, dest_offset, 0));

		g(gen_load_constant(ctx, R_CX, (size_t)bitmap_slots * slot_size));

		g(gen_3address_alu(ctx, OP_SIZE_4, ALU_XOR, R_AX, R_AX, R_AX, 0));

		gen_insn(INSN_MEMSET, 0, 0, 0);
		gen_one(ARG_ADDRESS_1_POST_I);
		gen_one(R_DI);
		gen_eight(0);
		gen_one(R_CX);
		gen_one(R_AX);

		g(gen_x86_pop(ctx, R_DI, true));

		return true;
	}
#endif
	g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, mem_clear), 2, true));

	g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, R_ARG0, dest_base, dest_offset, 0));
	g(gen_upcall_argument(ctx, 0));

	g(gen_load_constant(ctx, R_ARG1, (size_t)bitmap_slots * slot_size));
	g(gen_upcall_argument(ctx, 1));

	g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, mem_clear), 2, true));

	return true;
}

static bool attr_w load_function_offset(struct codegen_context *ctx, unsigned dest, size_t fn_offset)
{
	g(gen_load_raw(ctx, OP_SIZE_ADDRESS, zero_x, R_FRAME, 0, frame_offs(function), false, dest));

	g(gen_address(ctx, dest, fn_offset, IMM_PURPOSE_LDR_OFFSET, OP_SIZE_ADDRESS));
	gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, MOV_WRITES_FLAGS(dest, ARG_ADDRESS_1));
	gen_one(dest);
	gen_address_offset();

	return true;
}

static bool attr_w gen_claim_range(struct codegen_context *ctx, unsigned size, frame_t slot, unsigned target, uint64_t low, uint64_t high)
{
	unsigned size_reg;
	ajla_assert_lo(slot >= MIN_USEABLE_SLOT && slot < function_n_variables(ctx->fn), (file_line, "gen_claim_range: invalid slot: %lu >= %lu", (unsigned long)slot, (unsigned long)function_n_variables(ctx->fn)));

	size_reg = size;
	if (!ARCH_PARTIAL_ALU(size_reg))
		size_reg = OP_SIZE_NATIVE;

	gen_insn(INSN_CLAIM_RANGE, size_reg, 0, 0);
	gen_one(target);
	gen_one(ARG_IMM);
	gen_eight(low);
	gen_one(ARG_IMM);
	gen_eight(high);

	if (slot_is_register(ctx, slot)) {
		if (unlikely(target != (uint8_t)ctx->registers[slot])) {
			gen_insn(INSN_CLAIM_RANGE, size_reg, 0, 0);
			gen_one(ctx->registers[slot]);
			gen_one(ARG_IMM);
			gen_eight(low);
			gen_one(ARG_IMM);
			gen_eight(high);
		}
		return true;
	}

	gen_insn(INSN_CLAIM_RANGE, size, 0, 0);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_FRAME);
	gen_eight((size_t)slot * slot_size);
	gen_one(ARG_IMM);
	gen_eight(low);
	gen_one(ARG_IMM);
	gen_eight(high);

	return true;
}
