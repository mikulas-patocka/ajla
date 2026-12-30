/*
 * Copyright (C) 2024 - 2026 Mikulas Patocka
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

#if defined(ARCH_PARISC64)
#define PA_20				1
#else
#define PA_20				cpu_test_feature(CPU_FEATURE_pa20_32bit)
#endif

#if defined(ARCH_PARISC64)
#define ARCH_PARISC_USE_STUBS
#elif defined(__hpux)
#define ARCH_PARISC_USE_STUBS
#endif

#if defined(ARCH_PARISC64)
#define OP_SIZE_NATIVE			OP_SIZE_8
#else
#define OP_SIZE_NATIVE			(PA_20 && cpu_test_feature(CPU_FEATURE_pa20) ? OP_SIZE_8 : OP_SIZE_4)
#endif

#ifdef ARCH_PARISC32
#define OP_SIZE_ADDRESS			OP_SIZE_4
#else
#define OP_SIZE_ADDRESS			OP_SIZE_8
#endif

#define JMP_LIMIT			JMP_EXTRA_LONG

#define UNALIGNED_TRAP			1

#define MOV_WRITES_FLAGS(dest, src)	0
#define ALU_WRITES_FLAGS(size, alu, is_mem, is_imm, imm)	(!(is_imm) && ((alu) == ALU_ADC || (alu) == ALU_SUB || (alu) == ALU_SBB) ? 3 : 0)
#define ALU1_WRITES_FLAGS(alu)		((alu) == ALU1_NEG ? 3 : 0)
#define ROT_WRITES_FLAGS(alu, size, im)	0
#define COND_IS_LOGICAL(cond)		0

#define ARCH_PARTIAL_ALU(size)		0
#define ARCH_IS_3ADDRESS(alu, f)	1
#define ARCH_IS_3ADDRESS_IMM(alu, f)	1
#define ARCH_IS_3ADDRESS_ROT(alu, size)	1
#define ARCH_IS_3ADDRESS_ROT_IMM(alu)	1
#define ARCH_IS_2ADDRESS(alu)		1
#define ARCH_IS_3ADDRESS_FP		1
#define ARCH_HAS_JMP_REG(cond, reg)	1
#define ARCH_HAS_JMP_2REGS(cond)	1
#define ARCH_HAS_DELAY_SLOTS(insn)	0
#define ARCH_HAS_FUSED_MEMORY_ACCESSES	0
#define ARCH_HAS_FLAGS			0
#define ARCH_SUPPORTS_TRAPS(size)	((size) == OP_SIZE_4 || (size) == OP_SIZE_8)
#define ARCH_TRAP_BEFORE		0
#define ARCH_PREFERS_SX(size)		0
#define ARCH_REQUIRES_MOV_MASK(size)	0
#define ARCH_HAS_BWX			1
#define ARCH_HAS_MUL			0
#define ARCH_HAS_DIV			0
#define ARCH_HAS_ANDN			1
#define ARCH_HAS_2REG_M(st, fp, sz, sh, im)	((!(st) || (fp)) && !(im) && (!(sh) || (sz) == (sh)))
#define ARCH_HAS_BTX(btx, size, cnst)	(((btx) == BTX_BTS || (btx) == BTX_BTR || (btx) == BTX_BTEXT) && (((size) >= OP_SIZE_4)))
#define ARCH_HAS_SHIFTED_ADD(bits)	((bits) <= 3)
#define ARCH_HAS_CMOV			0x38
#define ARCH_SHIFT_SIZE			OP_SIZE_4
#define ARCH_BOOL_SIZE			OP_SIZE_NATIVE
#define ARCH_HAS_FP_GP_MOV(size)	0
#define ARCH_HAS_PC_RELATIVE_ADDRESSING	0
#define ARCH_NEEDS_BARRIER		0
#define ARCH_HAS_BITWISE_BOOL		0
#define ARCH_SPILL_FUNCTION(gr, fr)	((gr) + (fr) >= 4)

#define i_size(size)			OP_SIZE_NATIVE
#define i_size_rot(size)		maximum(size, OP_SIZE_4)
#define i_size_cmp(size)		maximum(size, OP_SIZE_4)

#define R_ZERO		0x00
#define R_1		0x01
#define R_LR		0x02
#define R_3		0x03
#define R_4		0x04
#define R_5		0x05
#define R_6		0x06
#define R_7		0x07
#define R_8		0x08
#define R_9		0x09
#define R_10		0x0a
#define R_11		0x0b
#define R_12		0x0c
#define R_13		0x0d
#define R_14		0x0e
#define R_15		0x0f
#define R_16		0x10
#define R_17		0x11
#define R_18		0x12
#define R_19		0x13
#define R_20		0x14
#define R_21		0x15
#define R_22		0x16
#define R_23		0x17
#define R_24		0x18
#define R_25		0x19
#define R_26		0x1a
#define R_DP		0x1b
#define R_RET0		0x1c
#define R_RET1		0x1d
#define R_SP		0x1e
#define R_31		0x1f

#define R_FSTATUS	0x40
#define R_F4		0x48
#define R_F4R		0x49
#define R_F5		0x4a
#define R_F5R		0x4b
#define R_F6		0x4c
#define R_F6R		0x4d
#define R_F7		0x4e
#define R_F7R		0x4f
#define R_F8		0x50
#define R_F8R		0x51
#define R_F9		0x52
#define R_F9R		0x53
#define R_F10		0x54
#define R_F10R		0x55
#define R_F11		0x56
#define R_F11R		0x57
#define R_F12		0x58
#define R_F12R		0x59
#define R_F13		0x5a
#define R_F13R		0x5b
#define R_F14		0x5c
#define R_F14R		0x5d
#define R_F15		0x5e
#define R_F15R		0x5f
#define R_F16		0x60
#define R_F16R		0x61
#define R_F17		0x62
#define R_F17R		0x63
#define R_F18		0x64
#define R_F18R		0x65
#define R_F19		0x66
#define R_F19R		0x67
#define R_F20		0x68
#define R_F20R		0x69
#define R_F21		0x6a
#define R_F21R		0x6b
#define R_F22		0x6c
#define R_F22R		0x6d
#define R_F23		0x6e
#define R_F23R		0x6f
#define R_F24		0x70
#define R_F24R		0x71
#define R_F25		0x72
#define R_F25R		0x73
#define R_F26		0x74
#define R_F26R		0x75
#define R_F27		0x76
#define R_F27R		0x77
#define R_F28		0x78
#define R_F28R		0x79
#define R_F29		0x7a
#define R_F29R		0x7b
#define R_F30		0x7c
#define R_F30R		0x7d
#define R_F31		0x7e
#define R_F31R		0x7f

#define R_MAX		0x80

#define R_FRAME		R_3
#define R_UPCALL	R_4
#define R_TIMESTAMP	R_5

#define R_SCRATCH_1	R_26
#define R_SCRATCH_2	R_25
#define R_SCRATCH_3	R_24
#define R_SCRATCH_4	R_SAVED_2

#define R_SCRATCH_NA_1	R_LR
#ifdef HAVE_BITWISE_FRAME
#define R_SCRATCH_NA_2	R_21
#define R_SCRATCH_NA_3	R_20
#endif
#define R_CMP_RESULT	R_1

#define R_CG_SCRATCH	R_31

#define R_SAVED_1	R_6
#define R_SAVED_2	R_7

#define R_ARG0		R_26
#define R_ARG1		R_25
#define R_ARG2		R_24
#define R_ARG3		R_23
#define R_RET_IP	R_SCRATCH_2

#define R_CONST_IMM	R_1
#define R_OFFSET_IMM	R_19

#define FR_SCRATCH_1	R_F4
#define FR_SCRATCH_2	R_F5
#define FR_SCRATCH_3	R_F6

#define SUPPORTED_FP			0x6
#define SUPPORTED_FP_FMA		(PA_20 * SUPPORTED_FP)
#define SUPPORTED_FP_CMP_SELECT		SUPPORTED_FP
#define FMA_NO_SUB			1
#define FP_REGISTERS(real_size)		((real_size) >= 8 ? 2 : 1)
#define FP_ALIASES(real_size, reg, idx)	(!((reg) & 1) ? (reg) + (idx) : (reg))
#define N_FP_ALIASES(real_size)		FP_REGISTERS(real_size)

#ifdef ARCH_PARISC32
#define FRAME_SIZE	(optimize_int ? 0x80 : 0x100)
/*
 * 0-64		- register save area
 * 64-96	- outgoing parameters
 * 96-128	- frame marker
 */
#else
#define FRAME_SIZE	(optimize_int ? 0xd0 : 0x120)
/*
 * 0-128	- register save area
 * 128-128	- unused
 * 128-192	- outgoing parameters
 * 192-208	- frame marker
 */
#endif

#ifdef ARCH_PARISC32
#define RP_OFFS	-0x14
#else
#define RP_OFFS -0x10
#endif

static bool reg_is_fp(unsigned reg)
{
	return reg >= R_FSTATUS && reg <= R_F31R;
}

static const uint8_t regs_saved[] = {
#if !(defined(ARCH_PARISC32) && defined(__HP_cc))
	R_8,
#endif
	R_9, R_10, R_11, R_12, R_13, R_14, R_15, R_16, R_17, R_18 };
static const uint8_t regs_volatile[] = { R_RET1,
#if defined(ARCH_PARISC64)
	R_DP,
#endif
	R_23,
	R_22,
#ifndef HAVE_BITWISE_FRAME
	R_21,
	R_20,
#endif
	R_OFFSET_IMM,
};
static const uint8_t fp_saved[] = { R_F12, R_F12R, R_F13, R_F13R, R_F14, R_F14R, R_F15, R_F15R, R_F16, R_F16R, R_F17, R_F17R, R_F18, R_F18R, R_F19, R_F19R, R_F20, R_F20R, R_F21, R_F21R };
#define n_fp_saved(real_type) (optimize_int ? 0 : n_array_elements(fp_saved))
static const uint8_t fp_volatile[] = { R_F7, R_F7R, R_F8, R_F8R, R_F9, R_F9R, R_F10, R_F10R, R_F11, R_F11R, R_F22, R_F22R, R_F23, R_F23R, R_F24, R_F24R, R_F25, R_F25R, R_F26, R_F26R, R_F27, R_F27R, R_F28, R_F28R, R_F29, R_F29R, R_F30, R_F30R, R_F31, R_F31R };

#define reg_is_saved(r)	(((r) >= R_3 && (r) <= R_18) || (r) == R_SP || ((r) >= R_F12 && (r) <= R_F21R))

static bool attr_w gen_load_constant(struct codegen_context *ctx, unsigned reg, uint64_t c)
{
	unsigned r = R_ZERO;
	int32_t c1, c2, c3, c4;
	c1 = c & 0x3fffULL;
	if (c1 & 0x2000)
		c1 |= 0xffffc000U;
	if (c1 < 0)
		c += 0x4000ULL;
	c2 = (c & 0xffffc000ULL) >> 14;
	if (c2 & 0x20000)
		c2 |= 0xfffc0000U;
	if (c2 < 0)
		c += 0x100000000ULL;
	c >>= 32;
	c3 = c & 0x3fffULL;
	if (c3 & 0x2000)
		c3 |= 0xffffc000U;
	if (c3 < 0)
		c += 0x4000ULL;
	c4 = (c & 0xffffc000ULL) >> 14;
	if (c4 & 0x20000)
		c4 |= 0xfffc0000U;
	if (OP_SIZE_NATIVE == OP_SIZE_8) {
		if (c4) {
			gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
			gen_one(reg);
			gen_one(ARG_IMM);
			gen_eight((uint64_t)c4 << 14);
			r = reg;
		}
		if (c3) {
			gen_insn(INSN_ALU, OP_SIZE_NATIVE, ALU_ADD, 0);
			gen_one(reg);
			gen_one(r);
			gen_one(ARG_IMM);
			gen_eight(c3);
			r = reg;
		}
		if (r != R_ZERO) {
			gen_insn(INSN_ROT, OP_SIZE_NATIVE, ROT_SHL, 0);
			gen_one(reg);
			gen_one(reg);
			gen_one(ARG_IMM);
			gen_eight(32);
		}
	}
	if (c2) {
		if (r == R_ZERO) {
			gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
			gen_one(reg);
			gen_one(ARG_IMM);
			gen_eight((uint64_t)c2 << 14);
			r = reg;
		} else {
			gen_insn(INSN_ALU, OP_SIZE_NATIVE, ALU_ADD, 0);
			gen_one(R_CONST_IMM);
			gen_one(r);
			gen_one(ARG_IMM);
			gen_eight((uint64_t)c2 << 14);
			r = R_CONST_IMM;
		}
	}
	if (c1 || r != reg) {
		gen_insn(INSN_ALU, OP_SIZE_NATIVE, ALU_ADD, 0);
		gen_one(reg);
		gen_one(r);
		gen_one(ARG_IMM);
		gen_eight(c1);
	}
	return true;
}

static bool is_direct_const(int64_t imm, unsigned purpose, unsigned size);

static bool attr_w gen_address(struct codegen_context *ctx, unsigned base, int64_t imm, unsigned purpose, unsigned size)
{
	ctx->base_reg = base;
	ctx->offset_imm = imm;
	ctx->offset_reg = false;
	switch (purpose) {
		case IMM_PURPOSE_LDR_OFFSET:
		case IMM_PURPOSE_LDR_SX_OFFSET:
		case IMM_PURPOSE_STR_OFFSET:
		case IMM_PURPOSE_MVI_CLI_OFFSET:
			if (size == OP_SIZE_8) {
				if (imm & 7)
					break;
			}
			if (likely(imm >= -0x2000) && likely(imm < 0x2000))
				return true;
			break;
		case IMM_PURPOSE_VLDR_VSTR_OFFSET:
			if (likely(imm >= -0x10) && likely(imm < 0x10))
				return true;
			if (!PA_20)
				break;
			if (unlikely((imm & ((1 << size) - 1)) != 0))
				break;
			if (likely(imm >= -0x2000) && likely(imm < 0x2000))
				return true;
			break;
		default:
			internal(file_line, "gen_address: invalid purpose %u (imm %"PRIxMAX", size %u)", purpose, (uintmax_t)imm, size);
	}

	if (unlikely(ctx->r_offset_imm_allocated)) {
		ctx->r_offset_imm_retry = true;
		return false;
	}

	if (is_direct_const(imm, IMM_PURPOSE_ADD, OP_SIZE_ADDRESS)) {
		gen_insn(INSN_ALU, OP_SIZE_ADDRESS, ALU_ADD, 0);
		gen_one(R_OFFSET_IMM);
		gen_one(base);
		gen_one(ARG_IMM);
		gen_eight(imm);

		ctx->base_reg = R_OFFSET_IMM;
		ctx->offset_imm = 0;

		return true;
	}

	g(gen_load_constant(ctx, R_OFFSET_IMM, imm));

	if (purpose == IMM_PURPOSE_LDR_OFFSET || purpose == IMM_PURPOSE_LDR_SX_OFFSET) {
		ctx->offset_reg = true;
		return true;
	}

	gen_insn(INSN_ALU, OP_SIZE_ADDRESS, ALU_ADD, 0);
	gen_one(R_OFFSET_IMM);
	gen_one(R_OFFSET_IMM);
	gen_one(base);

	ctx->base_reg = R_OFFSET_IMM;
	ctx->offset_imm = 0;

	return true;
}

static bool is_direct_const(int64_t imm, unsigned purpose, unsigned size)
{
	int64_t imm_copy = imm;
	switch (purpose) {
		case IMM_PURPOSE_STORE_VALUE:
			if (!imm)
				return true;
			break;
		case IMM_PURPOSE_SUB:
		case IMM_PURPOSE_SUB_TRAP:
			imm_copy = -(uint64_t)imm_copy;
			/*-fallthrough*/
		case IMM_PURPOSE_ADD:
		case IMM_PURPOSE_CMP:
		case IMM_PURPOSE_CMP_LOGICAL:
		case IMM_PURPOSE_MOVR:
		case IMM_PURPOSE_ADD_TRAP:
			if (likely(imm_copy >= -1024) && likely(imm_copy < 1024))
				return true;
			break;
		case IMM_PURPOSE_JMP_2REGS:
		case IMM_PURPOSE_JMP_2REGS_LOGICAL:
#ifdef ARCH_PARISC32
			if (likely(imm >= -16) && likely(imm < 16))
				return true;
#endif
			break;
		case IMM_PURPOSE_ADC_SBB:
		case IMM_PURPOSE_AND:
		case IMM_PURPOSE_OR:
		case IMM_PURPOSE_XOR:
		case IMM_PURPOSE_ANDN:
		case IMM_PURPOSE_TEST:
			break;
		case IMM_PURPOSE_BITWISE:
			return true;
		default:
			internal(file_line, "is_direct_const: invalid purpose %u (imm %"PRIxMAX", size %u)", purpose, (uintmax_t)imm, size);
	}
	return false;
}

static bool attr_w gen_entry(struct codegen_context *ctx)
{
	int i, offs;

	gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, 0);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_SP);
	gen_eight(RP_OFFS);
	gen_one(R_LR);

	gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, 0);
	gen_one(ARG_ADDRESS_1_POST_I);
	gen_one(R_SP);
	gen_eight(FRAME_SIZE);
	gen_one(R_3);

	offs = -FRAME_SIZE + (1 << OP_SIZE_ADDRESS);
	for (i = R_4; i <= R_18; i++) {
		gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, 0);
		gen_one(ARG_ADDRESS_1);
		gen_one(R_SP);
		gen_eight(offs);
		gen_one(i);
		offs += 1 << OP_SIZE_ADDRESS;
	}
	if (!optimize_int) {
		for (i = R_F12; i <= R_F21; i += 2) {
			g(gen_address(ctx, R_SP, offs, IMM_PURPOSE_VLDR_VSTR_OFFSET, OP_SIZE_8));
			gen_insn(INSN_MOV, OP_SIZE_8, 0, 0);
			gen_address_offset();
			gen_one(i);
			offs += 1 << OP_SIZE_8;
		}
	}

	gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
	gen_one(R_FRAME);
	gen_one(R_ARG0);

	gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
	gen_one(R_UPCALL);
	gen_one(R_ARG1);

	gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
	gen_one(R_TIMESTAMP);
	gen_one(R_ARG2);

	gen_insn(INSN_JMP_INDIRECT, 0, 0, 0);
	gen_one(R_ARG3);

	return true;
}

static bool attr_w gen_escape(struct codegen_context *ctx)
{
	int i, offs;

	gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
	gen_one(R_RET0);
	gen_one(R_FRAME);

	gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
	gen_one(R_RET1);
	gen_one(R_RET_IP);

	offs = -FRAME_SIZE + (1 << OP_SIZE_ADDRESS);
	for (i = R_4; i <= R_18; i++) {
		gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, 0);
		gen_one(i);
		gen_one(ARG_ADDRESS_1);
		gen_one(R_SP);
		gen_eight(offs);
		offs += 1 << OP_SIZE_ADDRESS;
	}
	if (!optimize_int) {
		for (i = R_F12; i <= R_F21; i += 2) {
			g(gen_address(ctx, R_SP, offs, IMM_PURPOSE_VLDR_VSTR_OFFSET, OP_SIZE_8));
			gen_insn(INSN_MOV, OP_SIZE_8, 0, 0);
			gen_one(i);
			gen_address_offset();
			offs += 1 << OP_SIZE_8;
		}
	}

	gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, 0);
	gen_one(R_LR);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_SP);
	gen_eight(-FRAME_SIZE + RP_OFFS);

	gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, 0);
	gen_one(R_3);
	gen_one(ARG_ADDRESS_1_PRE_I);
	gen_one(R_SP);
	gen_eight(-FRAME_SIZE);

	gen_insn(INSN_RET, 0, 0, 0);

	return true;
}

static bool attr_w gen_upcall_argument(struct codegen_context attr_unused *ctx, unsigned attr_unused arg)
{
	return true;
}

static bool attr_w gen_get_upcall_pointer(struct codegen_context *ctx, unsigned offset, unsigned op_size, unsigned reg)
{
	g(gen_address(ctx, R_UPCALL, offset, IMM_PURPOSE_LDR_OFFSET, op_size));
	gen_insn(INSN_MOV, op_size, 0, 0);
	gen_one(reg);
	gen_address_offset();

	return true;
}

static bool attr_w gen_upcall(struct codegen_context *ctx, unsigned offset, unsigned n_args, bool unspill)
{
#ifdef ARCH_PARISC32
	uint32_t label = alloc_call_label(ctx);
	if (unlikely(!label))
		return false;

	g(gen_get_upcall_pointer(ctx, offset, OP_SIZE_ADDRESS, R_22));

	gen_insn(INSN_CALL, 0, n_args, 0);
	gen_label_ref(label);
#else
	g(gen_get_upcall_pointer(ctx, offset, OP_SIZE_ADDRESS, R_DP));

	gen_insn(INSN_CALL_INDIRECT, OP_SIZE_8, n_args, 0);
	gen_one(R_DP);
#endif
	g(gen_upcall_end(ctx, offset, n_args, unspill));

	return true;
}

static bool attr_w gen_call_millicode(struct codegen_context *ctx)
{
	gen_insn(INSN_CALL_MILLICODE, 0, 0, 0);
	return true;
}

static bool attr_w gen_cmp_test_jmp(struct codegen_context *ctx, unsigned insn, unsigned op_size, unsigned reg1, unsigned reg2, unsigned cond, uint32_t label);

static bool attr_w gen_timestamp_test(struct codegen_context *ctx, uint32_t escape_label)
{
	g(gen_get_upcall_pointer(ctx, offsetof(struct cg_upcall_vector_s, ts), OP_SIZE_4, R_SCRATCH_1));

	g(gen_cmp_test_jmp(ctx, INSN_CMP, OP_SIZE_4, R_SCRATCH_1, R_TIMESTAMP, COND_NE, escape_label));

	return true;
}

#ifdef CODEGEN_JOIN_ESCAPES
static bool attr_w gen_jump_to_escape(struct codegen_context *ctx)
{
	g(gen_get_upcall_pointer(ctx, offsetof(struct cg_upcall_vector_s, escape), OP_SIZE_ADDRESS, R_1));

	gen_insn(INSN_JMP_INDIRECT, 0, 2, 0);
	gen_one(R_1);

	return true;
}
#endif

static bool attr_w gen_callback(struct codegen_context *ctx, void (*callback)(void *ptr), void *ptr)
{
#if defined(ARCH_PARISC32)
	if (ptr_to_num((void *)callback) & 2) {
		const uint32_t *desc = num_to_ptr(ptr_to_num((void *)callback) - 2);
		g(gen_load_constant(ctx, R_ARG1, desc[0]));
		g(gen_load_constant(ctx, R_19, desc[1]));
	} else {
		g(gen_load_constant(ctx, R_ARG1, ptr_to_num((void *)callback)));
	}
	g(gen_load_constant(ctx, R_ARG0, ptr_to_num(ptr)));

	gen_insn(INSN_JMP_INDIRECT, 0, 0, 0);
	gen_one(R_ARG1);
#else
	const uint64_t *desc = cast_ptr(const uint64_t *, callback);
	g(gen_load_constant(ctx, R_ARG1, desc[2]));
	g(gen_load_constant(ctx, R_DP, desc[3]));
	g(gen_load_constant(ctx, R_ARG0, ptr_to_num(ptr)));

	gen_insn(INSN_JMP_INDIRECT, 0, 0, 0);
	gen_one(R_ARG1);
#endif
	return true;
}
