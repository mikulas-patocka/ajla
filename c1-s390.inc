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

#ifdef ARCH_S390_64
#define Z				1
#else
#define Z				cpu_test_feature(CPU_FEATURE_z)
#endif

#ifdef ARCH_S390_64
#define OP_SIZE_ADDRESS			OP_SIZE_8
#else
#define OP_SIZE_ADDRESS			OP_SIZE_4
#endif

#define OP_SIZE_NATIVE			(Z ? OP_SIZE_8 : OP_SIZE_4)

#define JMP_LIMIT			JMP_SHORT

#define UNALIGNED_TRAP			0

#define USE_BRCL			Z

#define S390_VEC			cpu_test_feature(CPU_FEATURE_vector)

#define MOV_WRITES_FLAGS(dest, src)	0
#define ALU_WRITES_FLAGS(size, alu, is_mem, is_imm, imm)	((alu) == ALU_ADC || (alu) == ALU_SBB ? 2 : (alu) == ALU_MUL ? 0 : 1)
#define ALU1_WRITES_FLAGS(alu)		1
#define ROT_WRITES_FLAGS(alu, size, im)	((alu) == ROT_SAR || (alu) == ROT_SAL)
#define COND_IS_LOGICAL(cond)		((cond) == COND_B || (cond) == COND_AE || (cond) == COND_BE || (cond) == COND_A)

#define ARCH_PARTIAL_ALU(size)		((size) < OP_SIZE_NATIVE)
#define ARCH_IS_3ADDRESS(alu, f)	(cpu_test_feature(CPU_FEATURE_misc_45) && !((alu) == ALU_MUL && !(f)))
#define ARCH_IS_3ADDRESS_IMM(alu, f)	(cpu_test_feature(CPU_FEATURE_misc_45) && ((alu) == ALU_ADD || (alu) == ALU_SUB))
#define ARCH_IS_3ADDRESS_ROT(alu, size)	cpu_test_feature(CPU_FEATURE_misc_45)
#define ARCH_IS_3ADDRESS_ROT_IMM(alu)	cpu_test_feature(CPU_FEATURE_misc_45)
#define ARCH_IS_2ADDRESS(alu)		1
#define ARCH_IS_3ADDRESS_FP		S390_VEC
#define ARCH_HAS_JMP_REG(cond, reg)	(cpu_test_feature(CPU_FEATURE_general_insn_ext) && USE_BRCL)
#define ARCH_HAS_JMP_2REGS(cond)	(cpu_test_feature(CPU_FEATURE_general_insn_ext) && USE_BRCL)
#define ARCH_HAS_DELAY_SLOTS(insn)	0
#define ARCH_HAS_FUSED_MEMORY_ACCESSES	1
#define ARCH_HAS_FLAGS			1
#define ARCH_PREFERS_SX(size)		((size) < OP_SIZE_NATIVE && (!Z || !cpu_test_feature(CPU_FEATURE_long_displacement) || !cpu_test_feature(CPU_FEATURE_extended_imm)))
#define ARCH_REQUIRES_MOV_MASK(size)	((size) == OP_SIZE_1 && !cpu_test_feature(CPU_FEATURE_long_displacement))
#define ARCH_HAS_BWX			1
#define ARCH_HAS_MUL			1
#define ARCH_HAS_DIV			1
#define ARCH_HAS_ANDN			cpu_test_feature(CPU_FEATURE_misc_insn_ext_3)
#define ARCH_HAS_2REG_M(st, fp, sz, sh, im)	(cpu_test_feature(CPU_FEATURE_long_displacement) && cpu_test_feature(CPU_FEATURE_extended_imm) && !(sh) && is_direct_offset(im))
#define ARCH_HAS_BTX(btx, size, cnst)	0
#define ARCH_HAS_SHIFTED_ADD(bits)	0
#define ARCH_HAS_CMOV			(cpu_test_feature(CPU_FEATURE_misc_45) * 0x5)
#define ARCH_SHIFT_SIZE			OP_SIZE_8
#define ARCH_BOOL_SIZE			OP_SIZE_4
#define ARCH_HAS_FP_GP_MOV(size)	0
#define ARCH_HAS_PC_RELATIVE_ADDRESSING	0
#define ARCH_NEEDS_BARRIER		0
#define ARCH_HAS_BITWISE_BOOL		0
#define ARCH_SPILL_FUNCTION(gr, fr)	(USE_BRCL && (gr) + (fr) >= 4)

#define i_size(size)			maximum(size, OP_SIZE_4)
#define i_size_rot(size)		maximum(size, OP_SIZE_4)
#define i_size_cmp(size)		maximum(size, OP_SIZE_4)

/*#define OMIT_R_UPCALL*/

#define R_0		0x00
#define R_1		0x01
#define R_2		0x02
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

#define FR_0		0x10
#define FR_1		0x11
#define FR_2		0x12
#define FR_3		0x13
#define FR_4		0x14
#define FR_5		0x15
#define FR_6		0x16
#define FR_7		0x17
#define FR_8		0x18
#define FR_9		0x19
#define FR_10		0x1a
#define FR_11		0x1b
#define FR_12		0x1c
#define FR_13		0x1d
#define FR_14		0x1e
#define FR_15		0x1f
#define VR_16		0x20
#define VR_17		0x21
#define VR_18		0x22
#define VR_19		0x23
#define VR_20		0x24
#define VR_21		0x25
#define VR_22		0x26
#define VR_23		0x27
#define VR_24		0x28
#define VR_25		0x29
#define VR_26		0x2a
#define VR_27		0x2b
#define VR_28		0x2c
#define VR_29		0x2d
#define VR_30		0x2e
#define VR_31		0x2f

#define R_MAX		0x30

#define R_LR		R_14
#define R_FRAME		R_12
#ifndef OMIT_R_UPCALL
#define R_UPCALL	R_10
#endif

#define R_SP		R_15

#define R_SAVED_1	R_13
#define R_SAVED_2	R_11

#define R_SCRATCH_NA_1	R_14
#ifdef HAVE_BITWISE_FRAME
#define R_SCRATCH_NA_2	R_6
#define R_SCRATCH_NA_3	R_7
#endif
#define R_SCRATCH_1	R_3
#define R_SCRATCH_2	R_2
#define R_SCRATCH_3	R_5
#define R_SCRATCH_4	R_11
#define R_CONST_IMM	(cpu_test_feature(CPU_FEATURE_extended_imm) ? R_0 : R_9)
#define R_OFFSET_IMM	R_1

#define R_ARG0		R_2
#define R_ARG1		R_3
#define R_ARG2		R_4
#define R_ARG3		R_5
#define R_ARG4		R_6
#define R_RET0		R_2
#define R_RET_IP	R_SAVED_1

#define FR_SCRATCH_1	FR_0 /* + FR_2 */
#define FR_SCRATCH_2	FR_4 /* + FR_6 */
#define FR_SCRATCH_3	FR_2

#define SUPPORTED_FP		0x16
#define SUPPORTED_FP_CVT(f, t)	((SUPPORTED_FP >> (f)) & (SUPPORTED_FP >> (t)) & 1 && (!S390_VEC ? true : (f) != 4 && (t) != 4))
#define SUPPORTED_FP_FMA	(!S390_VEC ? 0x6 : 0x16)
#define FMA_NO_NEG		(!S390_VEC ? 1 : cpu_test_feature(CPU_FEATURE_vector_enh_1) && fast_math & FAST_MATH_UNSIGNED_ZERO ? 0 : 1)
#define FP_SPLIT_LOAD_STORE(real_size)	(!S390_VEC && (real_size) == 16)
#define FP_REGISTERS(real_size)		(!S390_VEC && (real_size) == 16 ? 2 : 1)
#define FP_ALIASES(real_size, reg, idx)	((reg) + 2 * (idx))
#define N_FP_ALIASES(real_size)		FP_REGISTERS(real_size)

#ifdef ARCH_S390_64
#define FRAME_SIZE	(optimize_int ? 160 : 224)
#define FRAME_FP_REGS	(FRAME_SIZE - 64)
#define FRAME_REGS	48
#define FRAME_RETPTR	(FRAME_SIZE + 16)
#define FRAME_TIMESTAMP	(FRAME_SIZE + 44)
#else
#define FRAME_SIZE	96
#define FRAME_REGS	24
#define FRAME_FP_REGS	80
#define FRAME_RETPTR	(FRAME_SIZE + 8)
#define FRAME_TIMESTAMP	(FRAME_SIZE + 20)
#endif

static bool reg_is_fp(unsigned reg)
{
	return reg >= 0x10 && reg < 0x30;
}

static bool reg_is_oldfp(unsigned reg)
{
	return reg >= 0x10 && reg < 0x20;
}

static const uint8_t regs_saved[] = {
#ifndef HAVE_BITWISE_FRAME
	R_6, R_7,
#endif
	R_8,
#ifdef OMIT_R_UPCALL
	R_10,
#endif
	R_9,
	};
#define n_regs_saved (cpu_test_feature(CPU_FEATURE_extended_imm) ? n_array_elements(regs_saved) : n_array_elements(regs_saved) - 1)
static const uint8_t regs_volatile[] = { R_4, R_OFFSET_IMM };

#ifdef ARCH_S390_64
static const uint8_t fp_saved[] = { FR_8, FR_10, FR_12, FR_14, FR_9, FR_11, FR_13, FR_15 };
#define n_fp_saved(real_type) (optimize_int ? 0 : n_array_elements(fp_saved))
static const uint8_t fp_volatile[] = { FR_1, FR_3, FR_5, FR_7, VR_16, VR_17, VR_18, VR_19, VR_20, VR_21, VR_22, VR_23, VR_24, VR_25, VR_26, VR_27, VR_28, VR_29, VR_30, VR_31 };
#define n_fp_volatile(real_type) (n_array_elements(fp_volatile) - !S390_VEC * 16)
#define reg_is_saved(r)	(((r) >= R_6 && (r) <= R_13) || (r) == R_SP || ((r) >= FR_8 && (r) <= FR_15))
#else
static const uint8_t fp_saved[] = { 0 }
#define n_fp_saved(real_type)	0U
static const uint8_t fp_volatile[] = { FR_1, FR_3, FR_5, FR_7, FR_8, FR_10, FR_12, FR_14, FR_9, FR_11, FR_13, FR_15, VR_16, VR_17, VR_18, VR_19, VR_20, VR_21, VR_22, VR_23, VR_24, VR_25, VR_26, VR_27, VR_28, VR_29, VR_30, VR_31 };
#define n_fp_volatile(real_type) (n_array_elements(fp_volatile) - !S390_VEC * 16)
#define reg_is_saved(r)	(((r) >= R_6 && (r) <= R_13) || (r) == R_SP || (r) == FR_4 || (r) == FR_6)
#endif

static bool attr_w gen_load_constant(struct codegen_context *ctx, unsigned reg, uint64_t c)
{
	if (OP_SIZE_NATIVE == OP_SIZE_4)
		c = (int32_t)c;
	if ((int64_t)c >= -0x8000 && (int64_t)c < 0x8000) {
		gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
		gen_one(reg);
		gen_one(ARG_IMM);
		gen_eight(c);
		return true;
	}
	if (cpu_test_feature(CPU_FEATURE_extended_imm)) {
		bool sign;
		gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
		gen_one(reg);
		gen_one(ARG_IMM);
		gen_eight((int32_t)(int64_t)c);
		sign = ((c >> 31) & 1) != 0;
		c >>= 32;
		if (c != (sign ? 0xffffffffU : 0)) {
			gen_insn(INSN_MOV_MASK, OP_SIZE_8, MOV_MASK_32_64, 0);
			gen_one(reg);
			gen_one(reg);
			gen_one(ARG_IMM);
			gen_eight(c);
		}
		return true;
	} else {
		gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
		gen_one(reg);
		gen_one(ARG_IMM);
		gen_eight(c);
		return true;
	}
}

static bool attr_w is_direct_offset(int64_t imm)
{
	if (likely(cpu_test_feature(CPU_FEATURE_long_displacement))) {
		if (likely(imm >= -0x80000) && likely(imm < 0x80000))
			return true;
	}
	if (imm >= 0 && imm < 0x1000)
		return true;
	return false;
}

static bool attr_w gen_address(struct codegen_context *ctx, unsigned base, int64_t imm, unsigned purpose, unsigned attr_unused size)
{
	ctx->offset_imm = imm;
	ctx->offset_reg = false;
	ctx->base_reg = base;
	switch (purpose) {
		case IMM_PURPOSE_LDR_OFFSET:
		case IMM_PURPOSE_LDR_SX_OFFSET:
		case IMM_PURPOSE_STR_OFFSET:
			break;
		case IMM_PURPOSE_VLDR_VSTR_OFFSET:
			if (S390_VEC && !(imm >= 0 && imm < 0x1000))
				goto load_cnst;
			break;
		case IMM_PURPOSE_MVI_CLI_OFFSET:
			if (size == OP_SIZE_1)
				break;
			/*-fallthrough*/
		case IMM_PURPOSE_LDP_STP_OFFSET:
			if (imm >= 0 && imm < 0x1000)
				return true;
			goto load_cnst;
		default:
			internal(file_line, "gen_address: invalid purpose %d", purpose);
	}
	if (is_direct_offset(imm))
		return true;

load_cnst:
	if (unlikely(ctx->r_offset_imm_allocated)) {
		ctx->r_offset_imm_retry = true;
		return false;
	}
	if (cpu_test_feature(CPU_FEATURE_misc_45) && imm >= -0x8000 && imm < 0x8000) {
#if 0
		gen_insn(INSN_LEA3, OP_SIZE_ADDRESS, 0, 0);
		gen_one(R_OFFSET_IMM);
		gen_one(R_0);
		gen_one(base);
		gen_one(ARG_IMM);
		gen_eight(imm);
#else
		gen_insn(INSN_ALU, OP_SIZE_ADDRESS, ALU_ADD, ALU_WRITES_FLAGS(OP_SIZE_ADDRESS, ALU_ADD, false, true, imm));
		gen_one(R_OFFSET_IMM);
		gen_one(base);
		gen_one(ARG_IMM);
		gen_eight(imm);
#endif
		ctx->base_reg = R_OFFSET_IMM;
		ctx->offset_imm = 0;
		return true;
	}

	g(gen_load_constant(ctx, R_OFFSET_IMM, imm));

	if (purpose == IMM_PURPOSE_MVI_CLI_OFFSET || purpose == IMM_PURPOSE_LDP_STP_OFFSET) {
		gen_insn(INSN_LEA3, OP_SIZE_ADDRESS, 0, 0);
		gen_one(R_OFFSET_IMM);
		gen_one(R_OFFSET_IMM);
		gen_one(base);
		gen_one(ARG_IMM);
		gen_eight(0);
		ctx->base_reg = R_OFFSET_IMM;
		ctx->offset_imm = 0;
		return true;
	}

	ctx->offset_reg = true;

	return true;
}

static bool is_direct_const(int64_t imm, unsigned purpose, unsigned size)
{
	switch (purpose) {
		case IMM_PURPOSE_ADD:
			if (imm >= -0x8000 && imm < 0x8000)
				return true;
			break;
		case IMM_PURPOSE_SUB:
			if (imm > -0x8000 && imm <= 0x8000)
				return true;
			break;
		case IMM_PURPOSE_CMP:
			if (imm >= -0x8000 && imm < 0x8000)
				return true;
			/*if (cpu_test_feature(CPU_FEATURE_extended_imm)) {
				if (imm >= -0x80000000LL && imm < 0x80000000LL)
					return true;
			}*/
			break;
		case IMM_PURPOSE_CMP_LOGICAL:
			/*if (cpu_test_feature(CPU_FEATURE_extended_imm)) {
				if (imm >= 0LL && imm < 0x100000000LL)
					return true;
			}*/
			break;
		case IMM_PURPOSE_AND:
			imm = ~imm;
			/*-fallthrough*/
		case IMM_PURPOSE_OR:
			if (Z) {
				if (!(imm & ~0xffffULL))
					return true;
				if (!(imm & ~0xffff0000ULL))
					return true;
				if (!(imm & ~0xffff00000000ULL))
					return true;
				if (!(imm & ~0xffff000000000000ULL))
					return true;
			}
			/*-fallthrough*/
		case IMM_PURPOSE_XOR:
			if (cpu_test_feature(CPU_FEATURE_extended_imm)) {
				if (!(imm & ~0xffffffffULL))
					return true;
				if (!(imm & ~0xffffffff00000000ULL))
					return true;
			}
			break;
		case IMM_PURPOSE_TEST:
			if (!(imm & ~0xffffULL))
				return true;
			if (!(imm & ~0xffff0000ULL))
				return true;
			if (!(imm & ~0xffff00000000ULL))
				return true;
			if (!(imm & ~0xffff000000000000ULL))
				return true;
			break;
		case IMM_PURPOSE_STORE_VALUE:
			if (size == OP_SIZE_1)
				return true;
			if (cpu_test_feature(CPU_FEATURE_general_insn_ext)) {
				if (imm >= -0x8000 && imm < 0x8000)
					return true;
			}
			break;
		case IMM_PURPOSE_JMP_2REGS:
			if (imm >= -0x80 && imm < 0x80)
				return true;
			break;
		case IMM_PURPOSE_JMP_2REGS_LOGICAL:
			if (imm >= 0 && imm < 0x100)
				return true;
			break;
		default:
			break;
	}
	return false;
}

static bool attr_w gen_entry(struct codegen_context *ctx)
{
	gen_insn(INSN_S390_PUSH, OP_SIZE_ADDRESS, R_2, 0);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_SP);
	gen_eight(FRAME_REGS - (4 << OP_SIZE_ADDRESS));
#if defined(ARCH_S390_32)
	gen_insn(INSN_MOV, OP_SIZE_8, 0, 0);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_SP);
	gen_eight(FRAME_FP_REGS);
	gen_one(FR_4);

	gen_insn(INSN_MOV, OP_SIZE_8, 0, 0);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_SP);
	gen_eight(FRAME_FP_REGS + 8);
	gen_one(FR_6);
#endif
	gen_insn(INSN_ALU, OP_SIZE_NATIVE, ALU_ADD, ALU_WRITES_FLAGS(OP_SIZE_NATIVE, ALU_ADD, false, true, -FRAME_SIZE));
	gen_one(R_SP);
	gen_one(R_SP);
	gen_one(ARG_IMM);
	gen_eight(-FRAME_SIZE);

	if (!optimize_int) {
		unsigned i;
		for (i = 0; i < n_fp_saved(2); i++) {
			gen_insn(INSN_MOV, OP_SIZE_8, 0, 0);
			gen_one(ARG_ADDRESS_1);
			gen_one(R_SP);
			gen_eight(FRAME_FP_REGS + i * 8);
			gen_one(fp_saved[i]);
		}
	}

	gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
	gen_one(R_FRAME);
	gen_one(R_ARG1);
#ifndef OMIT_R_UPCALL
	gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
	gen_one(R_UPCALL);
	gen_one(R_ARG2);
#endif
	gen_insn(INSN_JMP_INDIRECT, 0, 0, 0);
	gen_one(R_ARG4);

	return true;
}

static bool attr_w gen_escape(struct codegen_context *ctx)
{
#if defined(ARCH_S390_32)
	gen_insn(INSN_MOV, OP_SIZE_8, 0, 0);
	gen_one(FR_4);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_SP);
	gen_eight(FRAME_SIZE + FRAME_FP_REGS);

	gen_insn(INSN_MOV, OP_SIZE_8, 0, 0);
	gen_one(FR_6);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_SP);
	gen_eight(FRAME_SIZE + FRAME_FP_REGS + 8);
#endif
	if (!optimize_int) {
		unsigned i;
		for (i = 0; i < n_fp_saved(2); i++) {
			gen_insn(INSN_MOV, OP_SIZE_8, 0, 0);
			gen_one(fp_saved[i]);
			gen_one(ARG_ADDRESS_1);
			gen_one(R_SP);
			gen_eight(FRAME_FP_REGS + i * 8);
		}
	}

	gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, 0);
	gen_one(R_ARG0);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_SP);
	gen_eight(FRAME_RETPTR);

	gen_insn(INSN_STP, OP_SIZE_ADDRESS, 0, 0);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_ARG0);
	gen_eight(0);
	gen_one(R_FRAME);
	gen_one(R_RET_IP);

	gen_insn(INSN_S390_POP, OP_SIZE_ADDRESS, R_6, 0);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_SP);
	gen_eight(FRAME_SIZE + FRAME_REGS);

	gen_insn(INSN_RET, 0, 0, 0);
	return true;
}

static bool attr_w gen_upcall_argument(struct codegen_context attr_unused *ctx, unsigned attr_unused arg)
{
	return true;
}

static bool attr_w gen_get_upcall_pointer(struct codegen_context *ctx, unsigned offset, unsigned op_size, unsigned reg)
{
#ifdef OMIT_R_UPCALL
	g(gen_address(ctx, R_SP, FRAME_SIZE + FRAME_REGS - (2 << OP_SIZE_ADDRESS), IMM_PURPOSE_LDR_OFFSET, OP_SIZE_ADDRESS));
	gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, 0);
	gen_one(R_SCRATCH_NA_1);
	gen_address_offset();

	g(gen_address(ctx, R_SCRATCH_NA_1, offset, IMM_PURPOSE_LDR_OFFSET, op_size));
#else
	g(gen_address(ctx, R_UPCALL, offset, IMM_PURPOSE_LDR_OFFSET, op_size));
#endif
	gen_insn(INSN_MOV, op_size, 0, 0);
	gen_one(reg);
	gen_address_offset();

	return true;
}

static bool attr_w gen_upcall(struct codegen_context *ctx, unsigned offset, unsigned n_args, bool unspill)
{
	g(gen_get_upcall_pointer(ctx, offset, OP_SIZE_ADDRESS, R_14));

	gen_insn(INSN_CALL_INDIRECT, OP_SIZE_ADDRESS, n_args, 0);
	gen_one(R_14);

	g(gen_upcall_end(ctx, offset, n_args, unspill));

	return true;
}

static bool attr_w gen_timestamp_test(struct codegen_context *ctx, uint32_t escape_label)
{
#ifdef OMIT_R_UPCALL
	g(gen_address(ctx, R_SP, FRAME_SIZE + FRAME_REGS - (2 << OP_SIZE_ADDRESS), IMM_PURPOSE_LDR_OFFSET, OP_SIZE_ADDRESS));
	gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, 0);
	gen_one(R_SCRATCH_NA_1);
	gen_address_offset();

	g(gen_address(ctx, R_SCRATCH_NA_1, offsetof(struct cg_upcall_vector_s, ts), IMM_PURPOSE_LDR_OFFSET, OP_SIZE_4));
#else
	g(gen_address(ctx, R_UPCALL, offsetof(struct cg_upcall_vector_s, ts), IMM_PURPOSE_LDP_STP_OFFSET, OP_SIZE_4));
#endif
	gen_insn(INSN_CMP, OP_SIZE_4, 0, 2);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_SP);
	gen_eight(FRAME_TIMESTAMP);
	gen_address_offset();

	gen_insn(INSN_JMP_COND, OP_SIZE_4, COND_NE, 0);
	gen_label_ref(escape_label);

	return true;
}

static bool attr_w gen_callback(struct codegen_context *ctx, void (*callback)(void *ptr), void *ptr)
{
	g(gen_load_constant(ctx, R_ARG1, ptr_to_num(callback)));
	g(gen_load_constant(ctx, R_ARG0, ptr_to_num(ptr)));

	gen_insn(INSN_JMP_INDIRECT, 0, 0, 0);
	gen_one(R_ARG1);

	return true;
}
