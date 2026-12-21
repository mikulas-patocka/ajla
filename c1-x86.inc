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

#ifdef ARCH_X86_32
#define OP_SIZE_NATIVE			OP_SIZE_4
#else
#define OP_SIZE_NATIVE			OP_SIZE_8
#endif

#ifdef ARCH_X86_X32
#define OP_SIZE_EXTEND_INDICES
#endif

#ifndef ARCH_X86_64
#define OP_SIZE_ADDRESS			OP_SIZE_4
#else
#define OP_SIZE_ADDRESS			OP_SIZE_8
#endif

#define JMP_LIMIT			JMP_SHORT

#define UNALIGNED_TRAP			0

#define MOV_WRITES_FLAGS(dest, src)	0
#define ALU_WRITES_FLAGS(size, alu, is_mem, is_imm, imm)	((alu) == ALU_ADD && (size) >= OP_SIZE_2 && !(is_mem) ? 0 : ((alu) == ALU_ADD || (alu) == ALU_SUB) && (is_imm) && ((imm) == -1 || (imm) == 1) ? 1 : 3)
#define ALU1_WRITES_FLAGS(alu)		((alu) == ALU1_NOT || (alu) == ALU1_BSWAP ? 0 : 3)
#define ROT_WRITES_FLAGS(alu, size, im)	(cpu_test_feature(CPU_FEATURE_bmi2) && ((alu) == ROT_SHL || (alu) == ROT_SHR || (alu) == ROT_SAR) && size >= OP_SIZE_4 && !(im) ? 0 : 1)
#define COND_IS_LOGICAL(cond)		0

#define ARCH_PARTIAL_ALU(size)		((size) <= OP_SIZE_2)
#define ARCH_IS_3ADDRESS(alu, f)	(((alu) == ALU_ADD && !(f)) || cpu_test_feature(CPU_FEATURE_apx))
#define ARCH_IS_3ADDRESS_IMM(alu, f)	(((alu) == ALU_ADD && !(f)) || cpu_test_feature(CPU_FEATURE_apx))
#define ARCH_IS_3ADDRESS_ROT(alu, size)	(ROT_WRITES_FLAGS(alu, size, false) && !cpu_test_feature(CPU_FEATURE_apx) ? 0 : 1)
#define ARCH_IS_3ADDRESS_ROT_IMM(alu)	(cpu_test_feature(CPU_FEATURE_apx))
#define ARCH_IS_2ADDRESS(alu)		((alu) == ALU1_BSF || (alu) == ALU1_BSR || (alu) == ALU1_LZCNT || (alu) == ALU1_POPCNT || ((((alu) == ALU1_NOT || (alu) == ALU1_NEG)) && cpu_test_feature(CPU_FEATURE_apx)))
#define ARCH_IS_3ADDRESS_FP		cpu_test_feature(CPU_FEATURE_avx)
#define ARCH_HAS_JMP_REG(cond, reg)	0
#define ARCH_HAS_JMP_2REGS(cond)	0
#define ARCH_HAS_DELAY_SLOTS(insn)	0
#define ARCH_HAS_FUSED_MEMORY_ACCESSES	0
#define ARCH_HAS_FLAGS			1
#define ARCH_PREFERS_SX(size)		0
#define ARCH_REQUIRES_MOV_MASK(size)	0
#define ARCH_HAS_BWX			1
#define ARCH_HAS_MUL			1
#define ARCH_HAS_DIV			1
#define ARCH_HAS_ANDN			0
#define ARCH_HAS_2REG_M(st, fp, sz, sh, im)	(is_direct_offset(im) && (sh) <= 3)
#define ARCH_HAS_BTX(btx, size, cnst)	((btx) != BTX_BTEXT && (size) >= OP_SIZE_2)
#define ARCH_HAS_SHIFTED_ADD(bits)	((bits) <= 3)
#define ARCH_HAS_CMOV			(cpu_test_feature(CPU_FEATURE_cmov) * 0x5)
#define ARCH_SHIFT_SIZE			OP_SIZE_4
#define ARCH_BOOL_SIZE			log_2(sizeof(ajla_flat_option_t))
#define ARCH_HAS_FP_GP_MOV(size)	cpu_test_feature(CPU_FEATURE_sse2)
#ifdef ARCH_X86_32
#define ARCH_HAS_PC_RELATIVE_ADDRESSING	0
#else
#define ARCH_HAS_PC_RELATIVE_ADDRESSING	1
#endif
#define ARCH_NEEDS_BARRIER		0
#define ARCH_HAS_BITWISE_BOOL		0
#define ARCH_SPILL_FUNCTION(gr, fr)	((fr) >= 4)

#define i_size(size)			(size)
#define i_size_rot(size)		(size)
#define i_size_cmp(size)		(size)

#ifdef ARCH_X86_32
#define CALLBACK_NEEDS_TRAMPOLINE
static void *callback_trampoline;
#endif

#define R_AX		0x0
#define R_CX		0x1
#define R_DX		0x2
#define R_BX		0x3
#define R_SP		0x4
#define R_BP		0x5
#define R_SI		0x6
#define R_DI		0x7
#define R_R8		0x8
#define R_R9		0x9
#define R_R10		0xa
#define R_R11		0xb
#define R_R12		0xc
#define R_R13		0xd
#define R_R14		0xe
#define R_R15		0xf
#define R_R16		0x10
#define R_R17		0x11
#define R_R18		0x12
#define R_R19		0x13
#define R_R20		0x14
#define R_R21		0x15
#define R_R22		0x16
#define R_R23		0x17
#define R_R24		0x18
#define R_R25		0x19
#define R_R26		0x1a
#define R_R27		0x1b
#define R_R28		0x1c
#define R_R29		0x1d
#define R_R30		0x1e
#define R_R31		0x1f

#define R_ST0		0x20
#define R_ST1		0x21
#define R_ST2		0x22
#define R_ST3		0x23
#define R_ST4		0x24
#define R_ST5		0x25
#define R_ST6		0x26
#define R_ST7		0x27

#define R_ES		0x28
#define R_CS		0x29
#define R_SS		0x2a
#define R_DS		0x2b
#define R_FS		0x2c
#define R_GS		0x2d

#define R_K0		0x30
#define R_K1		0x31
#define R_K2		0x32
#define R_K3		0x33
#define R_K4		0x34
#define R_K5		0x35
#define R_K6		0x36
#define R_K7		0x37

#define R_PCN		0x38

#define R_XMM0		0x40
#define R_XMM1		0x41
#define R_XMM2		0x42
#define R_XMM3		0x43
#define R_XMM4		0x44
#define R_XMM5		0x45
#define R_XMM6		0x46
#define R_XMM7		0x47
#define R_XMM8		0x48
#define R_XMM9		0x49
#define R_XMM10		0x4a
#define R_XMM11		0x4b
#define R_XMM12		0x4c
#define R_XMM13		0x4d
#define R_XMM14		0x4e
#define R_XMM15		0x4f
#define R_XMM16		0x50
#define R_XMM17		0x51
#define R_XMM18		0x52
#define R_XMM19		0x53
#define R_XMM20		0x54
#define R_XMM21		0x55
#define R_XMM22		0x56
#define R_XMM23		0x57
#define R_XMM24		0x58
#define R_XMM25		0x59
#define R_XMM26		0x5a
#define R_XMM27		0x5b
#define R_XMM28		0x5c
#define R_XMM29		0x5d
#define R_XMM30		0x5e
#define R_XMM31		0x5f

#define R_MAX		0x60

#define R_IS_GPR(r)	((r) < 0x20)
#define R_IS_XMM(r)	((r) >= R_XMM0 && (r) <= R_XMM31)

/*#define TIMESTAMP_IN_REGISTER*/

#ifndef ARCH_X86_32
static uint8_t upcall_register = R_R15;
#define R_UPCALL	upcall_register
#ifdef TIMESTAMP_IN_REGISTER
#define R_TIMESTAMP	R_R14
#endif
#endif

#if defined(ARCH_X86_32)
#define R_FRAME		R_BP
#define R_SCRATCH_1	R_AX
#define R_SCRATCH_2	R_DX
#define R_SCRATCH_3	R_CX
#define R_SCRATCH_4	R_SAVED_2
#define R_SAVED_1	R_SI
#define R_SAVED_2	R_DI
#elif defined(ARCH_X86_WIN_ABI)
#define R_FRAME		R_BP
#define R_SCRATCH_1	R_AX
#define R_SCRATCH_2	R_DX
#define R_SCRATCH_3	R_CX
#define R_SCRATCH_4	R_SAVED_2
#define R_SAVED_1	R_SI
#define R_SAVED_2	R_DI
#else
#define R_FRAME		R_BP
#define R_SCRATCH_1	R_AX
#define R_SCRATCH_2	R_DX
#define R_SCRATCH_3	R_CX
#define R_SCRATCH_4	R_SAVED_2
#define R_SAVED_1	R_BX
#define R_SAVED_2	R_R12
#endif

#define FR_SCRATCH_1	R_XMM0
#define FR_SCRATCH_2	R_XMM1
#define FR_SCRATCH_3	R_XMM2
#if defined(ARCH_X86_32)
#define FR_SCRATCH_16	R_XMM0
#else
#define FR_SCRATCH_16	R_XMM16
#endif

#define KR_SCRATCH_1	R_K1

#if defined(ARCH_X86_32)
#define R_ARG0		R_AX
#define R_ARG1		R_AX
#define R_ARG2		R_AX
#define R_ARG3		R_AX
#elif defined(ARCH_X86_WIN_ABI)
#define R_ARG0		R_CX
#define R_ARG1		R_DX
#define R_ARG2		R_R8
#define R_ARG3		R_R9
#else
#define R_ARG0		(ctx->upcall_hacked_abi ? R_DX : R_DI)
#define R_ARG1		(ctx->upcall_hacked_abi ? R_CX : R_SI)
#define R_ARG2		(ctx->upcall_hacked_abi ? R_AX : R_DX)
#define R_ARG3		R_CX
#endif
#define R_RET0		R_AX
#define R_RET_IP	R_DX

#if defined(ARCH_X86_32)
#define ARG_SPACE	0x1c		/* must be 0xc modulo 0x10 */
#define ARG_OFFSET	0x14
#elif defined(ARCH_X86_WIN_ABI) && !defined(TIMESTAMP_IN_REGISTER)
#define ARG_SPACE	((int)!optimize_int * 0xa0 + 0x28)	/* must be 0x8 modulo 0x10 */
#define XMM_SPACE	(ARG_SPACE - 0x8)
#define ARG_OFFSET	(ARG_SPACE + 0x78)
#elif defined(ARCH_X86_WIN_ABI)
#define ARG_SPACE	((int)!optimize_int * 0xa0 + 0x20)	/* must be 0x0 modulo 0x10 */
#define XMM_SPACE	(ARG_SPACE)
#define ARG_OFFSET	(ARG_SPACE + 0x70)
#endif

#define SUPPORTED_FP		(cpu_test_feature(CPU_FEATURE_fp16) + cpu_test_feature(CPU_FEATURE_sse) * 0x2 + cpu_test_feature(CPU_FEATURE_sse2) * 0x4)
#define SUPPORTED_FP_X87	0xe
#define SUPPORTED_FP_CVT(f, t)	(((f) == 0 && (t) == 1) || ((f) == 1 && (t) == 0) ? cpu_test_feature(CPU_FEATURE_f16c) : ((f) == 1 && (t) == 2) || ((f) == 2 && (t) == 1) ? cpu_test_feature(CPU_FEATURE_sse2) : false)
#define SUPPORTED_FP_FMA	(cpu_test_feature(CPU_FEATURE_fp16) + cpu_test_feature(CPU_FEATURE_fma3) * 0x6)
#define SUPPORTED_FP_CMP_SELECT	(cpu_test_feature(CPU_FEATURE_sse) * 0x2 + cpu_test_feature(CPU_FEATURE_sse2) * 0x4)
#define FP_REGISTERS(real_size) 1

#define ARCH_HAS_32_FP_REGS	(likely(cpu_test_feature(CPU_FEATURE_avx512vl)) || likely(cpu_test_feature(CPU_FEATURE_avx10)))

static inline bool reg_is_fp(unsigned reg)
{
	return reg >= 0x40 && reg < 0x60;
}

static inline bool reg_is_x87(unsigned reg)
{
	return reg >= 0x20 && reg < 0x28;
}

static inline bool reg_is_segment(unsigned reg)
{
	return reg >= 0x28 && reg < 0x2e;
}

static inline bool reg_is_mask(unsigned reg)
{
	return reg >= 0x30 && reg < 0x38;
}

#if defined(ARCH_X86_32)

static const uint8_t regs_saved[] = { R_BX };
static const uint8_t regs_volatile[] = { 0 };
#define n_regs_volatile 0U
static const uint8_t fp_saved[] = { 0 };
#define n_fp_saved(real_type) 0U
static const uint8_t fp_volatile[] = { R_XMM3, R_XMM4, R_XMM5, R_XMM6, R_XMM7 };
static const uint8_t fp_x87[] = { R_ST0, R_ST1, R_ST2, R_ST3, R_ST4, R_ST5 };

#define reg_is_saved(r)	((r) >= R_BX && (r) <= R_DI)

#elif defined(ARCH_X86_WIN_ABI)

static const uint8_t regs_saved[] = { R_BX, R_R12, R_R13,
#ifndef TIMESTAMP_IN_REGISTER
	R_R14,
#endif
	};
static const uint8_t regs_volatile[] = { R_R8, R_R9, R_R10, R_R11 };
static const uint8_t fp_saved[] = { R_XMM6, R_XMM7, R_XMM8, R_XMM9, R_XMM10, R_XMM11, R_XMM12, R_XMM13, R_XMM14, R_XMM15 };
#define n_fp_saved(real_type) (optimize_int ? 0 : n_array_elements(fp_saved))
static const uint8_t fp_volatile[] = { R_XMM3, R_XMM4, R_XMM5,
	R_XMM17, R_XMM18, R_XMM19, R_XMM20, R_XMM21, R_XMM22, R_XMM23, R_XMM24, R_XMM25, R_XMM26, R_XMM27, R_XMM28, R_XMM29, R_XMM30, R_XMM31,
	};
#define n_fp_volatile(real_type) (ARCH_HAS_32_FP_REGS ? n_array_elements(fp_volatile) : 4)
static const uint8_t fp_x87[] = { R_ST0, R_ST1, R_ST2, R_ST3, R_ST4, R_ST5 };

#define reg_is_saved(r)	(((r) >= R_BX && (r) <= R_DI) || ((r) >= R_R12 && (r) <= R_R15) || ((r) >= R_XMM6 && (r) <= R_XMM15))

#else

static const uint8_t regs_saved[] = {
#ifndef TIMESTAMP_IN_REGISTER
	R_R14,
#endif
	R_R13,
	R_R15,
	};
#define n_regs_saved (n_array_elements(regs_saved) - !reg_is_segment(R_UPCALL))
static const uint8_t regs_volatile[] = { R_SI, R_DI, R_R8, R_R9, R_R10, R_R11,
	R_R16, R_R17, R_R18, R_R19, R_R20, R_R21, R_R22, R_R23, R_R24, R_R25, R_R26, R_R27, R_R28, R_R29, R_R30, R_R31 };
#define n_regs_volatile	(cpu_test_feature(CPU_FEATURE_apx) ? n_array_elements(regs_volatile) : 6 )
static const uint8_t fp_saved[] = { 0 };
#define n_fp_saved(real_type) 0U
static const uint8_t fp_volatile[] = {
	R_XMM3, R_XMM4, R_XMM5, R_XMM6, R_XMM7, R_XMM8, R_XMM9, R_XMM10, R_XMM11, R_XMM12, R_XMM13, R_XMM14, R_XMM15,
	R_XMM17, R_XMM18, R_XMM19, R_XMM20, R_XMM21, R_XMM22, R_XMM23, R_XMM24, R_XMM25, R_XMM26, R_XMM27, R_XMM28, R_XMM29, R_XMM30, R_XMM31,
	};
#define n_fp_volatile(real_type) (ARCH_HAS_32_FP_REGS ? n_array_elements(fp_volatile) : 14)
static const uint8_t fp_x87[] = { R_ST0, R_ST1, R_ST2, R_ST3, R_ST4, R_ST5 };

#define reg_is_saved(r)	(((r) >= R_BX && (r) <= R_BP) || ((r) >= R_R12 && (r) <= R_R15))

#endif

static inline bool imm_is_8bit(int64_t imm)
{
	return imm >= -0x80 && imm < 0x80;
}

static inline bool is_direct_offset(int64_t attr_unused imm)
{
#ifdef ARCH_X86_32
	return true;
#else
	return imm >= -0x80000000LL && imm < 0x80000000LL;
#endif
}

static bool attr_w gen_load_constant(struct codegen_context *ctx, unsigned reg, uint64_t c)
{
	if (OP_SIZE_NATIVE == OP_SIZE_4)
		c = (int32_t)c;
	if (unlikely(!c)) {
		gen_insn(INSN_ALU, OP_SIZE_4, ALU_XOR, 1);
		gen_one(reg);
		gen_one(reg);
		gen_one(reg);
	} else if (c == (uint64_t)-1) {
		gen_insn(INSN_ALU, OP_SIZE_NATIVE, ALU_OR, 1);
		gen_one(reg);
		gen_one(reg);
		gen_one(ARG_IMM);
		gen_eight(-1);
	} else if (c == (uint32_t)-1) {
		gen_insn(INSN_ALU, OP_SIZE_4, ALU_OR, 1);
		gen_one(reg);
		gen_one(reg);
		gen_one(ARG_IMM);
		gen_eight(-1);
	} else {
		gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
		gen_one(reg);
		gen_one(ARG_IMM);
		gen_eight(c);
	}
	return true;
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
		case IMM_PURPOSE_VLDR_VSTR_OFFSET:
		case IMM_PURPOSE_MVI_CLI_OFFSET:
			break;
		default:
			internal(file_line, "gen_address: invalid purpose %d", purpose);
	}
	if (unlikely(!is_direct_offset(imm)))
		return false;
	return true;
}

static bool is_direct_const(int64_t attr_unused imm, unsigned attr_unused purpose, unsigned attr_unused size)
{
	return is_direct_offset(imm);
}

static bool attr_w attr_unused gen_x86_push(struct codegen_context *ctx, unsigned reg, bool forwarding)
{
	if (!cpu_test_feature(CPU_FEATURE_apx))
		forwarding = false;
	gen_insn(INSN_PUSH, OP_SIZE_NATIVE, forwarding, 0);
	gen_one(reg);
	return true;
}

static bool attr_w attr_unused gen_x86_pop(struct codegen_context *ctx, unsigned reg, bool forwarding)
{
	if (!cpu_test_feature(CPU_FEATURE_apx))
		forwarding = false;
	gen_insn(INSN_POP, OP_SIZE_NATIVE, forwarding, 0);
	gen_one(reg);
	return true;
}

static bool attr_w gen_x86_push2(struct codegen_context *ctx, unsigned reg1, unsigned reg2, bool forwarding)
{
	if (!cpu_test_feature(CPU_FEATURE_apx)) {
		forwarding = false;
		gen_insn(INSN_PUSH, OP_SIZE_NATIVE, forwarding, 0);
		gen_one(reg1);
		gen_insn(INSN_PUSH, OP_SIZE_NATIVE, forwarding, 0);
		gen_one(reg2);
	} else {
		gen_insn(INSN_PUSH2, OP_SIZE_NATIVE, forwarding, 0);
		gen_one(reg1);
		gen_one(reg2);
	}
	return true;
}

static bool attr_w gen_x86_pop2(struct codegen_context *ctx, unsigned reg1, unsigned reg2, bool forwarding)
{
	if (!cpu_test_feature(CPU_FEATURE_apx)) {
		forwarding = false;
		gen_insn(INSN_POP, OP_SIZE_NATIVE, forwarding, 0);
		gen_one(reg1);
		gen_insn(INSN_POP, OP_SIZE_NATIVE, forwarding, 0);
		gen_one(reg2);
	} else {
		gen_insn(INSN_POP2, OP_SIZE_NATIVE, forwarding, 0);
		gen_one(reg1);
		gen_one(reg2);
	}
	return true;
}

static bool attr_w gen_entry(struct codegen_context *ctx)
{
#if HAVE_PRESERVE_NONE == 1
	unsigned attr_unused r_arg0 = R_R12;
	unsigned attr_unused r_arg1 = R_R13;
	unsigned attr_unused r_arg2 = R_R14;
	unsigned attr_unused r_arg3 = R_R15;
#else
	unsigned attr_unused r_arg0 = R_ARG0;
	unsigned attr_unused r_arg1 = R_ARG1;
	unsigned attr_unused r_arg2 = R_ARG2;
	unsigned attr_unused r_arg3 = R_ARG3;
#endif
#if defined(ARCH_X86_32)
	g(gen_x86_push2(ctx, R_BX, R_BP, true));
	g(gen_x86_push2(ctx, R_SI, R_DI, true));

	gen_insn(INSN_ALU, OP_SIZE_4, ALU_SUB, 1);
	gen_one(R_SP);
	gen_one(R_SP);
	gen_one(ARG_IMM);
	gen_eight(ARG_SPACE);

	gen_insn(INSN_MOV, OP_SIZE_4, 0, 0);
	gen_one(R_FRAME);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_SP);
	gen_eight(ARG_SPACE + ARG_OFFSET);

	gen_insn(INSN_JMP_INDIRECT, 0, 0, 0);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_SP);
	gen_eight(ARG_SPACE + ARG_OFFSET + 12);
#elif defined(ARCH_X86_WIN_ABI)
	g(gen_x86_push(ctx, R_BX, true));
	g(gen_x86_push2(ctx, R_BP, R_SI, true));
	g(gen_x86_push2(ctx, R_DI, R_R12, true));
	g(gen_x86_push2(ctx, R_R13, R_R14, true));
	g(gen_x86_push2(ctx, R_R15, r_arg0, true));
#ifndef TIMESTAMP_IN_REGISTER
	g(gen_x86_push(ctx, r_arg3, false));
#endif
	gen_insn(INSN_ALU, OP_SIZE_8, ALU_SUB, 1);
	gen_one(R_SP);
	gen_one(R_SP);
	gen_one(ARG_IMM);
	gen_eight(ARG_SPACE);

	if (!optimize_int) {
		int r;
		for (r = R_XMM6; r <= R_XMM15; r++) {
			gen_insn(INSN_MOV, OP_SIZE_16, 0, 0);
			gen_one(ARG_ADDRESS_1);
			gen_one(R_SP);
			gen_eight(XMM_SPACE - (r - R_XMM5) * 0x10);
			gen_one(r);
		}
	}

	gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, 0);
	gen_one(R_FRAME);
	gen_one(r_arg1);

	gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, 0);
	gen_one(R_UPCALL);
	gen_one(r_arg2);
#ifdef TIMESTAMP_IN_REGISTER
	gen_insn(INSN_MOV, OP_SIZE_4, 0, 0);
	gen_one(R_TIMESTAMP);
	gen_one(r_arg3);
#endif
	gen_insn(INSN_JMP_INDIRECT, 0, 0, 0);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_SP);
	gen_eight(ARG_OFFSET);
#else
#if !HAVE_PRESERVE_NONE
	g(gen_x86_push(ctx, R_BX, true));
	g(gen_x86_push2(ctx, R_BP, R_R12, true));
	g(gen_x86_push2(ctx, R_R13, R_R14, true));
	g(gen_x86_push2(ctx, R_R15, r_arg2, false));
#else
	g(gen_x86_push(ctx, R_BP, true));
	g(gen_x86_push2(ctx, R_CX, r_arg2, false));
#endif
	if (R_ARG3 != r_arg3) {
		gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, 0);
		gen_one(R_ARG3);
		gen_one(r_arg3);
		r_arg3 = R_ARG3;
	}
	gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, 0);
	gen_one(R_FRAME);
	gen_one(r_arg0);

	if (!reg_is_segment(R_UPCALL)) {
		gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, 0);
		gen_one(R_UPCALL);
		gen_one(r_arg1);
	}
#ifdef TIMESTAMP_IN_REGISTER
	if (R_TIMESTAMP != r_arg2) {
		gen_insn(INSN_MOV, OP_SIZE_4, 0, 0);
		gen_one(R_TIMESTAMP);
		gen_one(r_arg2);
	}
#endif
	gen_insn(INSN_JMP_INDIRECT, 0, 0, 0);
	gen_one(r_arg3);
#endif
	return true;
}

static bool attr_w gen_escape(struct codegen_context *ctx)
{
#if defined(ARCH_X86_32)
	gen_insn(INSN_MOV, OP_SIZE_4, 0, 0);
	gen_one(R_AX);
	gen_one(R_FRAME);

	gen_insn(INSN_ALU, OP_SIZE_4, ALU_ADD, 1);
	gen_one(R_SP);
	gen_one(R_SP);
	gen_one(ARG_IMM);
	gen_eight(ARG_SPACE);

	g(gen_x86_pop2(ctx, R_DI, R_SI, true));
	g(gen_x86_pop2(ctx, R_BP, R_BX, true));

	gen_insn(INSN_RET, 0, 0, 0);
#elif defined(ARCH_X86_WIN_ABI)
	if (!optimize_int) {
		int r;
		for (r = R_XMM15; r >= R_XMM6; r--) {
			gen_insn(INSN_MOV, OP_SIZE_16, 0, 0);
			gen_one(ARG_ADDRESS_1);
			gen_one(R_SP);
			gen_eight(XMM_SPACE - (r - R_XMM5) * 0x10);
			gen_one(r);
		}
	}

	gen_insn(INSN_ALU, OP_SIZE_8, ALU_ADD, 1);
	gen_one(R_SP);
	gen_one(R_SP);
	gen_one(ARG_IMM);
#if defined(TIMESTAMP_IN_REGISTER)
	gen_eight(ARG_SPACE);
#else
	gen_eight(ARG_SPACE + 8);
#endif
	g(gen_x86_pop2(ctx, R_AX, R_R15, true));

	gen_insn(INSN_MOV, OP_SIZE_8, 0, 0);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_AX);
	gen_eight(0);
	gen_one(R_FRAME);

	gen_insn(INSN_MOV, OP_SIZE_4, 0, 0);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_AX);
	gen_eight(8);
	gen_one(R_DX);

	g(gen_x86_pop2(ctx, R_R14, R_R13, true));
	g(gen_x86_pop2(ctx, R_R12, R_DI, true));
	g(gen_x86_pop2(ctx, R_SI, R_BP, true));
	g(gen_x86_pop(ctx, R_BX, true));

	gen_insn(INSN_RET, 0, 0, 0);
#else
#if defined(ARCH_X86_X32)
	gen_insn(INSN_ROT, OP_SIZE_8, ROT_SHL, 1);
	gen_one(R_DX);
	gen_one(R_DX);
	gen_one(ARG_IMM);
	gen_eight(32);

	gen_insn(INSN_ALU, OP_SIZE_8, ALU_ADD, 0);
	gen_one(R_AX);
	gen_one(R_FRAME);
	gen_one(R_DX);
#else
	gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, 0);
	gen_one(R_AX);
	gen_one(R_FRAME);
#endif
#if !HAVE_PRESERVE_NONE
	g(gen_x86_pop2(ctx, R_CX, R_R15, false));
	g(gen_x86_pop2(ctx, R_R14, R_R13, true));
	g(gen_x86_pop2(ctx, R_R12, R_BP, true));
	g(gen_x86_pop(ctx, R_BX, true));
#else
	g(gen_x86_pop2(ctx, R_SI, R_CX, false));
	g(gen_x86_pop(ctx, R_BP, true));
#endif

	gen_insn(INSN_RET, 0, 0, 0);
#endif
	return true;
}

static bool attr_w gen_upcall_argument(struct codegen_context attr_unused *ctx, unsigned attr_unused arg)
{
#if defined(ARCH_X86_32)
	ajla_assert_lo(arg * 4 < ARG_SPACE, (file_line, "gen_upcall_argument: argument %u", arg));
	gen_insn(INSN_MOV, OP_SIZE_4, 0, 0);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_SP);
	gen_eight(arg * 4);
	gen_one(R_ARG0);
#endif
	return true;
}

static bool attr_w gen_upcall(struct codegen_context *ctx, unsigned offset, unsigned n_args, bool unspill)
{
#if defined(ARCH_X86_32)
	gen_insn(INSN_MOV, OP_SIZE_4, 0, 0);
	gen_one(R_AX);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_SP);
	gen_eight(ARG_SPACE + ARG_OFFSET + 4);

	gen_insn(INSN_CALL_INDIRECT, OP_SIZE_4, n_args, 0);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_AX);
	gen_eight(offset);
#elif defined(ARCH_X86_X32)
	gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, 0);
	gen_one(R_AX);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_UPCALL);
	gen_eight(offset);

	gen_insn(INSN_CALL_INDIRECT, OP_SIZE_8, n_args, 0);
	gen_one(R_AX);
#else
	gen_insn(INSN_CALL_INDIRECT, OP_SIZE_8, ctx->upcall_hacked_abi * CALL_HACKED_ABI + n_args, 0);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_UPCALL);
	gen_eight(offset);
#endif
	g(gen_upcall_end(ctx, offset, n_args, unspill));

	return true;
}

static bool attr_w gen_get_upcall_pointer(struct codegen_context *ctx, unsigned offset, unsigned op_size, unsigned reg)
{
#if defined(ARCH_X86_32)
	gen_insn(INSN_MOV, OP_SIZE_4, 0, 0);
	gen_one(reg);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_SP);
	gen_eight(ARG_SPACE + ARG_OFFSET + 4);

	gen_insn(INSN_MOV, op_size, 0, 0);
	gen_one(reg);
	gen_one(ARG_ADDRESS_1);
	gen_one(reg);
	gen_eight(offset);
#else
	gen_insn(INSN_MOV, op_size, 0, 0);
	gen_one(reg);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_UPCALL);
	gen_eight(offset);
#endif
	return true;
}

static bool attr_w gen_timestamp_test(struct codegen_context *ctx, uint32_t escape_label)
{
#if defined(ARCH_X86_32)
	gen_insn(INSN_MOV, OP_SIZE_4, 0, 0);
	gen_one(R_AX);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_SP);
	gen_eight(ARG_SPACE + ARG_OFFSET + 4);

	gen_insn(INSN_MOV, OP_SIZE_4, 0, 0);
	gen_one(R_DX);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_SP);
	gen_eight(ARG_SPACE + ARG_OFFSET + 8);

	gen_insn(INSN_CMP, OP_SIZE_4, 0, 1);
	gen_one(R_DX);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_AX);
	gen_eight(offsetof(struct cg_upcall_vector_s, ts));
#elif defined(TIMESTAMP_IN_REGISTER)
	gen_insn(INSN_CMP, OP_SIZE_4, 0, 1);
	gen_one(R_TIMESTAMP);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_UPCALL);
	gen_eight(offsetof(struct cg_upcall_vector_s, ts));
#else
	gen_insn(INSN_MOV, OP_SIZE_4, 0, 0);
	gen_one(R_AX);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_SP);
#if defined(ARCH_X86_WIN_ABI)
	gen_eight(ARG_SPACE);
#else
	gen_eight(0);
#endif
	gen_insn(INSN_CMP, OP_SIZE_4, 0, 1);
	gen_one(R_AX);
	gen_one(ARG_ADDRESS_1);
	gen_one(R_UPCALL);
	gen_eight(offsetof(struct cg_upcall_vector_s, ts));
#endif
	gen_insn(INSN_JMP_COND, OP_SIZE_4, COND_NE, 0);
	gen_label_ref(escape_label);

	return true;
}

#if defined(ARCH_X86_32)
static bool attr_w gen_callback_trampoline(struct codegen_context *ctx)
{
	gen_insn(INSN_ALU, OP_SIZE_4, ALU_SUB, 1);
	gen_one(R_SP);
	gen_one(R_SP);
	gen_one(ARG_IMM);
	gen_eight(8);

	g(gen_x86_push(ctx, R_DX, false));
	gen_insn(INSN_CALL_INDIRECT, OP_SIZE_4, 0, 0);
	gen_one(R_AX);

	gen_insn(INSN_ALU, OP_SIZE_4, ALU_ADD, 1);
	gen_one(R_SP);
	gen_one(R_SP);
	gen_one(ARG_IMM);
	gen_eight(12);

	gen_insn(INSN_RET, 0, 0, 0);

	return true;
}

static bool attr_w gen_callback(struct codegen_context *ctx, void (*callback)(void *ptr), void *ptr)
{
	g(gen_load_constant(ctx, R_AX, ptr_to_num(callback)));
	g(gen_load_constant(ctx, R_DX, ptr_to_num(ptr)));
	g(gen_load_constant(ctx, R_CX, ptr_to_num(callback_trampoline)));

	gen_insn(INSN_JMP_INDIRECT, 0, 0, 0);
	gen_one(R_CX);

	return true;
}
#else
static bool attr_w gen_callback(struct codegen_context *ctx, void (*callback)(void *ptr), void *ptr)
{
	g(gen_load_constant(ctx, R_ARG1, ptr_to_num(callback)));
	g(gen_load_constant(ctx, R_ARG0, ptr_to_num(ptr)));

	gen_insn(INSN_JMP_INDIRECT, 0, 0, 0);
	gen_one(R_ARG1);

	return true;
}
#endif
