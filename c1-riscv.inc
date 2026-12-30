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

#define OP_SIZE_NATIVE			OP_SIZE_8
#define OP_SIZE_ADDRESS			OP_SIZE_NATIVE

#define JMP_LIMIT			JMP_EXTRA_LONG

#define UNALIGNED_TRAP			(!cpu_test_feature(CPU_FEATURE_unaligned))

#define MOV_WRITES_FLAGS(dest, src)	0
#define ALU_WRITES_FLAGS(size, alu, is_mem, is_imm, imm)	0
#define ALU1_WRITES_FLAGS(alu)		0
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
#define ARCH_HAS_FUSED_MEMORY_ACCESSES	0
#define ARCH_HAS_DELAY_SLOTS(insn)	0
#define ARCH_HAS_FLAGS			0
#define ARCH_PREFERS_SX(size)		0
#define ARCH_REQUIRES_MOV_MASK(size)	0
#define ARCH_HAS_BWX			1
#define ARCH_HAS_MUL			1
#define ARCH_HAS_DIV			1
#define ARCH_HAS_ANDN			cpu_test_feature(CPU_FEATURE_zbb)
#define ARCH_HAS_2REG_M(st, fp, sz, sh, im)	0
#define ARCH_HAS_BTX(btx, size, cnst)	(((size) == OP_SIZE_8 || (cnst)) && cpu_test_feature(CPU_FEATURE_zbs))
#define ARCH_HAS_SHIFTED_ADD(bits)	((bits) <= 3 && cpu_test_feature(CPU_FEATURE_zba))
#define ARCH_HAS_CMOV			0
#define ARCH_SHIFT_SIZE			OP_SIZE_4
#define ARCH_BOOL_SIZE			OP_SIZE_NATIVE
#define ARCH_HAS_FP_GP_MOV(size)	1
#define ARCH_HAS_PC_RELATIVE_ADDRESSING	0
#define ARCH_NEEDS_BARRIER		0
#define ARCH_HAS_BITWISE_BOOL		0
#define ARCH_SPILL_FUNCTION(gr, fr)	((gr) + (fr) >= 4)

#define i_size(size)			OP_SIZE_NATIVE
#define i_size_rot(size)		maximum(size, OP_SIZE_4)
#define i_size_cmp(size)		OP_SIZE_NATIVE

#define R_ZERO		0x00
#define R_LR		0x01
#define R_SP		0x02
#define R_GP		0x03
#define R_TP		0x04
#define R_T0		0x05
#define R_T1		0x06
#define R_T2		0x07
#define R_S0		0x08
#define R_S1		0x09
#define R_A0		0x0a
#define R_A1		0x0b
#define R_A2		0x0c
#define R_A3		0x0d
#define R_A4		0x0e
#define R_A5		0x0f
#define R_A6		0x10
#define R_A7		0x11
#define R_S2		0x12
#define R_S3		0x13
#define R_S4		0x14
#define R_S5		0x15
#define R_S6		0x16
#define R_S7		0x17
#define R_S8		0x18
#define R_S9		0x19
#define R_S10		0x1a
#define R_S11		0x1b
#define R_T3		0x1c
#define R_T4		0x1d
#define R_T5		0x1e
#define R_T6		0x1f

#define R_FT0		0x20
#define R_FT1		0x21
#define R_FT2		0x22
#define R_FT3		0x23
#define R_FT4		0x24
#define R_FT5		0x25
#define R_FT6		0x26
#define R_FT7		0x27
#define R_FS0		0x28
#define R_FS1		0x29
#define R_FA0		0x2a
#define R_FA1		0x2b
#define R_FA2		0x2c
#define R_FA3		0x2d
#define R_FA4		0x2e
#define R_FA5		0x2f
#define R_FA6		0x30
#define R_FA7		0x31
#define R_FS2		0x32
#define R_FS3		0x33
#define R_FS4		0x34
#define R_FS5		0x35
#define R_FS6		0x36
#define R_FS7		0x37
#define R_FS8		0x38
#define R_FS9		0x39
#define R_FS10		0x3a
#define R_FS11		0x3b
#define R_FT8		0x3c
#define R_FT9		0x3d
#define R_FT10		0x3e
#define R_FT11		0x3f

#define R_MAX		0x40

#define R_FRAME		R_S0
#define R_UPCALL	R_S1
#define R_TIMESTAMP	R_S2

#define R_SCRATCH_1	R_A0
#define R_SCRATCH_2	R_A1
#define R_SCRATCH_3	R_A2
#define R_SCRATCH_4	R_SAVED_2
#define R_SCRATCH_NA_1	R_LR
#ifdef HAVE_BITWISE_FRAME
#define R_SCRATCH_NA_2	R_A5
#define R_SCRATCH_NA_3	R_A6
#endif

#define R_SAVED_1	R_S3
#define R_SAVED_2	R_S4

#define R_ARG0		R_A0
#define R_ARG1		R_A1
#define R_ARG2		R_A2
#define R_ARG3		R_A3
#define R_RET0		R_A0
#define R_RET1		R_A1
#define R_RET_IP	R_RET1

#define R_OFFSET_IMM	R_T0
#define R_CONST_IMM	R_T1
#define R_CONST_HELPER	R_T2
#define R_CMP_RESULT	R_T1

#define FR_SCRATCH_1	R_FT0
#define FR_SCRATCH_2	R_FT1
#define FR_SCRATCH_3	R_FT2

#define SUPPORTED_FP		(0x6 + cpu_test_feature(CPU_FEATURE_zfh))
#define RISCV_HFMIN		cpu_test_feature(CPU_FEATURE_zfhmin)
#define SUPPORTED_FP_CVT(f, t)	(((SUPPORTED_FP | RISCV_HFMIN) >> (f)) & ((SUPPORTED_FP | RISCV_HFMIN) >> (t)) & 1)
#define SUPPORTED_FP_FMA	SUPPORTED_FP
#define FP_REGISTERS(real_size) 1

#define FRAME_SIZE	(optimize_int ? 0x70 : 0xd0)

static bool reg_is_fp(unsigned reg)
{
	return reg >= 0x20 && reg < 0x40;
}

static const uint8_t regs_saved[] = { R_S5, R_S6, R_S7, R_S8, R_S9, R_S10, R_S11 };
static const uint8_t regs_volatile[] = { R_A3, R_A4,
#ifndef HAVE_BITWISE_FRAME
	R_A5,
	R_A6,
#endif
	R_A7, R_T3, R_T4, R_T5, R_T6, R_OFFSET_IMM };
static const uint8_t fp_saved[] = { R_FS0, R_FS1, R_FS2, R_FS3, R_FS4, R_FS5, R_FS6, R_FS7, R_FS8, R_FS9, R_FS10, R_FS11 };
#define n_fp_saved(real_type) (optimize_int ? 0 : n_array_elements(fp_saved))
static const uint8_t fp_volatile[] = { R_FT3, R_FT4, R_FT5, R_FT6, R_FT7, R_FA0, R_FA1, R_FA2, R_FA3, R_FA4, R_FA5, R_FA6, R_FA7, R_FT8, R_FT9, R_FT10, R_FT11 };

#define reg_is_saved(r)	((r) == R_SP || ((r) >= R_S0 && (r) <= R_S1) || ((r) >= R_S2 && (r) <= R_S11) || ((r) >= R_FS0 && (r) <= R_FS1) || ((r) >= R_FS2 && (r) <= R_FS11))

static const struct {
	uint32_t l;
	uint16_t s;
} riscv_compress[] = {
#include "riscv-c.inc"
};

static bool attr_w gen_load_constant(struct codegen_context *ctx, unsigned reg, uint64_t c)
{
	unsigned r = R_ZERO;
	int32_t c1, c2, c3, c4;

	c1 = c & 0xfffUL;
	if (c1 & 0x800)
		c1 |= -0x800;
	if (c1 < 0)
		c += 0x1000UL;

	c2 = (c >> 12) & 0xfffffUL;
	if (c2 & 0x80000)
		c2 |= -0x80000;
	if (c2 < 0)
		c += 0x100000000UL;

	c3 = (c >> 32) & 0xfffUL;
	if (c3 & 0x800)
		c3 |= -0x800;
	if (c3 < 0)
		c += 0x100000000000UL;

	c4 = c >> 44;
	if (c4 & 0x80000)
		c4 |= -0x80000;

	if (c4) {
		gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
		gen_one(reg);
		gen_one(ARG_IMM);
		gen_eight((uint64_t)c4 << 12);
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
		gen_one(r);
		gen_one(r);
		gen_one(ARG_IMM);
		gen_eight(32);
	}
	if (c2) {
		if (r != R_ZERO) {
			gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
			gen_one(R_CONST_HELPER);
			gen_one(ARG_IMM);
			gen_eight((uint64_t)c2 << 12);

			gen_insn(INSN_ALU, OP_SIZE_NATIVE, ALU_ADD, 0);
			gen_one(r);
			gen_one(r);
			gen_one(R_CONST_HELPER);
		} else {
			gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
			gen_one(reg);
			gen_one(ARG_IMM);
			gen_eight((uint64_t)c2 << 12);
			r = reg;
		}
	}
	if (c1 || r == R_ZERO) {
		gen_insn(INSN_ALU, OP_SIZE_NATIVE, ALU_ADD, 0);
		gen_one(reg);
		gen_one(r);
		gen_one(ARG_IMM);
		gen_eight(c1);
	}
	return true;
}

static bool attr_w gen_address(struct codegen_context *ctx, unsigned base, int64_t imm, unsigned purpose, unsigned size)
{
	ctx->base_reg = base;
	ctx->offset_imm = imm;
	ctx->offset_reg = false;
	switch (purpose) {
		case IMM_PURPOSE_LDR_OFFSET:
		case IMM_PURPOSE_LDR_SX_OFFSET:
		case IMM_PURPOSE_STR_OFFSET:
		case IMM_PURPOSE_VLDR_VSTR_OFFSET:
		case IMM_PURPOSE_MVI_CLI_OFFSET:
			if (likely(imm >= -0x800) && likely(imm < 0x800))
				return true;
			break;
		default:
			internal(file_line, "gen_address: invalid purpose %u (imm %"PRIxMAX", size %u)", purpose, (uintmax_t)imm, size);
	}
	if (unlikely(ctx->r_offset_imm_allocated)) {
		ctx->r_offset_imm_retry = true;
		return false;
	}
	g(gen_load_constant(ctx, R_OFFSET_IMM, imm));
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
	switch (purpose) {
		case IMM_PURPOSE_STORE_VALUE:
			if (!imm)
				return true;
			break;
		case IMM_PURPOSE_ADD:
		case IMM_PURPOSE_AND:
		case IMM_PURPOSE_OR:
		case IMM_PURPOSE_XOR:
		case IMM_PURPOSE_TEST:
		case IMM_PURPOSE_CMP:
		case IMM_PURPOSE_CMP_LOGICAL:
			if (likely(imm >= -0x800) && likely(imm < 0x800))
				return true;
			break;
		case IMM_PURPOSE_SUB:
			if (likely(imm > -0x800) && likely(imm <= 0x800))
				return true;
			break;
		case IMM_PURPOSE_ANDN:
			break;
		case IMM_PURPOSE_JMP_2REGS:
		case IMM_PURPOSE_JMP_2REGS_LOGICAL:
			break;
		case IMM_PURPOSE_MUL:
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
	unsigned reg;

	g(gen_imm(ctx, -FRAME_SIZE, IMM_PURPOSE_ADD, OP_SIZE_NATIVE));
	gen_insn(INSN_ALU, OP_SIZE_NATIVE, ALU_ADD, 0);
	gen_one(R_SP);
	gen_one(R_SP);
	gen_imm_offset();

	g(gen_address(ctx, R_SP, FRAME_SIZE - 0x08, IMM_PURPOSE_STR_OFFSET, OP_SIZE_NATIVE));
	gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
	gen_address_offset();
	gen_one(R_LR);

	g(gen_address(ctx, R_SP, FRAME_SIZE - 0x10, IMM_PURPOSE_STR_OFFSET, OP_SIZE_NATIVE));
	gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
	gen_address_offset();
	gen_one(R_S0);

	g(gen_address(ctx, R_SP, FRAME_SIZE - 0x18, IMM_PURPOSE_STR_OFFSET, OP_SIZE_NATIVE));
	gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
	gen_address_offset();
	gen_one(R_S1);

	for (reg = R_S2; reg <= R_S11; reg++) {
		g(gen_address(ctx, R_SP, FRAME_SIZE - 0x20 - 8 * (reg - R_S2), IMM_PURPOSE_STR_OFFSET, OP_SIZE_NATIVE));
		gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
		gen_address_offset();
		gen_one(reg);
	}

	if (!optimize_int) {
		g(gen_address(ctx, R_SP, FRAME_SIZE - 0x70, IMM_PURPOSE_VLDR_VSTR_OFFSET, OP_SIZE_8));
		gen_insn(INSN_MOV, OP_SIZE_8, 0, 0);
		gen_address_offset();
		gen_one(R_FS0);

		g(gen_address(ctx, R_SP, FRAME_SIZE - 0x78, IMM_PURPOSE_VLDR_VSTR_OFFSET, OP_SIZE_8));
		gen_insn(INSN_MOV, OP_SIZE_8, 0, 0);
		gen_address_offset();
		gen_one(R_FS1);

		for (reg = R_FS2; reg <= R_FS11; reg++) {
			g(gen_address(ctx, R_SP, FRAME_SIZE - 0x80 - 8 * (reg - R_FS2), IMM_PURPOSE_VLDR_VSTR_OFFSET, OP_SIZE_8));
			gen_insn(INSN_MOV, OP_SIZE_8, 0, 0);
			gen_address_offset();
			gen_one(reg);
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
	unsigned reg;

	gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
	gen_one(R_RET0);
	gen_one(R_FRAME);

	if (!optimize_int) {
		for (reg = R_FS11; reg >= R_FS2; reg--) {
			g(gen_address(ctx, R_SP, FRAME_SIZE - 0x80 - 8 * (reg - R_FS2), IMM_PURPOSE_VLDR_VSTR_OFFSET, OP_SIZE_8));
			gen_insn(INSN_MOV, OP_SIZE_8, 0, 0);
			gen_one(reg);
			gen_address_offset();
		}

		g(gen_address(ctx, R_SP, FRAME_SIZE - 0x78, IMM_PURPOSE_VLDR_VSTR_OFFSET, OP_SIZE_8));
		gen_insn(INSN_MOV, OP_SIZE_8, 0, 0);
		gen_one(R_FS1);
		gen_address_offset();

		g(gen_address(ctx, R_SP, FRAME_SIZE - 0x70, IMM_PURPOSE_VLDR_VSTR_OFFSET, OP_SIZE_8));
		gen_insn(INSN_MOV, OP_SIZE_8, 0, 0);
		gen_one(R_FS0);
		gen_address_offset();
	}
	for (reg = R_S11; reg >= R_S2; reg--) {
		g(gen_address(ctx, R_SP, FRAME_SIZE - 0x20 - 8 * (reg - R_S2), IMM_PURPOSE_STR_OFFSET, OP_SIZE_NATIVE));
		gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
		gen_one(reg);
		gen_address_offset();
	}

	g(gen_address(ctx, R_SP, FRAME_SIZE - 0x18, IMM_PURPOSE_LDR_OFFSET, OP_SIZE_NATIVE));
	gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
	gen_one(R_S1);
	gen_address_offset();

	g(gen_address(ctx, R_SP, FRAME_SIZE - 0x10, IMM_PURPOSE_LDR_OFFSET, OP_SIZE_NATIVE));
	gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
	gen_one(R_S0);
	gen_address_offset();

	g(gen_address(ctx, R_SP, FRAME_SIZE - 0x08, IMM_PURPOSE_LDR_OFFSET, OP_SIZE_NATIVE));
	gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, 0);
	gen_one(R_LR);
	gen_address_offset();

	g(gen_imm(ctx, FRAME_SIZE, IMM_PURPOSE_ADD, OP_SIZE_NATIVE));
	gen_insn(INSN_ALU, OP_SIZE_NATIVE, ALU_ADD, 0);
	gen_one(R_SP);
	gen_one(R_SP);
	gen_imm_offset();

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
	g(gen_get_upcall_pointer(ctx, offset, OP_SIZE_ADDRESS, R_SCRATCH_NA_1));

	gen_insn(INSN_CALL_INDIRECT, OP_SIZE_ADDRESS, n_args, 0);
	gen_one(R_SCRATCH_NA_1);

	g(gen_upcall_end(ctx, offset, n_args, unspill));

	return true;
}

static bool attr_w gen_cmp_test_jmp(struct codegen_context *ctx, unsigned insn, unsigned op_size, unsigned reg1, unsigned reg2, unsigned cond, uint32_t label);

static bool attr_w gen_timestamp_test(struct codegen_context *ctx, uint32_t escape_label)
{
	g(gen_address(ctx, R_UPCALL, offsetof(struct cg_upcall_vector_s, ts), IMM_PURPOSE_LDR_SX_OFFSET, OP_SIZE_4));
	gen_insn(INSN_MOVSX, OP_SIZE_4, 0, 0);
	gen_one(R_SCRATCH_1);
	gen_address_offset();

	g(gen_cmp_test_jmp(ctx, INSN_CMP, OP_SIZE_NATIVE, R_SCRATCH_1, R_TIMESTAMP, COND_NE, escape_label));

	return true;
}

#ifdef CODEGEN_JOIN_ESCAPES
static bool attr_w gen_jump_to_escape(struct codegen_context *ctx)
{
	g(gen_get_upcall_pointer(ctx, offsetof(struct cg_upcall_vector_s, escape), OP_SIZE_ADDRESS, R_A2));

	gen_insn(INSN_JMP_INDIRECT, 0, 2, 0);
	gen_one(R_A2);

	return true;
}
#endif

static bool attr_w gen_callback(struct codegen_context *ctx, void (*callback)(void *ptr), void *ptr)
{
	g(gen_load_constant(ctx, R_ARG1, ptr_to_num(callback)));
	g(gen_load_constant(ctx, R_ARG0, ptr_to_num(ptr)));

	gen_insn(INSN_JMP_INDIRECT, 0, 0, 0);
	gen_one(R_ARG1);

	return true;
}
