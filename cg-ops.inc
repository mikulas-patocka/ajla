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

static bool attr_w gen_flat_move_copy(struct codegen_context *ctx, frame_t slot_1, frame_t slot_r)
{
	uint32_t escape_label;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	g(gen_test_1_cached(ctx, slot_1, escape_label));

	g(gen_memcpy_slots(ctx, slot_r, slot_1));

	flag_set(ctx, slot_1, false);
	flag_set(ctx, slot_r, false);

	return true;
}

static bool attr_w gen_ref_move_copy(struct codegen_context *ctx, code_t code, frame_t slot_1, frame_t slot_r)
{
	unsigned reg;
	if (flag_must_be_flat(ctx, slot_r)) {
		uint32_t escape_label = alloc_escape_label(ctx);
		if (unlikely(!escape_label))
			return false;
		gen_insn(INSN_JMP, 0, 0, 0);
		gen_label_ref(escape_label);
		return true;
	}
	g(gen_frame_get_slot(ctx, slot_1, R_SCRATCH_1, &reg));
	if (!da(ctx->fn,function)->local_variables_flags[slot_1].must_be_data &&
	     da(ctx->fn,function)->local_variables_flags[slot_r].must_be_data) {
		uint32_t escape_label = alloc_escape_label(ctx);
		if (unlikely(!escape_label))
			return false;
		g(gen_ptr_is_thunk(ctx, reg, slot_1, escape_label));
		ctx->flag_cache[slot_r] |= FLAG_CACHE_IS_NOT_THUNK;
	}
	if (da(ctx->fn,function)->local_variables_flags[slot_1].must_be_data <
	    da(ctx->fn,function)->local_variables_flags[slot_r].must_be_data &&
	    da(ctx->fn,function)->local_variables_flags[slot_r].must_be_data >= 2) {
		unsigned reg2;
		uint32_t escape_label = alloc_escape_label(ctx);
		if (unlikely(!escape_label))
			return false;
#ifdef POINTER_COMPRESSION
		g(gen_decompress_pointer(ctx, ARCH_PREFERS_SX(OP_SIZE_SLOT), R_SCRATCH_3, reg, 0));
		reg2 = R_SCRATCH_3;
#else
		reg2 = reg;
#endif
		g(gen_compare_ptr_tag(ctx, reg2, DATA_TAG_array_flat, COND_NE, escape_label, R_SCRATCH_2, false, false));
	}
	g(gen_frame_store(ctx, OP_SIZE_SLOT, slot_r, 0, reg));
	g(gen_set_1(ctx, R_FRAME, slot_r, 0, true));
	flag_set(ctx, slot_r, true);
	if (code == OPCODE_REF_COPY) {
		g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_pointer_reference_owned), 1, true));
		g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, reg));
		g(gen_upcall_argument(ctx, 0));
		g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_pointer_reference_owned), 1, true));
	} else if (code == OPCODE_REF_MOVE && !da(ctx->fn,function)->local_variables_flags[slot_1].may_be_borrowed) {
		g(gen_set_1(ctx, R_FRAME, slot_1, 0, false));
		flag_set(ctx, slot_1, false);
	} else {
		uint32_t label_id;
		if (unlikely(!(label_id = alloc_label(ctx, LABEL_SKIPCALL))))
			return false;
		if (flag_is_set(ctx, slot_1)) {
			g(gen_set_1(ctx, R_FRAME, slot_1, 0, false));
			goto move_it;
		}
		if (flag_is_clear(ctx, slot_1))
			goto do_reference;
		g(gen_test_1(ctx, R_FRAME, slot_1, 0, label_id, false, TEST_CLEAR));
do_reference:
		g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_pointer_reference_owned), 1, true));
		g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, reg));
		g(gen_upcall_argument(ctx, 0));
		g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_pointer_reference_owned), 1, true));
move_it:
		gen_label(label_id);
		if (code == OPCODE_REF_MOVE_CLEAR)
			g(gen_frame_clear(ctx, OP_SIZE_SLOT, slot_1));
		flag_set(ctx, slot_1, false);
	}
	return true;
}

static bool attr_w gen_box_move_copy(struct codegen_context *ctx, code_t code, frame_t slot_1, frame_t slot_r)
{
	if (flag_must_be_flat(ctx, slot_r)) {
		uint32_t escape_label = alloc_escape_label(ctx);
		if (unlikely(!escape_label))
			return false;
		gen_insn(INSN_JMP, 0, 0, 0);
		gen_label_ref(escape_label);
		return true;
	}

	if (slot_is_register(ctx, slot_1))
		g(spill(ctx, slot_1));

	if (code != OPCODE_BOX_MOVE_CLEAR) {
		g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_ipret_copy_variable_to_pointer_noderef), 2, true));

		g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, R_FRAME));
		g(gen_upcall_argument(ctx, 0));

		g(gen_load_constant(ctx, R_ARG1, slot_1));
		g(gen_upcall_argument(ctx, 1));

		g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_ipret_copy_variable_to_pointer_noderef), 2, true));
	} else {
		g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_ipret_copy_variable_to_pointer_deref), 2, true));

		g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, R_FRAME));
		g(gen_upcall_argument(ctx, 0));

		g(gen_load_constant(ctx, R_ARG1, slot_1));
		g(gen_upcall_argument(ctx, 1));

		g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_ipret_copy_variable_to_pointer_deref), 2, true));

		flag_set(ctx, slot_1, false);
	}

	g(gen_frame_set_pointer(ctx, slot_r, R_RET0, false, false));

	return true;
}

static bool attr_w gen_dereference(struct codegen_context *ctx, frame_t slot_1, bool clear, bool op_bnd)
{
	bool need_bit_test;
	uint32_t label_id;
	if (flag_is_clear(ctx, slot_1))
		goto skip_dereference;
	need_bit_test = !flag_is_set(ctx, slot_1);
	if (need_bit_test) {
		if (unlikely(!(label_id = alloc_label(ctx, op_bnd ? LABEL_OP_BOUNDARY : LABEL_SKIPCALL))))
			return false;
		g(gen_test_1(ctx, R_FRAME, slot_1, 0, label_id, true, TEST_CLEAR));
	} else {
		g(gen_set_1(ctx, R_FRAME, slot_1, 0, false));
		label_id = 0;	/* avoid warning */
	}
	g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_pointer_dereference), 1, true));
	g(gen_frame_load(ctx, OP_SIZE_SLOT, garbage, slot_1, 0, false, R_ARG0));
	g(gen_upcall_argument(ctx, 0));
	g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_pointer_dereference), 1, true));
	if (need_bit_test)
		gen_label(label_id);
skip_dereference:
	if (clear)
		g(gen_frame_clear(ctx, OP_SIZE_SLOT, slot_1));
	flag_set_unknown(ctx, slot_1);
	flag_set(ctx, slot_1, false);
	return true;
}

static bool attr_w gen_prepare_cond_jump(struct codegen_context *ctx, frame_t slot, bool no_load_op, unsigned *reg)
{
	unsigned size = log_2(sizeof(ajla_flat_option_t));
	size_t attr_unused offset;

	if (no_load_op)
		goto no_load_op;
	if (slot_is_register(ctx, slot))
		goto no_load_op;

#if defined(ARCH_M68K) || defined(ARCH_S390) || defined(ARCH_X86)
	offset = (size_t)slot * slot_size;
#if defined(ARCH_S390)
	if (size != OP_SIZE_1)
		goto no_load_op;
#endif
	g(gen_address(ctx, R_FRAME, offset, IMM_PURPOSE_MVI_CLI_OFFSET, size));
	gen_insn(INSN_CMP, size, 0, 2);
	gen_address_offset();
	gen_one(ARG_IMM);
	gen_eight(0);
	*reg = -1U;
	return true;
#endif

no_load_op:
	g(gen_frame_get(ctx, size, i_size(size) == size ? garbage : native, slot, R_SCRATCH_1, reg));
	return true;
}

#define CMOV_FLAGS	1
#define CMOV_REG	2
#define CMOV_RISCV	4
#define CMOV_SSE41	8

static unsigned query_cmov(const struct type *type, unsigned *op_size)
{
	unsigned allowed_cmov = 0;
	unsigned arch_has_cmov = ARCH_HAS_CMOV;
#if defined(ARCH_IA64)
	arch_has_cmov = 0;
#endif
	if (unlikely(!is_power_of_2(type->size))) {
		*op_size = -1U;	/* avoid warning */
		return 0;
	}
	*op_size = log_2(type->size);
	if (unlikely(*op_size > OP_SIZE_64))
		return 0;
	if (arch_has_cmov & 0x1) {
		if (TYPE_IS_FLAT(type) && !TYPE_TAG_IS_REAL(type->tag) && *op_size <= OP_SIZE_NATIVE) {
			if (type->size == type->align || !UNALIGNED_TRAP)
				allowed_cmov |= CMOV_FLAGS;
		}
		if (arch_has_cmov & 0x20 && TYPE_TAG_IS_REAL(type->tag) && (SUPPORTED_FP >> TYPE_TAG_IDX_REAL(type->tag)) & 1) {
			allowed_cmov |= CMOV_FLAGS;
		}
	}
	if (arch_has_cmov & 0x8) {
		if (TYPE_IS_FLAT(type) && !TYPE_TAG_IS_REAL(type->tag) && *op_size <= OP_SIZE_NATIVE) {
			if (type->size == type->align || !UNALIGNED_TRAP)
				allowed_cmov |= CMOV_REG;
		}
		if (arch_has_cmov & 0x20 && TYPE_TAG_IS_REAL(type->tag) && (SUPPORTED_FP >> TYPE_TAG_IDX_REAL(type->tag)) & 1) {
			allowed_cmov |= CMOV_REG;
		}
	}
#if defined(ARCH_LOONGARCH64)
	if (!TYPE_TAG_IS_REAL(type->tag) && *op_size <= OP_SIZE_NATIVE)
		if (type->size == type->align || !UNALIGNED_TRAP)
			allowed_cmov |= CMOV_RISCV;
#endif
#if defined(ARCH_MIPS)
	if (MIPS_R6 && !TYPE_TAG_IS_REAL(type->tag) && *op_size <= OP_SIZE_NATIVE)
		if (type->size == type->align || !UNALIGNED_TRAP)
			allowed_cmov |= CMOV_RISCV;
#endif
#if defined(ARCH_RISCV64)
	if (cpu_test_feature(CPU_FEATURE_zicond) && !TYPE_TAG_IS_REAL(type->tag) && *op_size <= OP_SIZE_NATIVE)
		if (type->size == type->align || !UNALIGNED_TRAP)
			allowed_cmov |= CMOV_RISCV;
#endif
#if defined(ARCH_X86)
	if (cpu_test_feature(CPU_FEATURE_sse41) && TYPE_TAG_IS_REAL(type->tag) && TYPE_TAG_IDX_REAL(type->tag) != 0 && (SUPPORTED_FP >> TYPE_TAG_IDX_REAL(type->tag)) & 1 && *op_size <= OP_SIZE_NATIVE) {
		allowed_cmov |= CMOV_SSE41;
	}
	if (*op_size == OP_SIZE_1)
		*op_size = OP_SIZE_2;
#endif
	return allowed_cmov;
}

static bool attr_w gen_select_flat(struct codegen_context *ctx, frame_t slot_1, frame_t slot_2, frame_t slot_3, frame_t slot_r)
{
	const struct type *type = get_type_of_local(ctx, slot_r);
	unsigned attr_unused size = log_2(sizeof(ajla_flat_option_t));
	unsigned reg;
	uint32_t label_x, label_y;
	unsigned cond = COND_NE;
	unsigned op_size, i_op_size;
	unsigned qc;
	unsigned r_scratch_3 = R_SCRATCH_3;
	unsigned r_scratch_2 = R_SCRATCH_2;

	label_x = alloc_label(ctx, LABEL_OP_BOUNDARY);
	if (unlikely(!label_x))
		return false;

	if (slot_r == slot_2) {
		frame_t s = slot_2;
		slot_2 = slot_3;
		slot_3 = s;
		cond ^= 1;
	}

	if (slot_r != slot_3) {
		label_y = alloc_label(ctx, LABEL_OP_BOUNDARY);
		if (unlikely(!label_y))
			return false;
	} else {
		label_y = 0;	/* avoid warning */
	}

	qc = query_cmov(type, &op_size);
#if defined(ARCH_POWER)
	if ((slot_is_register(ctx, slot_2) && reg_is_cr(ctx->registers[slot_2])) ||
	    (slot_is_register(ctx, slot_3) && reg_is_cr(ctx->registers[slot_3])) ||
	    (slot_is_register(ctx, slot_r) && reg_is_cr(ctx->registers[slot_r])))
		qc = 0;
#endif
	if (!TYPE_TAG_IS_REAL(type->tag))
		i_op_size = i_size(op_size);
	else
		i_op_size = op_size;

	if (TYPE_TAG_IS_REAL(type->tag)) {
#ifdef FR_SCRATCH_2
		r_scratch_3 = FR_SCRATCH_1;
		r_scratch_2 = FR_SCRATCH_2;
#else
		qc = 0;
#endif
	}

	g(gen_prepare_cond_jump(ctx, slot_1, (qc & CMOV_SSE41) != 0, &reg));
	if (reg != -1U) {
		if (qc & CMOV_REG) {
			unsigned reg2, reg3, tgt;
			g(gen_frame_get(ctx, op_size, garbage, slot_3, r_scratch_3, &reg3));
			g(gen_frame_get(ctx, op_size, garbage, slot_2, r_scratch_2, &reg2));
			tgt = gen_frame_target(ctx, slot_r, slot_1, NO_FRAME_T, r_scratch_3);
			g(gen_mov(ctx, i_op_size, tgt, reg3));
			reg3 = tgt;
			gen_insn(INSN_MOVR, i_op_size, cond ^ 1, 0);
			gen_one(tgt);
			gen_one(reg3);
			gen_one(reg);
			gen_one(reg2);
			g(gen_frame_store(ctx, op_size, slot_r, 0, tgt));
			return true;
		}
		if (qc & CMOV_RISCV) {
			unsigned reg2, reg3, tgt;
			g(gen_frame_get(ctx, op_size, garbage, slot_3, r_scratch_3, &reg3));
			g(gen_frame_get(ctx, op_size, garbage, slot_2, r_scratch_2, &reg2));
			tgt = gen_frame_target(ctx, slot_r, NO_FRAME_T, NO_FRAME_T, r_scratch_3);
			g(gen_3address_alu(ctx, i_op_size, cond == COND_NE ? ALU_CZERO_EQZ : ALU_CZERO_NEZ, R_SCRATCH_4, reg3, reg, 0));
			g(gen_3address_alu(ctx, i_op_size, cond == COND_NE ? ALU_CZERO_NEZ : ALU_CZERO_EQZ, tgt, reg2, reg, 0));
			g(gen_3address_alu(ctx, i_op_size, ALU_OR, tgt, tgt, R_SCRATCH_4, 0));
			g(gen_frame_store(ctx, op_size, slot_r, 0, tgt));
			return true;
		}
		if (qc & CMOV_FLAGS) {
			gen_insn(INSN_TEST, i_size(size), 0, 1);
			gen_one(reg);
			gen_one(reg);
			goto do_cmov;
		}
#if defined(ARCH_X86)
		if (qc & CMOV_SSE41) {
			unsigned reg2, reg3, tgt;
			if (cond == COND_E) {
				frame_t s = slot_2;
				slot_2 = slot_3;
				slot_3 = s;
				cond ^= 1;
			}
			if (!ARCH_HAS_32_FP_REGS) {
				g(gen_extend(ctx, ARCH_BOOL_SIZE, native, R_SCRATCH_1, reg));
				g(gen_2address_alu1(ctx, op_size, ALU1_NEG, R_SCRATCH_1, R_SCRATCH_1, 0));
				g(gen_mov(ctx, op_size, FR_SCRATCH_1, R_SCRATCH_1));
				g(gen_frame_get(ctx, op_size, garbage, slot_2, r_scratch_2, &reg2));
				g(gen_frame_get(ctx, op_size, garbage, slot_3, FR_SCRATCH_3, &reg3));
				tgt = gen_frame_target(ctx, slot_r, slot_3, NO_FRAME_T, r_scratch_2);
				if (!ARCH_IS_3ADDRESS_FP) {
					if (tgt != reg2) {
						g(gen_mov(ctx, op_size, tgt, reg2));
						reg2 = tgt;
					}
				}
				gen_insn(INSN_FP_BLEND, op_size, 0, 0);
				gen_one(tgt);
				gen_one(reg2);
				gen_one(FR_SCRATCH_1);
				gen_one(reg3);
				g(gen_frame_store(ctx, op_size, slot_r, 0, tgt));
				return true;
			} else {
				g(gen_mov(ctx, OP_SIZE_2, KR_SCRATCH_1, reg));
				g(gen_frame_get(ctx, op_size, garbage, slot_2, r_scratch_2, &reg2));
				g(gen_frame_get(ctx, op_size, garbage, slot_3, r_scratch_3, &reg3));
				tgt = gen_frame_target(ctx, slot_r, NO_FRAME_T, NO_FRAME_T, r_scratch_2);
				gen_insn(INSN_FP_BLEND, op_size, 0, 0);
				gen_one(tgt);
				gen_one(reg2);
				gen_one(KR_SCRATCH_1);
				gen_one(reg3);
				g(gen_frame_store(ctx, op_size, slot_r, 0, tgt));
				return true;
			}
		}
#endif
		g(gen_jmp_on_zero(ctx, i_size(size), reg, cond, label_x));
	} else {
do_cmov:
		if (qc & CMOV_FLAGS) {
			unsigned reg2, reg3, tgt;
			g(gen_frame_get(ctx, op_size, garbage, slot_3, r_scratch_3, &reg3));
			tgt = gen_frame_target(ctx, slot_r, NO_FRAME_T, NO_FRAME_T, r_scratch_3);
			if (!(ARCH_HAS_CMOV & 0x2)) {
				g(gen_mov(ctx, i_op_size, tgt, reg3));
				reg3 = tgt;
			}
			if (ARCH_HAS_CMOV & 0x4 && !slot_is_register(ctx, slot_2)
#if defined(ARCH_S390)
				&& op_size == i_op_size
#endif
			    ) {
				g(gen_address(ctx, R_FRAME, (size_t)slot_2 * slot_size, IMM_PURPOSE_LDR_OFFSET, op_size));
				gen_insn(INSN_CMOV, op_size, cond ^ 1, 0);
				gen_one(tgt);
				gen_one(reg3);
				gen_address_offset();
				goto store_result;
			}
			g(gen_frame_get(ctx, op_size, garbage, slot_2, r_scratch_2, &reg2));
			gen_insn(INSN_CMOV, i_op_size, cond ^ 1, 0);
			gen_one(tgt);
			gen_one(reg3);
			gen_one(reg2);
store_result:
			g(gen_frame_store(ctx, op_size, slot_r, 0, tgt));
			return true;
		}
		gen_insn(INSN_JMP_COND, i_size(size), cond, 0);
		gen_label_ref(label_x);
	}

	g(gen_memcpy_slots(ctx, slot_r, slot_2));
	if (slot_r != slot_3) {
		gen_insn(INSN_JMP, 0, 0, 0);
		gen_label_ref(label_y);

		gen_label(label_x);
		g(gen_memcpy_slots(ctx, slot_r, slot_3));

		gen_label(label_y);
	} else {
		gen_label(label_x);
	}

	return true;
}

static bool attr_w gen_select_const(struct codegen_context *ctx, unsigned op_size, frame_t slot_1, frame_t slot_2, frame_t slot_3, frame_t slot_r)
{
	unsigned size = log_2(sizeof(ajla_flat_option_t));
	unsigned reg, tgt;
	bool dual = false;
	if (op_size > OP_SIZE_NATIVE) {
		op_size = OP_SIZE_NATIVE;
		dual = true;
	}
	tgt = gen_frame_target(ctx, slot_r, NO_FRAME_T, NO_FRAME_T, R_SCRATCH_1);
	g(gen_frame_get(ctx, size, native, slot_1, tgt, &reg));
	/*gen_insn(INSN_NOP, 0, 0, 0);*/
	if (slot_2 == 0 && slot_3 == 1) {
		if (!dual) {
			tgt = reg;
		} else {
			g(gen_mov(ctx, i_size(op_size), tgt, reg));
		}
		goto skip_neg;
	}
	g(gen_2address_alu1(ctx, i_size(op_size), ALU1_NEG, tgt, reg, 0));
	if ((int32_t)(slot_2 ^ slot_3) != -1)
		g(gen_3address_alu_imm(ctx, i_size(op_size), ALU_AND, tgt, tgt, (int32_t)(slot_2 ^ slot_3), 0));
	if (slot_2)
		g(gen_3address_alu_imm(ctx, i_size(op_size), ALU_XOR, tgt, tgt, (int32_t)slot_2, 0));
skip_neg:

	if (!dual) {
		g(gen_frame_store(ctx, op_size, slot_r, 0, tgt));
	} else {
#if defined(ARCH_X86)
		gen_insn(INSN_CWD, OP_SIZE_NATIVE, 0, 0);
		gen_one(R_SCRATCH_2);
		gen_one(R_SCRATCH_1);
#else
		g(gen_3address_rot_imm(ctx, OP_SIZE_NATIVE, ROT_SAR, R_SCRATCH_2, tgt, (1U << (OP_SIZE_NATIVE + 3)) - 1, 0));
#endif
		g(gen_frame_store_2(ctx, OP_SIZE_NATIVE, slot_r, 0, tgt, R_SCRATCH_2));
	}
	return true;
}

static bool attr_w gen_select_ptr(struct codegen_context *ctx, frame_t slot_1, frame_t slot_2, frame_t slot_3, frame_t slot_r, frame_t flags)
{
	unsigned attr_unused size = log_2(sizeof(ajla_flat_option_t));
	unsigned reg;
	uint32_t label_x, label_y;
	unsigned cond = COND_NE;

	label_x = alloc_label(ctx, LABEL_SKIPCALL);
	if (unlikely(!label_x))
		return false;

	label_y = alloc_label(ctx, LABEL_SKIPCALL);
	if (unlikely(!label_y))
		return false;

	g(gen_prepare_cond_jump(ctx, slot_1, false, &reg));
	if (reg != -1U) {
		g(gen_jmp_on_zero(ctx, i_size(size), reg, cond, label_x));
	} else {
		gen_insn(INSN_JMP_COND, i_size(size), cond, 0);
		gen_label_ref(label_x);
	}

	g(gen_frame_get_pointer(ctx, slot_2, (flags & OPCODE_FLAG_FREE_ARGUMENT_2) != 0, R_SAVED_1));
	if (flags & OPCODE_FLAG_FREE_ARGUMENT_3)
		g(gen_dereference(ctx, slot_3, true, false));
	gen_insn(INSN_JMP, 0, 0, 0);
	gen_label_ref(label_y);

	gen_label(label_x);
	flag_set_unknown(ctx, slot_2);
	flag_set_unknown(ctx, slot_3);
	if (flags & OPCODE_FLAG_FREE_ARGUMENT_2)
		g(gen_dereference(ctx, slot_2, true, false));
	g(gen_frame_get_pointer(ctx, slot_3, (flags & OPCODE_FLAG_FREE_ARGUMENT_3) != 0, R_SAVED_1));

	gen_label(label_y);
	flag_set_unknown(ctx, slot_2);
	flag_set_unknown(ctx, slot_3);
	g(gen_frame_set_pointer(ctx, slot_r, R_SAVED_1, false, false));

	return true;
}

static bool attr_w gen_eval(struct codegen_context *ctx, frame_t slot_1)
{
	uint32_t escape_label, skip_label;
	unsigned reg;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	skip_label = alloc_label(ctx, LABEL_OP_BOUNDARY);
	if (unlikely(!skip_label))
		return false;

	g(gen_test_1_jz_cached(ctx, slot_1, skip_label));

	g(gen_frame_get_slot(ctx, slot_1, R_SCRATCH_1, &reg));
	g(gen_ptr_is_thunk(ctx, reg, slot_1, escape_label));

	gen_label(skip_label);

	return true;
}

static bool attr_w gen_read_clock(struct codegen_context *ctx, frame_t slot_r)
{
	unsigned target = gen_frame_target(ctx, slot_r, NO_FRAME_T, NO_FRAME_T, R_SCRATCH_1);

	g(gen_get_upcall_pointer(ctx, offsetof(struct cg_upcall_vector_s, ts), OP_SIZE_4, target));

	g(gen_frame_store(ctx, OP_SIZE_4, slot_r, 0, target));

	flag_set(ctx, slot_r, false);

	return true;
}

static bool attr_w gen_jump(struct codegen_context *ctx, int32_t jmp_offset, unsigned op_size, unsigned cond, unsigned reg1, unsigned reg2, int64_t imm)
{
	ip_t ip = (ctx->current_position - da(ctx->fn,function)->code) + (jmp_offset / (int)sizeof(code_t));
	if (likely(!ctx->code_labels[ip])) {
		ctx->code_labels[ip] = alloc_label(ctx, LABEL_OP_BOUNDARY);
		if (unlikely(!ctx->code_labels[ip]))
			return false;
	}
	if (reg2 == -2U) {
		g(gen_cmp_test_imm_jmp(ctx, INSN_CMP, i_size_cmp(op_size), reg1, imm, cond, ctx->code_labels[ip], R_SCRATCH_2, false));
	} else if (reg1 != -1U && reg2 != -1U) {
		g(gen_cmp_test_jmp(ctx, INSN_CMP, i_size_cmp(op_size), reg1, reg2, cond, ctx->code_labels[ip]));
#if defined(ARCH_IA64) || defined(ARCH_SH4)
	} else if (reg_is_p(reg1)) {
		gen_insn(INSN_JMP_REG, OP_SIZE_NATIVE, cond, 0);
		gen_one(reg1);
		gen_label_ref(ctx->code_labels[ip]);
#endif
	} else if (reg1 != -1U) {
		g(gen_jmp_on_zero(ctx, op_size, reg1, cond, ctx->code_labels[ip]));
	} else if (cond == COND_ALWAYS) {
		gen_insn(INSN_JMP, 0, 0, 0);
		gen_label_ref(ctx->code_labels[ip]);
#if defined(ARCH_LOONGARCH64) || defined(ARCH_MIPS) || defined(ARCH_PARISC)
	} else if (cond & COND_FP) {
		gen_insn(INSN_JMP_FP_TEST, 0, cond, 0);
		gen_label_ref(ctx->code_labels[ip]);
#endif
	} else {
		gen_insn(INSN_JMP_COND, i_size_cmp(op_size), cond, 0);
		gen_label_ref(ctx->code_labels[ip]);
	}
	return true;
}

static bool attr_w gen_cond_jump(struct codegen_context *ctx, frame_t slot, bool neg, int32_t jmp_offset)
{
	unsigned size = log_2(sizeof(ajla_flat_option_t));
	unsigned reg;

	g(gen_prepare_cond_jump(ctx, slot, false, &reg));
	g(gen_jump(ctx, jmp_offset, size, COND_E ^ neg, reg, -1U, 0));

	return true;
}

static bool attr_w gen_load_fn_or_curry(struct codegen_context *ctx, frame_t fn_idx, frame_t slot_fn, frame_t slot_r, unsigned flags)
{
	bool curry = fn_idx == NO_FRAME_T;
	uint32_t escape_label;
	arg_t i;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_data_alloc_function_reference_mayfail), 1, true));

	g(gen_load_constant(ctx, R_ARG0, ctx->args_l));
	g(gen_upcall_argument(ctx, 0));

	g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_data_alloc_function_reference_mayfail), 1, true));
	g(gen_sanitize_returned_pointer(ctx, R_RET0));
	g(gen_jmp_on_zero(ctx, OP_SIZE_ADDRESS, R_RET0, COND_E, escape_label));

	g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_SAVED_1, R_RET0));

	if (!curry) {
		g(load_function_offset(ctx, R_SCRATCH_1, offsetof(struct data, u_.function.function_pointers[fn_idx])));

		g(gen_address(ctx, R_SAVED_1, offsetof(struct data, u_.function_reference.u.direct), IMM_PURPOSE_STR_OFFSET, OP_SIZE_ADDRESS));
		gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, R_SCRATCH_1));
		gen_address_offset();
		gen_one(R_SCRATCH_1);

		g(gen_address(ctx, R_SAVED_1, offsetof(struct data, u_.function_reference.is_indirect), IMM_PURPOSE_STR_OFFSET, log_2(sizeof(bool))));
		g(gen_imm(ctx, 0, IMM_PURPOSE_STORE_VALUE, log_2(sizeof(uchar_efficient_t))));
		gen_insn(INSN_MOV, log_2(sizeof(uchar_efficient_t)), 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, ARG_IMM));
		gen_address_offset();
		gen_imm_offset();
	} else {
		g(gen_frame_get_pointer(ctx, slot_fn, (flags & OPCODE_FLAG_FREE_ARGUMENT) != 0, R_SCRATCH_1));

		g(gen_address(ctx, R_SAVED_1, offsetof(struct data, u_.function_reference.u.indirect), IMM_PURPOSE_STR_OFFSET, OP_SIZE_ADDRESS));
		gen_insn(INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, R_SCRATCH_1));
		gen_address_offset();
		gen_one(R_SCRATCH_1);

		g(gen_address(ctx, R_SAVED_1, offsetof(struct data, u_.function_reference.is_indirect), IMM_PURPOSE_STR_OFFSET, log_2(sizeof(bool))));
		g(gen_imm(ctx, 1, IMM_PURPOSE_STORE_VALUE, log_2(sizeof(uchar_efficient_t))));
		gen_insn(INSN_MOV, log_2(sizeof(uchar_efficient_t)), 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, ARG_IMM));
		gen_address_offset();
		gen_imm_offset();
	}

	for (i = 0; i < ctx->args_l; i++) {
		uintptr_t arg_offset_tag = offsetof(struct data, u_.function_reference.arguments[i].tag);
		uintptr_t arg_offset_ptr = offsetof(struct data, u_.function_reference.arguments[i].u.ptr);
		uintptr_t arg_offset_slot = offsetof(struct data, u_.function_reference.arguments[i].u.slot);
		frame_t arg_slot = ctx->args[i].slot;
		const struct type *t = get_type_of_local(ctx, arg_slot);
		uint32_t skip_flat_label, set_ptr_label, next_arg_label;
		skip_flat_label = alloc_label(ctx, LABEL_SKIPCALL);
		if (unlikely(!skip_flat_label))
			return false;
		set_ptr_label = alloc_label(ctx, 0);
		if (unlikely(!set_ptr_label))
			return false;
		next_arg_label = alloc_label(ctx, LABEL_SKIPCALL);
		if (unlikely(!next_arg_label))
			return false;
		if (TYPE_IS_FLAT(t)) {
			g(gen_test_1_cached(ctx, arg_slot, skip_flat_label));
			if (t->size <= slot_size && TYPE_TAG_IS_BUILTIN(t->tag)) {
				unsigned copy_size = OP_SIZE_SLOT;
				if (is_power_of_2(t->size))
					copy_size = log_2(t->size);
				if (!ARCH_HAS_BWX)
					copy_size = maximum(copy_size, OP_SIZE_4);
				g(gen_address(ctx, R_SAVED_1, arg_offset_tag, IMM_PURPOSE_STR_OFFSET, log_2(sizeof(type_tag_t))));
				g(gen_imm(ctx, t->tag, IMM_PURPOSE_STORE_VALUE, log_2(sizeof(type_tag_t))));
				gen_insn(INSN_MOV, log_2(sizeof(type_tag_t)), 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, ARG_IMM));
				gen_address_offset();
				gen_imm_offset();

				if (slot_is_register(ctx, arg_slot)) {
					g(gen_address(ctx, R_SAVED_1, arg_offset_slot, IMM_PURPOSE_STR_OFFSET, copy_size));
					gen_insn(INSN_MOV, spill_size(t), 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, ctx->registers[arg_slot]));
					gen_address_offset();
					gen_one(ctx->registers[arg_slot]);
				} else {
					g(gen_memcpy_raw(ctx, R_SAVED_1, arg_offset_slot, R_FRAME, (size_t)arg_slot * slot_size, 1U << copy_size, maximum(slot_size, t->align), false, true));
				}
				gen_insn(INSN_JMP, 0, 0, 0);
				gen_label_ref(next_arg_label);
			} else {
				if (slot_is_register(ctx, arg_slot))
					g(spill(ctx, arg_slot));

				g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_flat_to_data), 2, true));

				g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, R_FRAME));
				g(gen_upcall_argument(ctx, 0));

				g(gen_load_constant(ctx, R_ARG1, arg_slot));
				g(gen_upcall_argument(ctx, 1));

				g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_flat_to_data), 2, true));

				gen_insn(INSN_JMP, 0, 0, 0);
				gen_label_ref(set_ptr_label);
			}
		}

		gen_label(skip_flat_label);
		g(gen_frame_get_pointer(ctx, arg_slot, (ctx->args[i].flags & OPCODE_FLAG_FREE_ARGUMENT) != 0, R_RET0));

		gen_label(set_ptr_label);
		g(gen_address(ctx, R_SAVED_1, arg_offset_tag, IMM_PURPOSE_STR_OFFSET, log_2(sizeof(type_tag_t))));
		g(gen_imm(ctx, TYPE_TAG_unknown, IMM_PURPOSE_STORE_VALUE, log_2(sizeof(type_tag_t))));
		gen_insn(INSN_MOV, log_2(sizeof(type_tag_t)), 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, ARG_IMM));
		gen_address_offset();
		gen_imm_offset();

		g(gen_address(ctx, R_SAVED_1, arg_offset_ptr, IMM_PURPOSE_STR_OFFSET, OP_SIZE_SLOT));
		gen_insn(INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, R_RET0));
		gen_address_offset();
		gen_one(R_RET0);

		gen_label(next_arg_label);
	}

	g(gen_compress_pointer(ctx, R_SAVED_1, R_SAVED_1));
	g(gen_frame_set_pointer(ctx, slot_r, R_SAVED_1, false, true));

	return true;
}

struct allocation_state {
	uchar_efficient_t index_saved;
	uchar_efficient_t index_volatile;
#if defined(ARCH_M68K)
	uchar_efficient_t index_address;
#endif
#if ARCH_HAS_BITWISE_BOOL
	uchar_efficient_t index_bool;
#endif
	uchar_efficient_t index_fp_saved;
	uchar_efficient_t index_fp_volatile;
#if defined(ARCH_POWER)
	uchar_efficient_t index_vector_volatile;
#endif
#ifdef SUPPORTED_FP_X87
	uchar_efficient_t index_fp_x87;
#endif
};

static void init_allocation_state(struct allocation_state *st)
{
	memset(st, 0, sizeof(struct allocation_state));
}

static int allocate_register(struct codegen_context attr_unused *ctx, struct allocation_state *st, const struct type *t, bool attr_unused quickret)
{
	if (!ARCH_HAS_BWX && (t->size && t->size < 1U << OP_SIZE_4))
		return -1;
	goto again;
again:
	if (TYPE_TAG_IS_FIXED(t->tag) || TYPE_TAG_IS_INT(t->tag) || t->tag == TYPE_TAG_bool || t->tag == TYPE_TAG_flat_opt || t->tag == TYPE_TAG_unknown || t->tag == TYPE_TAG_record) {
		if (TYPE_TAG_IS_BUILTIN(t->tag)) {
			if (!is_power_of_2(t->size) || t->size > 1U << OP_SIZE_NATIVE)
				return -1;
#if ARCH_HAS_BITWISE_BOOL
			if (t->tag == TYPE_TAG_bool) {
				if (st->index_bool < n_array_elements(regs_bool))
					return regs_bool[st->index_bool++];
				return -1;
			}
#endif
		} else {
#if defined(ARCH_M68K)
			if (st->index_address < n_array_elements(regs_address)) {
				return regs_address[st->index_address++];
			}
#endif
		}
		if (st->index_saved < n_regs_saved + zero
#if defined(ARCH_PARISC) || defined(ARCH_SPARC)
			&& t->size <= 1U << OP_SIZE_ADDRESS
#endif
		) {
			return regs_saved[st->index_saved++];
		} else if (st->index_volatile < n_regs_volatile + zero) {
			int reg = regs_volatile[st->index_volatile++];
#ifdef R_OFFSET_IMM
			if (reg == R_OFFSET_IMM) {
				if (unlikely(quickret) || !ctx->r_offset_imm_available)
					goto again;
				ctx->r_offset_imm_allocated = true;
			}
#endif
			return reg;
		} else {
			return -1;
		}
	} else if (TYPE_TAG_IS_REAL(t->tag)) {
		unsigned real_type = TYPE_TAG_IDX_REAL(t->tag);
		unsigned n_fp_registers, idx;
		if (!((SUPPORTED_FP >> real_type) & 1)) {
#ifdef SUPPORTED_FP_X87
			if (!quickret && (SUPPORTED_FP_X87 >> real_type) & 1) {
				if (st->index_fp_x87 < n_array_elements(fp_x87)) {
					return fp_x87[st->index_fp_x87++];
				}
			}
#endif
			return -1;
		}
#if defined(ARCH_POWER)
		if (real_type == 4) {
			if (st->index_vector_volatile < n_vector_volatile + zero) {
				return vector_volatile[st->index_vector_volatile++];
			}
			return -1;
		}
#endif
		n_fp_registers = FP_REGISTERS(t->size);
#if defined(ARCH_S390)
		if (S390_VEC && real_type == 4)
			goto fp_no_saved;
#endif
		idx = round_up(st->index_fp_saved, n_fp_registers);
		if (idx + n_fp_registers <= n_fp_saved(real_type) + zero) {
			st->index_fp_saved = idx + n_fp_registers;
			return fp_saved[idx];
		}
		goto fp_no_saved;
fp_no_saved:
		idx = round_up(st->index_fp_volatile, n_fp_registers);
		if (idx + n_fp_registers <= n_fp_volatile(real_type)) {
			st->index_fp_volatile = idx + n_fp_registers;
			return fp_volatile[idx];
		}
	}
	return -1;
}

static bool test_quick_return(struct codegen_context *ctx, frame_t *ret_vars, arg_t n_ret, uint8_t *regs, uint8_t *sizes)
{
	arg_t i;
	struct allocation_state st;
	init_allocation_state(&st);
	for (i = 0; i < n_ret; i++) {
		frame_t v = ret_vars[i];
		const struct type *t = get_type_of_local(ctx, v);
		int reg;
		reg = allocate_register(ctx, &st, t, true);
		if (reg < 0)
			return false;
		regs[i] = reg;
		if (sizes)
			sizes[i] = t->size;
	}
	return true;
}

static bool attr_w gen_call_tail(struct codegen_context *ctx)
{
	g(gen_address(ctx, R_SCRATCH_1, offsetof(struct data, u_.function.codegen), ARCH_PREFERS_SX(OP_SIZE_SLOT) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, OP_SIZE_SLOT));
	gen_insn(ARCH_PREFERS_SX(OP_SIZE_SLOT) ? INSN_MOVSX : INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(R_SCRATCH_1, ARG_ADDRESS_1));
	gen_one(R_SCRATCH_1);
	gen_address_offset();

	g(gen_ptr_is_thunk(ctx, R_SCRATCH_1, NO_FRAME_T, ctx->escape_nospill_label));
	g(gen_barrier(ctx));

	SET_FP_PRECISION(DEFAULT_FP_PRECISION);

	gen_pointer_compression(R_SCRATCH_1);
#if defined(ARCH_ARM32) || defined(ARCH_M68K) || (defined(ARCH_X86) && !defined(ARCH_X86_X32))
	g(gen_address(ctx, R_SCRATCH_1, offsetof(struct data, u_.codegen.unoptimized_code_entry), IMM_PURPOSE_LDR_OFFSET, OP_SIZE_ADDRESS));
	gen_insn(INSN_JMP_INDIRECT, 0, 0, 0);
	gen_address_offset_compressed();
	return true;
#endif
#if defined(ARCH_S390_64)
	if (likely(cpu_test_feature(CPU_FEATURE_misc_insn_ext_2))) {
		g(gen_address(ctx, R_SCRATCH_1, offsetof(struct data, u_.codegen.unoptimized_code_entry), IMM_PURPOSE_LDR_OFFSET, OP_SIZE_ADDRESS));
		gen_insn(INSN_JMP_INDIRECT, 0, 0, 0);
		gen_address_offset_compressed();
		return true;
	}
#endif
	g(gen_address(ctx, R_SCRATCH_1, offsetof(struct data, u_.codegen.unoptimized_code_entry), IMM_PURPOSE_LDR_OFFSET, OP_SIZE_ADDRESS));
	gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, MOV_WRITES_FLAGS(R_SCRATCH_1, ARG_ADDRESS_1));
	gen_one(R_SCRATCH_1);
	gen_address_offset_compressed();
#if defined(R_SCRATCH_B)
	gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, MOV_WRITES_FLAGS(R_SCRATCH_B, R_SCRATCH_1));
	gen_one(R_SCRATCH_B);
	gen_one(R_SCRATCH_1);

	gen_insn(INSN_JMP_INDIRECT, 0, 0, 0);
	gen_one(R_SCRATCH_B);
	return true;
#endif
	gen_insn(INSN_JMP_INDIRECT, 0, 0, 0);
	gen_one(R_SCRATCH_1);
	return true;
}

static bool attr_w gen_call(struct codegen_context *ctx, code_t code, frame_t fn_idx)
{
	struct data *new_fn = ctx->local_directory[fn_idx];
	frame_t required_slots = da(new_fn,function)->frame_slots;
	frame_t bitmap_slots = da(new_fn,function)->n_bitmap_slots;
	uint32_t escape_label;
	int64_t new_fp_offset;
	uchar_efficient_t call_mode;
	arg_t i;
	bool arch_use_flags = ARCH_HAS_FLAGS;
	unsigned stack_op_size = log_2(sizeof(stack_size_t));
#if defined(ARCH_POWER)
	arch_use_flags = false;
#endif

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	g(gen_spill_all(ctx));

	g(gen_load_raw(ctx, stack_op_size, native, R_FRAME, 0, frame_offs(available_slots), false, R_SCRATCH_1));
	g(gen_imm(ctx, required_slots, IMM_PURPOSE_SUB, i_size(stack_op_size)));
	gen_insn(INSN_ALU + ARCH_PARTIAL_ALU(i_size(stack_op_size)), i_size(stack_op_size), ALU_SUB, arch_use_flags | ALU_WRITES_FLAGS(i_size(stack_op_size), ALU_SUB, false, ctx->const_reg == ARG_IMM, ctx->const_imm));
	gen_one(R_SCRATCH_1);
	gen_one(R_SCRATCH_1);
	gen_imm_offset();

	if (arch_use_flags) {
		gen_insn(INSN_JMP_COND, i_size(stack_op_size), COND_B, 0);
		gen_label_ref(escape_label);
	} else {
		g(gen_jmp_on_zero(ctx, i_size(stack_op_size), R_SCRATCH_1, COND_S, escape_label));
	}

	new_fp_offset = -(ssize_t)(required_slots * slot_size);

	g(gen_store_raw(ctx, stack_op_size, R_FRAME, 0, new_fp_offset + frame_offs(available_slots), R_SCRATCH_1));
	g(gen_frame_store_imm_raw(ctx, log_2(sizeof(ip_t)), 0, new_fp_offset + frame_offs(previous_ip_bytes), (ctx->current_position - da(ctx->fn,function)->code) * sizeof(code_t)));
#if 0
	g(gen_load_raw(ctx, log_2(sizeof(timestamp_t)), garbage, R_FRAME, 0, frame_offs(timestamp), false, R_SCRATCH_1));
	g(gen_store_raw(ctx, log_2(sizeof(timestamp_t)), R_FRAME, 0, new_fp_offset + frame_offs(timestamp), R_SCRATCH_1));
#else
	g(gen_memcpy_raw(ctx, R_FRAME, new_fp_offset + frame_offs(timestamp), R_FRAME, frame_offs(timestamp), sizeof(timestamp_t), align_of(timestamp_t), false, true));
#endif
	call_mode = likely(code == OPCODE_CALL) ? CALL_MODE_NORMAL : CALL_MODE_STRICT;
	g(gen_frame_store_imm_raw(ctx, log_2(sizeof(uchar_efficient_t)), 0, new_fp_offset + frame_offs(mode), call_mode));

	g(gen_clear_bitmap(ctx, frame_offset, R_FRAME, new_fp_offset, bitmap_slots));

	g(gen_spill_x87(ctx));

	for (i = 0; i < ctx->args_l; i++) {
		const struct code_arg *src_arg = &ctx->args[i];
		const struct local_arg *dest_arg = &da(new_fn,function)->args[i];
		const struct type *t = get_type_of_local(ctx, src_arg->slot);
		uint32_t non_flat_label, thunk_label, next_arg_label;
		unsigned reg;
		non_flat_label = alloc_label(ctx, LABEL_OP_BOUNDARY);
		if (unlikely(!non_flat_label))
			return false;
		thunk_label = alloc_label(ctx, LABEL_OP_BOUNDARY);
		if (unlikely(!thunk_label))
			return false;
		next_arg_label = alloc_label(ctx, LABEL_OP_BOUNDARY);
		if (unlikely(!next_arg_label))
			return false;
		if (TYPE_IS_FLAT(t)) {
			g(gen_test_1_cached(ctx, src_arg->slot, non_flat_label));
			if (dest_arg->may_be_flat) {
				const struct type *t = get_type_of_local(ctx, src_arg->slot);
				if (slot_is_register(ctx, src_arg->slot) && reg_is_saved(ctx->registers[src_arg->slot])) {
					unsigned size = spill_size(t);
					g(gen_store_raw(ctx, size, R_FRAME, dest_arg->slot, new_fp_offset, ctx->registers[src_arg->slot]));
				} else {
					g(gen_memcpy_raw(ctx, R_FRAME, new_fp_offset + (size_t)dest_arg->slot * slot_size, R_FRAME, (size_t)src_arg->slot * slot_size, t->size, t->align, false, false));
				}
			} else {
				g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_flat_to_data), 2, false));

				g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, R_FRAME));
				g(gen_upcall_argument(ctx, 0));

				g(gen_load_constant(ctx, R_ARG1, src_arg->slot));
				g(gen_upcall_argument(ctx, 1));

				g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_flat_to_data), 2, false));

				g(gen_store_raw(ctx, OP_SIZE_SLOT, R_FRAME, dest_arg->slot, new_fp_offset, R_RET0));

				g(gen_set_1(ctx, R_FRAME, dest_arg->slot, new_fp_offset, true));
			}

			if (flag_is_clear(ctx, src_arg->slot))
				goto skip_ref_argument;

			gen_insn(INSN_JMP, 0, 0, 0);
			gen_label_ref(next_arg_label);
		}
		gen_label(non_flat_label);

		if (dest_arg->may_be_borrowed && src_arg->flags & OPCODE_CALL_MAY_LEND) {
			bool bypass = test_ptr_is_not_thunk(ctx, src_arg->slot);
			if (slot_is_register(ctx, src_arg->slot) && reg_is_saved(ctx->registers[src_arg->slot])) {
				reg = ctx->registers[src_arg->slot];
			} else {
				g(gen_load_raw(ctx, OP_SIZE_SLOT, native, R_FRAME, src_arg->slot, 0, false, R_SCRATCH_1));
				reg = R_SCRATCH_1;
			}
			g(gen_ptr_is_thunk(ctx, reg, src_arg->slot, thunk_label));
			g(gen_store_raw(ctx, OP_SIZE_SLOT, R_FRAME, dest_arg->slot, new_fp_offset, reg));
			if (bypass) {
				goto skip_ref_argument;
			}
			gen_insn(INSN_JMP, 0, 0, 0);
			gen_label_ref(next_arg_label);
		} else if (dest_arg->may_be_borrowed && src_arg->flags & OPCODE_CALL_MAY_GIVE) {
			bool bypass = flag_is_clear(ctx, src_arg->slot) && test_ptr_is_not_thunk(ctx, src_arg->slot);
			g(gen_test_1_cached(ctx, src_arg->slot, thunk_label));
			if (slot_is_register(ctx, src_arg->slot) && reg_is_saved(ctx->registers[src_arg->slot])) {
				reg = ctx->registers[src_arg->slot];
			} else {
				g(gen_load_raw(ctx, OP_SIZE_SLOT, native, R_FRAME, src_arg->slot, 0, false, R_SCRATCH_1));
				reg = R_SCRATCH_1;
			}
			g(gen_ptr_is_thunk(ctx, reg, src_arg->slot, thunk_label));
			g(gen_store_raw(ctx, OP_SIZE_SLOT, R_FRAME, dest_arg->slot, new_fp_offset, reg));
			g(gen_frame_clear_raw(ctx, OP_SIZE_SLOT, src_arg->slot));
			if (bypass) {
				goto skip_ref_argument;
			}
			gen_insn(INSN_JMP, 0, 0, 0);
			gen_label_ref(next_arg_label);
		}

		gen_label(thunk_label);
		g(gen_set_1(ctx, R_FRAME, dest_arg->slot, new_fp_offset, true));
		if (slot_is_register(ctx, src_arg->slot) && reg_is_saved(ctx->registers[src_arg->slot])) {
			reg = ctx->registers[src_arg->slot];
		} else {
			g(gen_load_raw(ctx, OP_SIZE_SLOT, native, R_FRAME, src_arg->slot, 0, false, R_SCRATCH_1));
			reg = R_SCRATCH_1;
		}
		g(gen_store_raw(ctx, OP_SIZE_SLOT, R_FRAME, dest_arg->slot, new_fp_offset, reg));
		if (src_arg->flags & OPCODE_FLAG_FREE_ARGUMENT) {
			g(gen_frame_clear_raw(ctx, OP_SIZE_SLOT, src_arg->slot));
			if (flag_is_set(ctx, src_arg->slot)) {
				g(gen_set_1(ctx, R_FRAME, src_arg->slot, 0, false));
				flag_set(ctx, src_arg->slot, false);
				goto skip_ref_argument;
			}
			if (flag_is_clear(ctx, src_arg->slot))
				goto do_reference;
			g(gen_test_1(ctx, R_FRAME, src_arg->slot, 0, next_arg_label, false, TEST_CLEAR));
			flag_set(ctx, src_arg->slot, false);
		}
do_reference:
		g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_pointer_reference_owned), 1, false));

		g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, reg));
		g(gen_upcall_argument(ctx, 0));

		g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_pointer_reference_owned), 1, false));

skip_ref_argument:
		gen_label(next_arg_label);
	}

	g(load_function_offset(ctx, R_SCRATCH_1, offsetof(struct data, u_.function.function_pointers[fn_idx])));

	g(gen_address(ctx, R_SCRATCH_1, offsetof(struct function_pointer, ptr), IMM_PURPOSE_STR_OFFSET, OP_SIZE_SLOT));
	gen_insn(ARCH_PREFERS_SX(OP_SIZE_SLOT) ? INSN_MOVSX : INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(R_SCRATCH_1, ARG_ADDRESS_1));
	gen_one(R_SCRATCH_1);
	gen_address_offset();

	g(gen_decompress_pointer(ctx, ARCH_PREFERS_SX(OP_SIZE_SLOT), R_SCRATCH_1, R_SCRATCH_1, 0));

	g(gen_store_raw(ctx, OP_SIZE_ADDRESS, R_FRAME, 0, frame_offs(function) + new_fp_offset, R_SCRATCH_1));

#if !defined(ARCH_X86) && !defined(ARCH_PARISC)
	g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_SUB, R_FRAME, R_FRAME, -new_fp_offset, 0));
#else
	g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, R_FRAME, R_FRAME, new_fp_offset, 0));
#endif

	g(gen_call_tail(ctx));
	return true;
}

static bool attr_w gen_call_indirect(struct codegen_context *ctx, code_t code, frame_t fn_ref_slot, frame_t flags)
{
	uchar_efficient_t call_mode = likely(code == OPCODE_CALL_INDIRECT) ? CALL_MODE_NORMAL : CALL_MODE_STRICT;
	uint32_t escape_label, unspill_escape_label;
	arg_t i;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	if (unlikely(!(unspill_escape_label = alloc_label(ctx, LABEL_OP_BOUNDARY))))
		return false;

	g(gen_spill_all(ctx));
	g(gen_spill_x87(ctx));

	g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_call_indirect), 3, false));

	g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, R_FRAME));
	g(gen_upcall_argument(ctx, 0));

	g(gen_load_constant(ctx, R_ARG1, fn_ref_slot));
	g(gen_upcall_argument(ctx, 1));

	g(gen_load_constant(ctx, R_ARG2, (!!(flags & OPCODE_FLAG_FREE_ARGUMENT)) | (call_mode << 1)));
	g(gen_upcall_argument(ctx, 2));

	g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_call_indirect), 3, false));
	g(gen_sanitize_returned_pointer(ctx, R_RET0));
	g(gen_jmp_on_zero(ctx, OP_SIZE_ADDRESS, R_RET0, COND_E, unspill_escape_label));

	g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_SAVED_1, R_RET0));

	g(gen_load_raw(ctx, log_2(sizeof(ip_t)), native, R_SAVED_1, 0, frame_offs(previous_ip_bytes), false, R_SAVED_2));
	g(gen_load_raw(ctx, OP_SIZE_ADDRESS, native, R_SAVED_1, 0, frame_offs(function), false, R_SCRATCH_1));

	g(gen_address(ctx, R_SCRATCH_1, offsetof(struct data, u_.function.args), IMM_PURPOSE_LDR_OFFSET, OP_SIZE_ADDRESS));
	gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, MOV_WRITES_FLAGS(R_SCRATCH_1, ARG_ADDRESS_1));
	gen_one(R_SCRATCH_1);
	gen_address_offset();

	g(gen_3address_alu(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, R_SAVED_2, R_SAVED_2, R_SCRATCH_1, 0));

	for (i = 0; i < ctx->args_l; i++) {
		const struct code_arg *src_arg = &ctx->args[i];
		const struct type *t = get_type_of_local(ctx, src_arg->slot);
		uint32_t fallback_label;
		uint32_t continue_label = 0;

		if (TYPE_IS_FLAT(t)) {
			const unsigned mbf_size = log_2(sizeof(uchar_efficient_t));
			const unsigned f_size = log_2(sizeof(frame_t));
			if (unlikely(!(fallback_label = alloc_label(ctx, LABEL_SKIPCALL))))
				return false;
			if (unlikely(!(continue_label = alloc_label(ctx, LABEL_SKIPCALL))))
				return false;

			g(gen_test_1_cached(ctx, src_arg->slot, fallback_label));

			if (ARCH_REQUIRES_MOV_MASK(mbf_size)) {
				g(gen_address(ctx, R_SAVED_2, i * sizeof(struct local_arg) + offsetof(struct local_arg, may_be_flat), IMM_PURPOSE_LDR_OFFSET, mbf_size));
				gen_insn(INSN_MOV_MASK, OP_SIZE_NATIVE, mbf_size == OP_SIZE_1 ? MOV_MASK_0_8 : MOV_MASK_0_16, MOV_WRITES_FLAGS(R_SCRATCH_1, ARG_ADDRESS_1));
				gen_one(R_SCRATCH_1);
				gen_one(R_SCRATCH_1);
				gen_address_offset();
			} else {
				g(gen_address(ctx, R_SAVED_2, i * sizeof(struct local_arg) + offsetof(struct local_arg, may_be_flat), IMM_PURPOSE_LDR_OFFSET, mbf_size));
				gen_insn(ARCH_PREFERS_SX(mbf_size) ? INSN_MOVSX : INSN_MOV, mbf_size, 0, MOV_WRITES_FLAGS(R_SCRATCH_1, ARG_ADDRESS_1));
				gen_one(R_SCRATCH_1);
				gen_address_offset();
			}

			g(gen_jmp_on_zero(ctx, i_size(log_2(sizeof(uchar_efficient_t))), R_SCRATCH_1, COND_E, fallback_label));

			g(gen_address(ctx, R_SAVED_2, i * sizeof(struct local_arg) + offsetof(struct local_arg, slot), IMM_PURPOSE_LDR_OFFSET, f_size));
			gen_insn(ARCH_PREFERS_SX(f_size) ? INSN_MOVSX : INSN_MOV, f_size, 0, MOV_WRITES_FLAGS(R_SCRATCH_2, ARG_ADDRESS_1));
			gen_one(R_SCRATCH_2);
			gen_address_offset();

			if (is_power_of_2(t->size) && t->size <= 1U << OP_SIZE_NATIVE) {
				unsigned t_size = log_2(t->size);
				if (!ARCH_HAS_BWX)
					t_size = maximum(OP_SIZE_4, t_size);
				if (UNALIGNED_TRAP) {
					if (t_size > OP_SIZE_SLOT && t->size > t->align)
						goto skip_direct_copy;
				}
				if (ARCH_HAS_2REG_M(true, false, t_size, slot_bits, 0)) {
					g(gen_load_raw(ctx, t_size, garbage, R_FRAME, src_arg->slot, 0, false, R_SCRATCH_1));

					gen_insn(INSN_MOV, t_size, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_2, R_SCRATCH_1));
					gen_one(ARG_ADDRESS_2 + slot_bits);
					gen_one(R_SAVED_1);
					gen_one(R_SCRATCH_2);
					gen_eight(0);
					gen_one(R_SCRATCH_1);
					goto copied;
				}
				if (ARCH_HAS_2REG_M(true, false, t_size, 0, 0)) {
					g(gen_load_raw(ctx, t_size, garbage, R_FRAME, src_arg->slot, 0, false, R_SCRATCH_1));

					g(gen_3address_rot_imm(ctx, OP_SIZE_ADDRESS, ROT_SHL, R_SCRATCH_2, R_SCRATCH_2, slot_bits, 0));

					gen_insn(INSN_MOV, t_size, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_2, R_SCRATCH_1));
					gen_one(ARG_ADDRESS_2);
					gen_one(R_SAVED_1);
					gen_one(R_SCRATCH_2);
					gen_eight(0);
					gen_one(R_SCRATCH_1);
					goto copied;
				}
			}
skip_direct_copy:

			g(gen_lea3(ctx, R_SCRATCH_2, R_SAVED_1, R_SCRATCH_2, slot_bits, 0));

			g(gen_memcpy_raw(ctx, R_SCRATCH_2, 0, R_FRAME, (size_t)src_arg->slot * slot_size, t->size, maximum(t->align, slot_size), true, false));

copied:
			gen_insn(INSN_JMP, 0, 0, 0);
			gen_label_ref(continue_label);

			gen_label(fallback_label);
		}

		g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_call_indirect_arg), 4, false));

		g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, R_SAVED_1));
		g(gen_upcall_argument(ctx, 0));

		g(gen_load_constant(ctx, R_ARG1, src_arg->slot));
		g(gen_upcall_argument(ctx, 1));

		g(gen_load_constant(ctx, R_ARG2, src_arg->flags));
		g(gen_upcall_argument(ctx, 2));

		if (!i)
			g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG3, R_SAVED_2));
		else
			g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, R_ARG3, R_SAVED_2, i * sizeof(struct local_arg), 0));
		g(gen_upcall_argument(ctx, 3));

		g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_call_indirect_arg), 4, false));

		if (continue_label)
			gen_label(continue_label);
	}

	g(gen_load_raw(ctx, OP_SIZE_ADDRESS, native, R_SAVED_1, 0, frame_offs(function), false, R_SCRATCH_1));

	g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_FRAME, R_SAVED_1));
	g(gen_frame_store_imm_raw(ctx, log_2(sizeof(ip_t)), 0, frame_offs(previous_ip_bytes), (ctx->current_position - da(ctx->fn,function)->code) * sizeof(code_t)));

	g(gen_call_tail(ctx));

	gen_label(unspill_escape_label);

	g(gen_unspill_x87(ctx));
	g(gen_unspill_all(ctx));

	gen_insn(INSN_JMP, 0, 0, 0);
	gen_label_ref(escape_label);

	return true;
}

static bool attr_w gen_call_end(struct codegen_context *ctx, arg_t n_ret)
{
	arg_t i;

	g(clear_flag_cache(ctx));

	get_code(ctx);
	if (n_ret > MAX_QUICKRET_VALUES) {
		for (i = 0; i < n_ret; i++) {
#if ARG_MODE_N >= 3
			get_uint32(ctx);
#else
			get_code(ctx);
#endif
			get_code(ctx);
		}
	} else {
		for (i = 0; i < n_ret; i++) {
#if ARG_MODE_N >= 3
			ctx->ret_vars[i] = get_uint32(ctx);
#else
			ctx->ret_vars[i] = get_code(ctx);
#endif
			get_code(ctx);
		}
		ctx->n_ret = n_ret;
		if (test_quick_return(ctx, ctx->ret_vars, n_ret, ctx->regs, NULL))
			ctx->checkpoint_quick_entry = true;
	}
	return true;
}

static bool attr_w gen_jmp_indirect(struct codegen_context *ctx, unsigned reg1, unsigned reg2, int64_t offset, unsigned aux)
{
#if !defined(POINTER_COMPRESSION)
	unsigned shift = 0;
#else
	unsigned shift = POINTER_COMPRESSION;
	unsigned regx = reg1;
	reg1 = reg2;
	reg2 = regx;
#endif

	SET_FP_PRECISION(DEFAULT_FP_PRECISION);

#if defined(ARCH_M68K) || (defined(ARCH_X86) && !defined(ARCH_X86_X32))
	if (is_direct_offset(offset) && shift <= 3)
		goto direct_jmp;
#endif
#if defined(ARCH_ARM32)
	if (!offset)
		goto direct_jmp;
#endif
#if defined(ARCH_S390_64)
	if (shift) {
		g(gen_3address_rot_imm(ctx, OP_SIZE_NATIVE, ROT_SHL, reg2, reg2, shift, 0));
		shift = 0;
	}
	if (likely(cpu_test_feature(CPU_FEATURE_misc_insn_ext_2)) && is_direct_offset(offset) && !shift)
		goto direct_jmp;
#endif
	if ((!shift || shift == OP_SIZE_ADDRESS) && ARCH_HAS_2REG_M(false, false, OP_SIZE_ADDRESS, shift, offset)) {
		gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, MOV_WRITES_FLAGS(reg1, ARG_ADDRESS_2 + shift));
		gen_one(reg1);
		gen_one(ARG_ADDRESS_2 + shift);
		gen_one(reg1);
		gen_one(reg2);
		gen_eight(offset);
	} else {
		g(gen_lea3(ctx, reg1, reg1, reg2, shift, 0));
#if defined(ARCH_ARM32)
		gen_insn(INSN_JMP_INDIRECT, 0, aux, 0);
		gen_one(ARG_ADDRESS_1);
		gen_one(reg1);
		gen_eight(offset);

		return true;
#endif
		g(gen_address(ctx, reg1, offset, IMM_PURPOSE_LDR_OFFSET, OP_SIZE_ADDRESS));
		gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, MOV_WRITES_FLAGS(reg1, ARG_ADDRESS_1));
		gen_one(reg1);
		gen_address_offset();
	}

#if defined(R_SCRATCH_B)
	gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, MOV_WRITES_FLAGS(R_SCRATCH_B, reg1));
	gen_one(R_SCRATCH_B);
	gen_one(reg1);

	gen_insn(INSN_JMP_INDIRECT, 0, aux, 0);
	gen_one(R_SCRATCH_B);
#else
	gen_insn(INSN_JMP_INDIRECT, 0, aux, 0);
	gen_one(reg1);
#endif
	return true;

	goto direct_jmp;
direct_jmp:
	gen_insn(INSN_JMP_INDIRECT, 0, aux, 0);
	gen_one(ARG_ADDRESS_2 + shift);
	gen_one(reg1);
	gen_one(reg2);
	gen_eight(offset);

	return true;
}

static bool attr_w gen_return(struct codegen_context *ctx)
{
	int64_t new_fp_offset;
	uint32_t escape_label;
	arg_t i;
	int64_t retval_offset;
	unsigned attr_unused reg1;
	unsigned jmp_reg;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	new_fp_offset = (size_t)da(ctx->fn,function)->frame_slots * slot_size;

	g(gen_load_raw(ctx, OP_SIZE_ADDRESS, zero_x, R_FRAME, 0, new_fp_offset + frame_offs(function), false, R_SCRATCH_2));

	g(gen_address(ctx, R_SCRATCH_2, offsetof(struct data, u_.function.codegen), ARCH_PREFERS_SX(OP_SIZE_SLOT) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, OP_SIZE_SLOT));
	gen_insn(ARCH_PREFERS_SX(OP_SIZE_SLOT) ? INSN_MOVSX : INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(R_SCRATCH_3, ARG_ADDRESS_1));
	gen_one(R_SCRATCH_3);
	gen_address_offset();

	g(gen_ptr_is_thunk(ctx, R_SCRATCH_3, NO_FRAME_T, escape_label));
	g(gen_barrier(ctx));

	if (OP_SIZE_SLOT < OP_SIZE_NATIVE && ARCH_PREFERS_SX(OP_SIZE_SLOT))
		g(gen_extend(ctx, OP_SIZE_SLOT, zero_x, R_SCRATCH_3, R_SCRATCH_3));

	g(gen_load_raw(ctx, log_2(sizeof(timestamp_t)), garbage, R_FRAME, 0, frame_offs(timestamp), false, R_SCRATCH_1));
	g(gen_store_raw(ctx, log_2(sizeof(timestamp_t)), R_FRAME, 0, new_fp_offset + frame_offs(timestamp), R_SCRATCH_1));

	g(gen_load_raw(ctx, log_2(sizeof(ip_t)), native, R_FRAME, 0, frame_offs(previous_ip_bytes), false, R_SCRATCH_1));

	g(gen_address(ctx, R_SCRATCH_2, offsetof(struct data, u_.function.code), IMM_PURPOSE_LDR_OFFSET, OP_SIZE_ADDRESS));
	gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, MOV_WRITES_FLAGS(R_SCRATCH_2, ARG_ADDRESS_1));
	gen_one(R_SCRATCH_2);
	gen_address_offset();

	g(gen_3address_alu(ctx, OP_SIZE_ADDRESS, ALU_ADD, R_SAVED_1, R_SCRATCH_2, R_SCRATCH_1, 0));

	if (ctx->args_l <= MAX_QUICKRET_VALUES) {
		code_t flat_mask = 0;
		frame_t ret_vars[MAX_QUICKRET_VALUES];
		frame_t test_vars[MAX_QUICKRET_VALUES];
		arg_t n_test_vars = 0;
		frame_t test_borrowed[MAX_QUICKRET_VALUES];
		arg_t n_test_borrowed = 0;
		for (i = 0; i < ctx->args_l; i++) {
			const struct code_arg *src_arg = &ctx->args[i];
			const struct type *t = get_type_of_local(ctx, src_arg->slot);
			if (unlikely(slot_is_register(ctx, src_arg->slot)))
				goto skip_quickret;
			ret_vars[i] = src_arg->slot;
			flat_mask |= (code_t)TYPE_IS_FLAT(t) << i;
			if (unlikely(!(src_arg->flags & OPCODE_FLAG_FREE_ARGUMENT)))
				goto skip_quickret;
			if (TYPE_IS_FLAT(t)) {
				if (!flag_is_clear(ctx, src_arg->slot))
					test_vars[n_test_vars++] = src_arg->slot;
			} else {
				if (da(ctx->fn,function)->local_variables_flags[src_arg->slot].may_be_borrowed)
					test_borrowed[n_test_borrowed++] = src_arg->slot;
			}
		}
		if (test_quick_return(ctx, ret_vars, ctx->args_l, ctx->quickret_regs, ctx->quickret_sizes)) {
			uint32_t label_skip_quick_ret;
			ctx->quickret_regs_valid = true;

			label_skip_quick_ret = alloc_label(ctx, LABEL_SKIPCALL);
			if (unlikely(!label_skip_quick_ret))
				return false;

			g(gen_test_multiple(ctx, test_vars, n_test_vars, label_skip_quick_ret));

			for (i = 0; i < n_test_borrowed; i++)
				g(gen_test_1(ctx, R_FRAME, test_borrowed[i], 0, label_skip_quick_ret, true, TEST));

#if defined(ARCH_M68K) || defined(ARCH_X86)
			if (MAX_QUICKRET_VALUES <= 8)
#elif defined(ARCH_S390)
			if (MAX_QUICKRET_VALUES <= 8 && cpu_test_feature(CPU_FEATURE_general_insn_ext))
#else
			if (0)
#endif
			{
				gen_insn(INSN_CMP, OP_SIZE_1, 0, 2);
				gen_one(ARG_ADDRESS_1);
				gen_one(R_SAVED_1);
#if defined(C_LITTLE_ENDIAN)
				gen_eight(0);
#else
				gen_eight(sizeof(code_t) - 1);
#endif
				gen_one(ARG_IMM);
				gen_eight(flat_mask);

				gen_insn(INSN_JMP_COND, OP_SIZE_2, COND_NE, 0);
				gen_label_ref(label_skip_quick_ret);
			} else {
				g(gen_load_two(ctx, R_SCRATCH_1, R_SAVED_1, 0, i_size(log_2(sizeof(code_t))) == log_2(sizeof(code_t))));

				if (!flat_mask)
					g(gen_jmp_on_zero(ctx, i_size(log_2(sizeof(code_t))), R_SCRATCH_1, COND_NE, label_skip_quick_ret));
				else
					g(gen_cmp_test_imm_jmp(ctx, INSN_CMP, i_size(log_2(sizeof(code_t))), R_SCRATCH_1, flat_mask, COND_NE, label_skip_quick_ret, -1, false));
			}

			g(gen_spill_x87(ctx));

			for (i = 0; i < ctx->args_l; i++) {
				const struct code_arg *src_arg = &ctx->args[i];
				const struct type *t = get_type_of_local(ctx, src_arg->slot);
				unsigned size = spill_size(t);
				g(gen_load_raw(ctx, size, garbage, R_FRAME, src_arg->slot, 0, false, ctx->quickret_regs[i]));
			}

			retval_offset = sizeof(code_t) + (4 + 2 * (ARG_MODE_N >= 3)) * ctx->args_l;

			g(gen_load_code_32(ctx, R_SCRATCH_2, R_SAVED_1, retval_offset + 2));

			g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, R_FRAME, R_FRAME, new_fp_offset, 0));

			g(gen_address_register(ctx, R_SCRATCH_3, &jmp_reg));
			g(gen_jmp_indirect(ctx, jmp_reg, R_SCRATCH_2, offsetof(struct data, u_.codegen.unoptimized_code) - checkpoint_num_offset - sizeof(char *), 1));

			gen_label(label_skip_quick_ret);
		}
	}
skip_quickret:

	retval_offset = sizeof(code_t);
	for (i = 0; i < ctx->args_l; i++) {
		const struct code_arg *src_arg = &ctx->args[i];
		const struct type *t = get_type_of_local(ctx, src_arg->slot);
		uint32_t copy_ptr_label, load_write_ptr_label, write_ptr_label, next_arg_label;

		copy_ptr_label = alloc_label(ctx, LABEL_SKIPCALL);
		if (unlikely(!copy_ptr_label))
			return false;

		load_write_ptr_label = alloc_label(ctx, LABEL_SKIPCALL);
		if (unlikely(!load_write_ptr_label))
			return false;

		write_ptr_label = alloc_label(ctx, 0);
		if (unlikely(!write_ptr_label))
			return false;

		next_arg_label = alloc_label(ctx, LABEL_SKIPCALL);
		if (unlikely(!next_arg_label))
			return false;

		g(gen_load_code_32(ctx, R_SAVED_2, R_SAVED_1, retval_offset));

		if (TYPE_IS_FLAT(t)) {
			uint32_t flat_to_data_label;
			g(gen_test_1_cached(ctx, src_arg->slot, copy_ptr_label));

			flat_to_data_label = alloc_label(ctx, LABEL_SKIPCALL);
			if (unlikely(!flat_to_data_label))
				return false;

#if defined(ARCH_M68K) || defined(ARCH_S390) || defined(ARCH_X86)
			g(gen_test_bit(ctx, OP_SIZE_2, R_SAVED_1, retval_offset + 2 + 2 * (ARG_MODE_N >= 3), log_2(OPCODE_MAY_RETURN_FLAT), COND_E, flat_to_data_label));
#else
			g(gen_load_two(ctx, R_SCRATCH_1, R_SAVED_1, retval_offset + 2 + 2 * (ARG_MODE_N >= 3), false));

			g(gen_cmp_test_imm_jmp(ctx, INSN_TEST, OP_SIZE_NATIVE, R_SCRATCH_1, OPCODE_MAY_RETURN_FLAT, COND_E, flat_to_data_label, -1, false));
#endif
#if defined(ARCH_X86)
			if (is_power_of_2(t->size) && t->size <= 2U << OP_SIZE_NATIVE && !TYPE_TAG_IS_REAL(t->tag)) {
				if (t->size == 2U << OP_SIZE_NATIVE) {
					g(gen_frame_load_2(ctx, OP_SIZE_NATIVE, src_arg->slot, 0, R_SCRATCH_1, R_SCRATCH_2));

					gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_2 + OP_SIZE_SLOT, R_SCRATCH_1));
					gen_one(ARG_ADDRESS_2 + OP_SIZE_SLOT);
					gen_one(R_FRAME);
					gen_one(R_SAVED_2);
					gen_eight(new_fp_offset + lo_word(OP_SIZE_NATIVE));
					gen_one(R_SCRATCH_1);

					gen_insn(INSN_MOV, OP_SIZE_NATIVE, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_2 + OP_SIZE_SLOT, R_SCRATCH_2));
					gen_one(ARG_ADDRESS_2 + OP_SIZE_SLOT);
					gen_one(R_FRAME);
					gen_one(R_SAVED_2);
					gen_eight(new_fp_offset + hi_word(OP_SIZE_NATIVE));
					gen_one(R_SCRATCH_2);
				} else {
					g(gen_frame_get(ctx, log_2(t->size), garbage, src_arg->slot, R_SCRATCH_1, &reg1));

					gen_insn(INSN_MOV, log_2(t->size), 0, MOV_WRITES_FLAGS(ARG_ADDRESS_2 + OP_SIZE_SLOT, reg1));
					gen_one(ARG_ADDRESS_2 + OP_SIZE_SLOT);
					gen_one(R_FRAME);
					gen_one(R_SAVED_2);
					gen_eight(new_fp_offset);
					gen_one(reg1);
				}
			} else
#endif
			{
				g(gen_lea3(ctx, get_address_register(R_SCRATCH_2), R_FRAME, R_SAVED_2, OP_SIZE_SLOT, 0));

				g(gen_memcpy_from_slot(ctx, get_address_register(R_SCRATCH_2), new_fp_offset, src_arg->slot));
			}

			gen_insn(INSN_JMP, 0, 0, 0);
			gen_label_ref(next_arg_label);

			gen_label(flat_to_data_label);

			if (slot_is_register(ctx, src_arg->slot))
				g(spill(ctx, src_arg->slot));

			g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_flat_to_data), 2, true));

			g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, R_FRAME));
			g(gen_upcall_argument(ctx, 0));

			g(gen_load_constant(ctx, R_ARG1, src_arg->slot));
			g(gen_upcall_argument(ctx, 1));

			g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_flat_to_data), 2, true));

			if (flag_is_clear(ctx, src_arg->slot))
				goto skip_ref_argument;

			gen_insn(INSN_JMP, 0, 0, 0);
			gen_label_ref(write_ptr_label);
		}

		gen_label(copy_ptr_label);

		if (unlikely(!(src_arg->flags & OPCODE_FLAG_FREE_ARGUMENT))) {
			g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_pointer_reference_owned), 1, true));
			g(gen_frame_load_slot(ctx, src_arg->slot, R_ARG0));
			g(gen_upcall_argument(ctx, 0));
			g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_pointer_reference_owned), 1, true));
		} else if (da(ctx->fn,function)->local_variables_flags[src_arg->slot].may_be_borrowed) {
			g(gen_test_1_cached(ctx, src_arg->slot, load_write_ptr_label));
			g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_pointer_reference_owned), 1, true));
			g(gen_frame_load_slot(ctx, src_arg->slot, R_ARG0));
			g(gen_upcall_argument(ctx, 0));
			g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_pointer_reference_owned), 1, true));
		}

		gen_label(load_write_ptr_label);

		g(gen_frame_load_slot(ctx, src_arg->slot, R_RET0));

skip_ref_argument:
		gen_label(write_ptr_label);

		if (ARCH_HAS_2REG_M(true, false, OP_SIZE_SLOT, OP_SIZE_SLOT, new_fp_offset)) {
			gen_insn(INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_2 + OP_SIZE_SLOT, R_RET0));
			gen_one(ARG_ADDRESS_2 + OP_SIZE_SLOT);
			gen_one(R_FRAME);
			gen_one(R_SAVED_2);
			gen_eight(new_fp_offset);
			gen_one(R_RET0);
			goto scaled_store_done;
		}
		if (ARCH_HAS_SHIFTED_ADD(OP_SIZE_SLOT)) {
			gen_insn(INSN_ALU, i_size(OP_SIZE_ADDRESS), ALU_ADD, ALU_WRITES_FLAGS(i_size(OP_SIZE_ADDRESS), ALU_ADD, false, false, 0));
			gen_one(R_SCRATCH_3);
			gen_one(R_FRAME);
			gen_one(ARG_SHIFTED_REGISTER);
			gen_one(ARG_SHIFT_LSL | OP_SIZE_SLOT);
			gen_one(R_SAVED_2);

			g(gen_address(ctx, R_SCRATCH_3, new_fp_offset, IMM_PURPOSE_STR_OFFSET, OP_SIZE_SLOT));
			gen_insn(INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, R_RET0));
			gen_address_offset();
			gen_one(R_RET0);
			goto scaled_store_done;
		}

		g(gen_3address_rot_imm(ctx, OP_SIZE_NATIVE, ROT_SHL, R_SCRATCH_3, R_SAVED_2, OP_SIZE_SLOT, 0));

		if (ARCH_HAS_2REG_M(true, false, OP_SIZE_SLOT, 0, new_fp_offset)) {
			gen_insn(INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_2, R_RET0));
			gen_one(ARG_ADDRESS_2);
			gen_one(R_FRAME);
			gen_one(R_SCRATCH_3);
			gen_eight(new_fp_offset);
			gen_one(R_RET0);
		} else {
			g(gen_3address_alu(ctx, OP_SIZE_NATIVE, ALU_ADD, R_SCRATCH_3, R_SCRATCH_3, R_FRAME, 0));

			g(gen_address(ctx, R_SCRATCH_3, new_fp_offset, IMM_PURPOSE_STR_OFFSET, OP_SIZE_SLOT));
			gen_insn(INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, R_RET0));
			gen_address_offset();
			gen_one(R_RET0);
		}

scaled_store_done:
		g(gen_set_1_variable(ctx, R_SAVED_2, new_fp_offset, true));

		gen_label(next_arg_label);

		retval_offset += 4 + 2 * (ARG_MODE_N >= 3);
	}

	g(gen_spill_x87(ctx));

	g(gen_load_raw(ctx, OP_SIZE_ADDRESS, zero_x, R_FRAME, 0, new_fp_offset + frame_offs(function), false, R_SCRATCH_1));

	g(gen_address(ctx, R_SCRATCH_1, offsetof(struct data, u_.function.codegen), ARCH_PREFERS_SX(OP_SIZE_SLOT) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, OP_SIZE_SLOT));
	gen_insn(ARCH_PREFERS_SX(OP_SIZE_SLOT) ? INSN_MOVSX : INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(R_SCRATCH_1, ARG_ADDRESS_1));
	gen_one(R_SCRATCH_1);
	gen_address_offset();
	if (OP_SIZE_SLOT < OP_SIZE_NATIVE && ARCH_PREFERS_SX(OP_SIZE_SLOT))
		g(gen_extend(ctx, OP_SIZE_SLOT, zero_x, R_SCRATCH_1, R_SCRATCH_1));

	g(gen_load_code_32(ctx, R_SCRATCH_2, R_SAVED_1, retval_offset + 2));

	g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, R_FRAME, R_FRAME, new_fp_offset, 0));

	g(gen_address_register(ctx, R_SCRATCH_1, &jmp_reg));
	g(gen_jmp_indirect(ctx, jmp_reg, R_SCRATCH_2, offsetof(struct data, u_.codegen.unoptimized_code) - checkpoint_num_offset, 0));

	return true;
}

static bool attr_w gen_scaled_array_address(struct codegen_context *ctx, size_t element_size, unsigned reg_dst, unsigned reg_src, unsigned reg_index, int64_t offset_src);
static bool attr_w gen_check_array_len(struct codegen_context *ctx, unsigned reg_array, bool allocated, unsigned reg_len, unsigned cond, bool trap, uint32_t escape_label);
static bool attr_w gen_scaled_array_store(struct codegen_context *ctx, unsigned reg_src, unsigned reg_idx, int64_t offset_src, frame_t slot_1);

#if defined(POINTER_COMPRESSION) || defined(OP_SIZE_EXTEND_INDICES)
#define array_index_extension	native
#else
#define array_index_extension	garbage
#endif

static bool attr_w gen_array_store_flat(struct codegen_context *ctx, frame_t slot_struct, frame_t slot_elem, uint32_t escape_label)
{
	frame_t slot_idx = ctx->args[0].slot;
	unsigned reg_struct, reg_idx;

	g(gen_test_2_cached(ctx, slot_idx, slot_elem, escape_label));
	flag_set(ctx, slot_idx, false);
	flag_set(ctx, slot_elem, false);

	g(gen_frame_decompress_slot(ctx, slot_struct, R_SCRATCH_1, &reg_struct, escape_label));

	g(gen_compare_tag_and_refcount(ctx, reg_struct, DATA_TAG_array_flat, escape_label, R_SCRATCH_2));

	g(gen_frame_get(ctx, OP_SIZE_INT, array_index_extension, slot_idx, R_SCRATCH_2, &reg_idx));

	g(gen_check_array_len(ctx, reg_struct, false, reg_idx, COND_AE, true, escape_label));

	g(gen_scaled_array_store(ctx, reg_struct, reg_idx, data_array_offset, slot_elem));

	return true;
}

static bool attr_w gen_record_store_flat(struct codegen_context *ctx, frame_t slot_struct, frame_t slot_elem, uint32_t escape_label)
{
	frame_t record_slot = ctx->args[0].slot;
	unsigned reg_struct;

	g(gen_test_1_cached(ctx, slot_elem, escape_label));
	flag_set(ctx, slot_elem, false);

	g(gen_frame_decompress_slot(ctx, slot_struct, R_SCRATCH_2, &reg_struct, escape_label));

	g(gen_compare_refcount(ctx, reg_struct, minimum(REFCOUNT_STEP, TAG_END), COND_AE, escape_label));

	g(gen_test_1(ctx, reg_struct, record_slot, data_record_offset, escape_label, false, TEST));

	g(gen_memcpy_from_slot(ctx, reg_struct, data_record_offset + (size_t)record_slot * slot_size, slot_elem));

	return true;
}

static bool attr_w gen_structured(struct codegen_context *ctx, frame_t slot_struct, frame_t slot_elem)
{
	uint32_t escape_label;
	const struct type *struct_type, *elem_type;
	size_t i;
	unsigned reg1, reg2;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	struct_type = get_type_of_local(ctx, slot_struct);
	elem_type = get_type_of_local(ctx, slot_elem);

	if (TYPE_IS_FLAT(struct_type) && struct_type->tag != TYPE_TAG_flat_opt) {
		if (!TYPE_IS_FLAT(elem_type)) {
			goto struct_zero;
		} else {
			g(gen_test_1_cached(ctx, slot_struct, escape_label));
			flag_set(ctx, slot_struct, false);
		}
	} else {
struct_zero:
		g(gen_test_1_jz_cached(ctx, slot_struct, escape_label));
		struct_type = NULL;
	}

	if (!struct_type && ctx->args_l == 1) {
		const struct type *e_type = da_type(ctx->fn, ctx->args[0].type);
		if ((ctx->args[0].flags & OPCODE_STRUCTURED_MASK) == OPCODE_STRUCTURED_ARRAY) {
			if (TYPE_IS_FLAT(e_type)) {
				g(gen_array_store_flat(ctx, slot_struct, slot_elem, escape_label));
				return true;
			}
		} else if ((ctx->args[0].flags & OPCODE_STRUCTURED_MASK) == OPCODE_STRUCTURED_RECORD) {
			e_type = type_def(e_type,record)->types[ctx->args[0].slot];
			if (TYPE_IS_FLAT(e_type)) {
				g(gen_record_store_flat(ctx, slot_struct, slot_elem, escape_label));
				return true;
			}
		}
	}

	if (slot_is_register(ctx, slot_struct))
		g(spill(ctx, slot_struct));
	g(gen_frame_address(ctx, slot_struct, 0, R_SAVED_1));

	for (i = 0; i < ctx->args_l; i++) {
		frame_t param_slot = ctx->args[i].slot;
		if (struct_type) {
			switch (ctx->args[i].flags & OPCODE_STRUCTURED_MASK) {
				case OPCODE_STRUCTURED_RECORD: {
					struct flat_record_definition_entry *e;
					ajla_assert_lo(struct_type->tag == TYPE_TAG_flat_record, (file_line, "gen_structured: invalid tag %u, expected %u", struct_type->tag, TYPE_TAG_flat_record));
					e = &type_def(struct_type,flat_record)->entries[param_slot];

					g(gen_imm(ctx, e->flat_offset, IMM_PURPOSE_ADD, i_size(OP_SIZE_ADDRESS)));
					gen_insn(INSN_ALU, i_size(OP_SIZE_ADDRESS), ALU_ADD, ALU_WRITES_FLAGS(i_size(OP_SIZE_ADDRESS), ALU_ADD, false, is_imm(), ctx->const_imm));
					gen_one(R_SAVED_1);
					gen_one(R_SAVED_1);
					gen_imm_offset();

					struct_type = e->subtype;
					break;
				}
				case OPCODE_STRUCTURED_ARRAY: {
					ajla_assert_lo(struct_type->tag == TYPE_TAG_flat_array, (file_line, "gen_structured: invalid tag %u, expected %u", struct_type->tag, TYPE_TAG_flat_array));
					g(gen_test_1_cached(ctx, param_slot, escape_label));
					flag_set(ctx, param_slot, false);
					g(gen_frame_get(ctx, OP_SIZE_INT, array_index_extension, param_slot, R_SCRATCH_1, &reg1));

					g(gen_cmp_test_imm_jmp(ctx, INSN_CMP, OP_SIZE_INT, reg1, type_def(struct_type,flat_array)->n_elements, COND_AE, escape_label, -1, false));

					g(gen_scaled_array_address(ctx, type_def(struct_type,flat_array)->base->size, R_SAVED_1, R_SAVED_1, reg1, 0));

					struct_type = type_def(struct_type,flat_array)->base;
					break;
				}
				default:
					internal(file_line, "gen_structured: invalid structured flags %x", (unsigned)ctx->args[i].flags);
			}
		} else {
			g(gen_address(ctx, R_SAVED_1, 0, ARCH_PREFERS_SX(OP_SIZE_SLOT) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, OP_SIZE_SLOT));
			gen_insn(ARCH_PREFERS_SX(OP_SIZE_SLOT) ? INSN_MOVSX : INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(R_SCRATCH_1, ARG_ADDRESS_1));
			gen_one(R_SCRATCH_1);
			gen_address_offset();

			g(gen_ptr_is_thunk(ctx, R_SCRATCH_1, NO_FRAME_T, escape_label));
			g(gen_barrier(ctx));

			g(gen_decompress_pointer(ctx, ARCH_PREFERS_SX(OP_SIZE_SLOT), R_SCRATCH_1, R_SCRATCH_1, 0));

			switch (ctx->args[i].flags & OPCODE_STRUCTURED_MASK) {
				case OPCODE_STRUCTURED_RECORD: {
					const struct type *rec_type, *e_type;

					g(gen_compare_refcount(ctx, R_SCRATCH_1, minimum(REFCOUNT_STEP, TAG_END), COND_AE, escape_label));

					rec_type = da_type(ctx->fn, ctx->args[i].type);
					TYPE_TAG_VALIDATE(rec_type->tag);
					if (unlikely(rec_type->tag == TYPE_TAG_flat_record))
						rec_type = type_def(rec_type,flat_record)->base;
					e_type = type_def(rec_type,record)->types[param_slot];
					if (!TYPE_IS_FLAT(e_type) || (e_type->tag == TYPE_TAG_flat_opt && !(ctx->args[i].flags & OPCODE_STRUCTURED_FLAG_END))) {
						g(gen_test_1(ctx, R_SCRATCH_1, param_slot, data_record_offset, escape_label, true, TEST));
					} else {
						g(gen_test_1(ctx, R_SCRATCH_1, param_slot, data_record_offset, escape_label, false, TEST));
						struct_type = e_type;
					}
					g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, R_SAVED_1, R_SCRATCH_1, data_record_offset + (size_t)param_slot * slot_size, 0));
					break;
				}
				case OPCODE_STRUCTURED_OPTION: {
					unsigned op_size = log_2(sizeof(ajla_option_t));

					g(gen_compare_refcount(ctx, R_SCRATCH_1, minimum(REFCOUNT_STEP, TAG_END), COND_AE, escape_label));

#if defined(ARCH_M68K) || defined(ARCH_X86)
					g(gen_address(ctx, R_SCRATCH_1, offsetof(struct data, u_.option.option), IMM_PURPOSE_LDR_OFFSET, op_size));
					g(gen_imm(ctx, param_slot, IMM_PURPOSE_CMP, op_size));
					gen_insn(INSN_CMP, op_size, 0, 1);
					gen_address_offset();
					gen_imm_offset();

					gen_insn(INSN_JMP_COND, op_size, COND_NE, 0);
					gen_label_ref(escape_label);
#else
					g(gen_address(ctx, R_SCRATCH_1, offsetof(struct data, u_.option.option), ARCH_PREFERS_SX(op_size) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, op_size));
					gen_insn(ARCH_PREFERS_SX(op_size) ? INSN_MOVSX : INSN_MOV, op_size, 0, MOV_WRITES_FLAGS(R_SCRATCH_2, ARG_ADDRESS_1));
					gen_one(R_SCRATCH_2);
					gen_address_offset();

					g(gen_cmp_test_imm_jmp(ctx, INSN_CMP, i_size(op_size), R_SCRATCH_2, param_slot, COND_NE, escape_label, -1, false));
#endif
					g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, R_SAVED_1, R_SCRATCH_1, offsetof(struct data, u_.option.pointer), 0));
					break;
				}
				case OPCODE_STRUCTURED_ARRAY: {
					const struct type *e_type = da_type(ctx->fn, ctx->args[i].type);

					g(gen_test_1_cached(ctx, param_slot, escape_label));
					flag_set(ctx, param_slot, false);

					g(gen_frame_get(ctx, OP_SIZE_INT, array_index_extension, param_slot, R_SCRATCH_2, &reg2));

					if (!TYPE_IS_FLAT(e_type) || (e_type->tag == TYPE_TAG_flat_opt && !(ctx->args[i].flags & OPCODE_STRUCTURED_FLAG_END))) {
						g(gen_compare_tag_and_refcount(ctx, R_SCRATCH_1, DATA_TAG_array_pointers, escape_label, R_SCRATCH_3));

						g(gen_check_array_len(ctx, R_SCRATCH_1, false, reg2, COND_AE, true, escape_label));

						g(gen_address(ctx, R_SCRATCH_1, offsetof(struct data, u_.array_pointers.pointer), IMM_PURPOSE_LDR_OFFSET, OP_SIZE_ADDRESS));
						gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, MOV_WRITES_FLAGS(R_SCRATCH_1, ARG_ADDRESS_1));
						gen_one(R_SCRATCH_1);
						gen_address_offset();

						g(gen_scaled_array_address(ctx, slot_size, R_SAVED_1, R_SCRATCH_1, reg2, 0));
					} else {
						g(gen_compare_tag_and_refcount(ctx, R_SCRATCH_1, DATA_TAG_array_flat, escape_label, R_SCRATCH_3));

						g(gen_check_array_len(ctx, R_SCRATCH_1, false, reg2, COND_AE, true, escape_label));

						g(gen_scaled_array_address(ctx, e_type->size, R_SAVED_1, R_SCRATCH_1, reg2, data_array_offset));

						struct_type = e_type;
					}
					break;
				}
				default: {
					internal(file_line, "gen_structured: invalid structured flags %x", (unsigned)ctx->args[i].flags);
				}
			}
		}
	}

	if (struct_type) {
		g(gen_test_1_cached(ctx, slot_elem, escape_label));
		flag_set(ctx, slot_elem, false);
		g(gen_memcpy_from_slot(ctx, R_SAVED_1, 0, slot_elem));
	} else {
		uint32_t skip_deref_label;
		skip_deref_label = alloc_label(ctx, LABEL_SKIPCALL);
		if (unlikely(!skip_deref_label))
			return false;

		if (TYPE_IS_FLAT(elem_type))
			g(gen_test_1_jz_cached(ctx, slot_elem, escape_label));

		g(gen_address(ctx, R_SAVED_1, 0, ARCH_PREFERS_SX(OP_SIZE_SLOT) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, OP_SIZE_SLOT));
		gen_insn(ARCH_PREFERS_SX(OP_SIZE_SLOT) ? INSN_MOVSX : INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(R_SCRATCH_1, ARG_ADDRESS_1));
		gen_one(R_SCRATCH_1);
		gen_address_offset();

		g(gen_jmp_on_zero(ctx, OP_SIZE_SLOT, R_SCRATCH_1, COND_E, skip_deref_label));

		g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_pointer_dereference), 1, true));
		g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, R_SCRATCH_1));
		g(gen_upcall_argument(ctx, 0));
		g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_pointer_dereference), 1, true));

		gen_label(skip_deref_label);

		g(gen_frame_get_pointer(ctx, slot_elem, (ctx->args[i - 1].flags & OPCODE_STRUCTURED_FREE_VARIABLE) != 0, R_SCRATCH_1));

		g(gen_address(ctx, R_SAVED_1, 0, OP_SIZE_SLOT, IMM_PURPOSE_STR_OFFSET));
		gen_insn(INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, R_SCRATCH_1));
		gen_address_offset();
		gen_one(R_SCRATCH_1);
	}

	return true;
}

static bool attr_w gen_record_create(struct codegen_context *ctx, frame_t slot_r)
{
	const struct type *t;
	const struct record_definition *def;
	uint32_t escape_label;
	arg_t i, ii;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	t = get_type_of_local(ctx, slot_r);
	if (t->tag == TYPE_TAG_flat_record) {
		const struct flat_record_definition *flat_def;
		const struct type *flat_type = t;
		t = type_def(t,flat_record)->base;
		def = type_def(t,record);
		flat_def = type_def(flat_type,flat_record);
		for (i = 0; i < ctx->args_l; i++) {
			frame_t var_slot = ctx->args[i].slot;
			g(gen_test_1_cached(ctx, var_slot, escape_label));
			flag_set(ctx, var_slot, false);
		}
		for (i = 0, ii = 0; i < ctx->args_l; i++, ii++) {
			frame_t var_slot, flat_offset, record_slot;
			while (unlikely(record_definition_is_elided(def, ii)))
				ii++;
			var_slot = ctx->args[i].slot;
			record_slot = record_definition_slot(def, ii);
			flat_offset = flat_def->entries[record_slot].flat_offset;
			g(gen_memcpy_from_slot(ctx, R_FRAME, (size_t)slot_r * slot_size + flat_offset, var_slot));
		}
		return true;
	}

	def = type_def(t,record);

	g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_data_alloc_record_mayfail), 2, true));

	g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, R_FRAME));
	g(gen_upcall_argument(ctx, 0));

	g(gen_load_constant(ctx, R_ARG1, slot_r));
	g(gen_upcall_argument(ctx, 1));

	g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_data_alloc_record_mayfail), 2, true));
	g(gen_sanitize_returned_pointer(ctx, R_RET0));
	g(gen_jmp_on_zero(ctx, OP_SIZE_ADDRESS, R_RET0, COND_E, escape_label));

	g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_SAVED_1, R_RET0));

	g(gen_clear_bitmap(ctx, 0, R_SAVED_1, data_record_offset, bitmap_slots(def->n_slots)));

	for (i = 0, ii = 0; i < ctx->args_l; i++, ii++) {
		frame_t var_slot, var_flags, record_slot;
		const struct type *var_type, *record_type;
		uint32_t skip_flat_label, set_ptr_label, next_arg_label;

		skip_flat_label = alloc_label(ctx, LABEL_SKIPCALL);
		if (unlikely(!skip_flat_label))
			return false;
		set_ptr_label = alloc_label(ctx, 0);
		if (unlikely(!set_ptr_label))
			return false;
		next_arg_label = alloc_label(ctx, LABEL_SKIPCALL);
		if (unlikely(!next_arg_label))
			return false;

		while (unlikely(record_definition_is_elided(def, ii)))
			ii++;
		var_slot = ctx->args[i].slot;
		var_type = get_type_of_local(ctx, var_slot);
		var_flags = ctx->args[i].flags;
		record_slot = record_definition_slot(def, ii);
		record_type = def->types[record_slot];
		if (TYPE_IS_FLAT(var_type)) {
			g(gen_test_1_cached(ctx, var_slot, skip_flat_label));
			if (TYPE_IS_FLAT(record_type)) {
				g(gen_memcpy_from_slot(ctx, R_SAVED_1, data_record_offset + (size_t)record_slot * slot_size, var_slot));

				gen_insn(INSN_JMP, 0, 0, 0);
				gen_label_ref(next_arg_label);
			} else {
				if (slot_is_register(ctx, var_slot))
					g(spill(ctx, var_slot));

				g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_flat_to_data), 2, true));

				g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, R_FRAME));
				g(gen_upcall_argument(ctx, 0));

				g(gen_load_constant(ctx, R_ARG1, var_slot));
				g(gen_upcall_argument(ctx, 1));

				g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_flat_to_data), 2, true));

				gen_insn(INSN_JMP, 0, 0, 0);
				gen_label_ref(set_ptr_label);
			}
		}

		gen_label(skip_flat_label);
		g(gen_frame_get_pointer(ctx, var_slot, (var_flags & OPCODE_FLAG_FREE_ARGUMENT) != 0, R_RET0));

		gen_label(set_ptr_label);
		g(gen_address(ctx, R_SAVED_1, data_record_offset + (size_t)record_slot * slot_size, IMM_PURPOSE_STR_OFFSET, OP_SIZE_SLOT));
		gen_insn(INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, R_RET0));
		gen_address_offset();
		gen_one(R_RET0);

		g(gen_set_1(ctx, R_SAVED_1, record_slot, data_record_offset, true));

		gen_label(next_arg_label);
	}

	g(gen_compress_pointer(ctx, R_SAVED_1, R_SAVED_1));
	g(gen_frame_set_pointer(ctx, slot_r, R_SAVED_1, false, true));

	return true;
}

static bool attr_w gen_record_load(struct codegen_context *ctx, frame_t slot_1, frame_t slot_r, frame_t rec_slot, frame_t flags)
{
	const struct type *rec_type, *entry_type;
	uint32_t escape_label;
	unsigned reg;

	rec_type = get_type_of_local(ctx, slot_1);
	if (unlikely(rec_type->tag == TYPE_TAG_unknown)) {
		ajla_assert_lo(!*da(ctx->fn,function)->function_name, (file_line, "gen_record_load: function %s has record without definition", da(ctx->fn,function)->function_name));
		return false;
	}

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	/*debug("gen_record_load: %s: %u, %u", da(ctx->fn,function)->function_name, TYPE_TAG_unknown, rec_type->tag);*/
	if (TYPE_IS_FLAT(rec_type)) {
		const struct flat_record_definition_entry *ft = &type_def(rec_type,flat_record)->entries[rec_slot];
		g(gen_test_1_cached(ctx, slot_1, escape_label));
		g(gen_memcpy_to_slot(ctx, slot_r, R_FRAME, (size_t)slot_1 * slot_size + ft->flat_offset));
		flag_set(ctx, slot_1, false);
		flag_set(ctx, slot_r, false);
		return true;
	}
	entry_type = type_def(rec_type,record)->types[rec_slot];

	if (!TYPE_IS_FLAT(entry_type) && flag_must_be_flat(ctx, slot_r)) {
		gen_insn(INSN_JMP, 0, 0, 0);
		gen_label_ref(escape_label);
		return true;
	}

	g(gen_frame_decompress_slot(ctx, slot_1, R_SCRATCH_2, &reg, escape_label));

	if (TYPE_IS_FLAT(entry_type)) {
		g(gen_test_1(ctx, reg, rec_slot, data_record_offset, escape_label, false, TEST));
		g(gen_memcpy_to_slot(ctx, slot_r, reg, (size_t)rec_slot * slot_size + data_record_offset));
		flag_set(ctx, slot_r, false);
		return true;
	}

	g(gen_test_1(ctx, reg, rec_slot, data_record_offset, escape_label, true, TEST));

	g(gen_address(ctx, reg, (size_t)rec_slot * slot_size + data_record_offset, ARCH_PREFERS_SX(OP_SIZE_SLOT) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, OP_SIZE_SLOT));
	gen_insn(ARCH_PREFERS_SX(OP_SIZE_SLOT) ? INSN_MOVSX : INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(R_SCRATCH_1, ARG_ADDRESS_1));
	gen_one(R_SCRATCH_1);
	gen_address_offset();

	g(gen_frame_set_pointer_2(ctx, slot_r, R_SCRATCH_1, flags, escape_label));

	return true;
}

static bool attr_w gen_option_create_empty_flat(struct codegen_context *ctx, ajla_flat_option_t opt, frame_t slot_r)
{
	g(gen_frame_store_imm(ctx, log_2(sizeof(ajla_flat_option_t)), slot_r, 0, opt));
	flag_set(ctx, slot_r, false);
	return true;
}

static bool attr_w gen_option_create_empty(struct codegen_context *ctx, ajla_option_t opt, frame_t slot_r)
{
	unsigned option_size = log_2(sizeof(ajla_option_t));
	uint32_t escape_label;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	if (flag_must_be_flat(ctx, slot_r)) {
		gen_insn(INSN_JMP, 0, 0, 0);
		gen_label_ref(escape_label);
		return true;
	}

	g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_data_alloc_option_mayfail), 0, true));
	g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_data_alloc_option_mayfail), 0, true));
	g(gen_sanitize_returned_pointer(ctx, R_RET0));
	g(gen_jmp_on_zero(ctx, OP_SIZE_ADDRESS, R_RET0, COND_E, escape_label));

	g(gen_address(ctx, R_RET0, offsetof(struct data, u_.option.option), IMM_PURPOSE_STR_OFFSET, option_size));
	g(gen_imm(ctx, opt, IMM_PURPOSE_STORE_VALUE, option_size));
	gen_insn(INSN_MOV, option_size, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, ARG_IMM));
	gen_address_offset();
	gen_imm_offset();

	g(gen_address(ctx, R_RET0, offsetof(struct data, u_.option.pointer), IMM_PURPOSE_STR_OFFSET, OP_SIZE_SLOT));
	g(gen_imm(ctx, 0, IMM_PURPOSE_STORE_VALUE, OP_SIZE_SLOT));
	gen_insn(INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, ARG_IMM));
	gen_address_offset();
	gen_imm_offset();

	g(gen_compress_pointer(ctx, R_RET0, R_RET0));
	g(gen_frame_set_pointer(ctx, slot_r, R_RET0, false, true));

	return true;
}

static bool attr_w gen_option_create(struct codegen_context *ctx, ajla_option_t opt, frame_t slot_1, frame_t slot_r, frame_t flags)
{
	unsigned option_size = log_2(sizeof(ajla_option_t));
	const struct type *type;
	uint32_t escape_label, get_pointer_label, got_pointer_label;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	if (flag_must_be_flat(ctx, slot_r)) {
		gen_insn(INSN_JMP, 0, 0, 0);
		gen_label_ref(escape_label);
		return true;
	}

	get_pointer_label = alloc_label(ctx, LABEL_SKIPCALL);
	if (unlikely(!get_pointer_label))
		return false;

	got_pointer_label = alloc_label(ctx, 0);
	if (unlikely(!got_pointer_label))
		return false;

	type = get_type_of_local(ctx, slot_1);

	g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_data_alloc_option_mayfail), 0, true));
	g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_data_alloc_option_mayfail), 0, true));
	g(gen_sanitize_returned_pointer(ctx, R_RET0));
	g(gen_jmp_on_zero(ctx, OP_SIZE_ADDRESS, R_RET0, COND_E, escape_label));

	g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_SAVED_1, R_RET0));

	g(gen_address(ctx, R_RET0, offsetof(struct data, u_.option.option), IMM_PURPOSE_STR_OFFSET, option_size));
	g(gen_imm(ctx, opt, IMM_PURPOSE_STORE_VALUE, option_size));
	gen_insn(INSN_MOV, option_size, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, ARG_IMM));
	gen_address_offset();
	gen_imm_offset();

	if (TYPE_IS_FLAT(type)) {
		g(gen_test_1_cached(ctx, slot_1, get_pointer_label));

		if (slot_is_register(ctx, slot_1))
			g(spill(ctx, slot_1));

		g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_flat_to_data), 2, true));

		g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, R_FRAME));
		g(gen_upcall_argument(ctx, 0));

		g(gen_load_constant(ctx, R_ARG1, slot_1));
		g(gen_upcall_argument(ctx, 1));

		g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_flat_to_data), 2, true));

		if (flag_is_clear(ctx, slot_1))
			goto skip_get_pointer_label;

		gen_insn(INSN_JMP, 0, 0, 0);
		gen_label_ref(got_pointer_label);
	}

	gen_label(get_pointer_label);
	g(gen_frame_get_pointer(ctx, slot_1, (flags & OPCODE_FLAG_FREE_ARGUMENT) != 0, R_RET0));

skip_get_pointer_label:
	gen_label(got_pointer_label);
	g(gen_address(ctx, R_SAVED_1, offsetof(struct data, u_.option.pointer), IMM_PURPOSE_STR_OFFSET, OP_SIZE_SLOT));
	gen_insn(INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, R_RET0));
	gen_address_offset();
	gen_one(R_RET0);

	g(gen_compress_pointer(ctx, R_SAVED_1, R_SAVED_1));
	g(gen_frame_set_pointer(ctx, slot_r, R_SAVED_1, false, true));

	return true;
}

static bool attr_w gen_option_cmp(struct codegen_context *ctx, unsigned reg, frame_t opt, uint32_t label, frame_t slot_r)
{
	unsigned op_size = log_2(sizeof(ajla_option_t));
	unsigned attr_unused final_cond;
#if ARCH_HAS_FLAGS
#if defined(ARCH_M68K) || defined(ARCH_X86)
	g(gen_address(ctx, reg, offsetof(struct data, u_.option.option), IMM_PURPOSE_LDR_OFFSET, op_size));
	g(gen_imm(ctx, opt, IMM_PURPOSE_CMP, op_size));
	gen_insn(INSN_CMP, op_size, 0, 1);
	gen_address_offset();
	gen_imm_offset();
#else
	g(gen_address(ctx, reg, offsetof(struct data, u_.option.option), ARCH_PREFERS_SX(op_size) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, op_size));
	gen_insn(ARCH_PREFERS_SX(op_size) ? INSN_MOVSX : INSN_MOV, op_size, 0, MOV_WRITES_FLAGS(R_SCRATCH_2, ARG_ADDRESS_1));
	gen_one(R_SCRATCH_2);
	gen_address_offset();

	g(gen_imm(ctx, opt, IMM_PURPOSE_CMP, op_size));
	gen_insn(INSN_CMP, op_size, 0, 1);
	gen_one(R_SCRATCH_2);
	gen_imm_offset();
#endif
	if (label) {
		gen_insn(INSN_JMP_COND, op_size, COND_NE, 0);
		gen_label_ref(label);
	} else {
		g(gen_frame_set_cond(ctx, op_size, COND_E, slot_r));
	}
	return true;
#else
	g(gen_address(ctx, reg, offsetof(struct data, u_.option.option), ARCH_PREFERS_SX(op_size) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, op_size));
	gen_insn(ARCH_PREFERS_SX(op_size) ? INSN_MOVSX : INSN_MOV, op_size, 0, MOV_WRITES_FLAGS(R_SCRATCH_2, ARG_ADDRESS_1));
	gen_one(R_SCRATCH_2);
	gen_address_offset();

	final_cond = COND_E;
	g(gen_cmp_dest_reg(ctx, op_size, R_SCRATCH_2, (unsigned)-1, label ? R_CMP_RESULT : R_SCRATCH_2, opt, COND_E, &final_cond));

	if (label) {
		gen_insn(INSN_JMP_REG, i_size(op_size), final_cond, 0);
		gen_one(R_CMP_RESULT);
		gen_label_ref(label);
	} else {
		if (final_cond != COND_E)
			g(gen_3address_alu_imm(ctx, i_size(log_2(sizeof(ajla_flat_option_t))), ALU_XOR, R_SCRATCH_2, R_SCRATCH_2, 1, 0));
		g(gen_frame_store(ctx, log_2(sizeof(ajla_flat_option_t)), slot_r, 0, R_SCRATCH_2));
	}
	return true;
#endif
}

static bool attr_w gen_option_load(struct codegen_context *ctx, frame_t slot_1, frame_t slot_r, ajla_option_t opt, frame_t flags)
{
	const struct type *type, *rtype;
	uint32_t escape_label;
	unsigned reg;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	type = get_type_of_local(ctx, slot_1);
	if (TYPE_IS_FLAT(type)) {
		g(gen_test_1_jz_cached(ctx, slot_1, escape_label));
	}

	g(gen_frame_decompress_slot(ctx, slot_1, R_SCRATCH_1, &reg, escape_label));
	g(gen_option_cmp(ctx, reg, opt, escape_label, 0));

	g(gen_address(ctx, reg, offsetof(struct data, u_.option.pointer), ARCH_PREFERS_SX(OP_SIZE_SLOT) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, OP_SIZE_SLOT));
	gen_insn(ARCH_PREFERS_SX(OP_SIZE_SLOT) ? INSN_MOVSX : INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(R_SCRATCH_2, ARG_ADDRESS_1));
	gen_one(R_SCRATCH_2);
	gen_address_offset();

	rtype = get_type_of_local(ctx, slot_r);
	if (TYPE_IS_FLAT(rtype)) {
		g(gen_decompress_pointer(ctx, ARCH_PREFERS_SX(OP_SIZE_SLOT), R_SCRATCH_2, R_SCRATCH_2, 0));
		g(gen_compare_ptr_tag(ctx, R_SCRATCH_2, DATA_TAG_flat, COND_NE, escape_label, R_SCRATCH_1, false, false));

		g(gen_memcpy_to_slot(ctx, slot_r, R_SCRATCH_2, data_flat_offset));
	} else {
		g(gen_frame_set_pointer_2(ctx, slot_r, R_SCRATCH_2, flags, escape_label));
	}

	return true;
}

static bool attr_w gen_option_test_flat(struct codegen_context *ctx, frame_t slot_1, frame_t opt, frame_t slot_r)
{
	unsigned op_size = log_2(sizeof(ajla_flat_option_t));
	uint32_t escape_label;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	g(gen_test_1_cached(ctx, slot_1, escape_label));

	flag_set(ctx, slot_1, false);
	flag_set(ctx, slot_r, false);

	if (unlikely(opt != (ajla_flat_option_t)opt)) {
		g(gen_frame_clear(ctx, op_size, slot_r));
		return true;
	}

	g(gen_frame_load_cmp_imm_set_cond(ctx, op_size, zero_x, slot_1, opt, COND_E, slot_r));

	return true;
}

static bool attr_w gen_option_test(struct codegen_context *ctx, frame_t slot_1, frame_t opt, frame_t slot_r)
{
	uint32_t escape_label;
	unsigned reg;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	g(gen_frame_decompress_slot(ctx, slot_1, R_SCRATCH_1, &reg, escape_label));

	flag_set(ctx, slot_r, false);

	if (unlikely(opt != (ajla_option_t)opt)) {
		g(gen_frame_clear(ctx, log_2(sizeof(ajla_flat_option_t)), slot_r));
		return true;
	}

	g(gen_option_cmp(ctx, reg, opt, 0, slot_r));

	return true;
}

static bool attr_w gen_option_ord(struct codegen_context *ctx, frame_t slot_1, frame_t slot_r, bool flat)
{
	unsigned op_size = log_2(sizeof(ajla_option_t));
	unsigned op_size_flat = log_2(sizeof(ajla_flat_option_t));
	uint32_t escape_label, ptr_label, store_label;
	unsigned reg, target;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	ptr_label = alloc_label(ctx, 0);
	if (unlikely(!ptr_label))
		return false;

	store_label = alloc_label(ctx, 0);
	if (unlikely(!store_label))
		return false;

	target = gen_frame_target(ctx, slot_r, NO_FRAME_T, NO_FRAME_T, R_SCRATCH_1);

	if (flat) {
		g(gen_test_1_cached(ctx, slot_1, ptr_label));

		g(gen_frame_load(ctx, op_size_flat, zero_x, slot_1, 0, false, target));

		if (flag_is_clear(ctx, slot_1))
			goto skip_ptr_label;

		gen_insn(INSN_JMP, 0, 0, 0);
		gen_label_ref(store_label);
	}

	gen_label(ptr_label);
	g(gen_frame_decompress_slot(ctx, slot_1, R_SCRATCH_1, &reg, escape_label));

	g(gen_address(ctx, reg, offsetof(struct data, u_.option.option), ARCH_PREFERS_SX(op_size) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, op_size));
	gen_insn(ARCH_PREFERS_SX(op_size) ? INSN_MOVSX : INSN_MOV, op_size, 0, MOV_WRITES_FLAGS(target, ARG_ADDRESS_1));
	gen_one(target);
	gen_address_offset();

skip_ptr_label:
	gen_label(store_label);
	g(gen_frame_store(ctx, OP_SIZE_INT, slot_r, 0, target));
	flag_set(ctx, slot_r, false);

	return true;
}

static bool attr_w gen_array_create(struct codegen_context *ctx, frame_t slot_r)
{
	size_t i;
	const struct type *type;
	uint32_t escape_label;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	ajla_assert_lo(ctx->args_l != 0, (file_line, "gen_array_create: zero entries"));

	if (unlikely(ctx->args_l >= sign_bit(uint_default_t))) {
		gen_insn(INSN_JMP, 0, 0, 0);
		gen_label_ref(escape_label);
		return true;
	}

	type = get_type_of_local(ctx, ctx->args[0].slot);
	for (i = 1; i < ctx->args_l; i++) {
		const struct type *t = get_type_of_local(ctx, ctx->args[i].slot);
		if (unlikely(t != type))
			internal(file_line, "gen_array_create: types do not match: %u != %u", type->tag, t->tag);
	}

	if (TYPE_IS_FLAT(type)) {
		int64_t offset;
		for (i = 0; i < ctx->args_l; i++) {
			g(gen_test_1_cached(ctx, ctx->args[i].slot, escape_label));
			flag_set(ctx, ctx->args[i].slot, false);
		}

		g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_data_alloc_array_flat_slot_mayfail), 3, true));

		g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, R_FRAME));
		g(gen_upcall_argument(ctx, 0));

		g(gen_load_constant(ctx, R_ARG1, ctx->args[0].slot));
		g(gen_upcall_argument(ctx, 1));

		g(gen_load_constant(ctx, R_ARG2, ctx->args_l));
		g(gen_upcall_argument(ctx, 2));

		g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_data_alloc_array_flat_slot_mayfail), 3, true));
		g(gen_sanitize_returned_pointer(ctx, R_RET0));
		g(gen_jmp_on_zero(ctx, OP_SIZE_ADDRESS, R_RET0, COND_E, escape_label));

		g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_SAVED_1, R_RET0));

		offset = data_array_offset;
		for (i = 0; i < ctx->args_l; i++) {
			g(gen_memcpy_from_slot(ctx, R_SAVED_1, offset, ctx->args[i].slot));
			offset += type->size;
		}
	} else {
		int64_t offset;
		g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_data_alloc_array_pointers_mayfail), 2, true));

		g(gen_load_constant(ctx, R_ARG0, ctx->args_l));
		g(gen_upcall_argument(ctx, 0));

		g(gen_load_constant(ctx, R_ARG1, ctx->args_l));
		g(gen_upcall_argument(ctx, 1));

		g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_data_alloc_array_pointers_mayfail), 2, true));
		g(gen_sanitize_returned_pointer(ctx, R_RET0));
		g(gen_jmp_on_zero(ctx, OP_SIZE_ADDRESS, R_RET0, COND_E, escape_label));

		g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_SAVED_1, R_RET0));

		g(gen_address(ctx, R_RET0, offsetof(struct data, u_.array_pointers.pointer), IMM_PURPOSE_LDR_OFFSET, OP_SIZE_ADDRESS));
		gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, MOV_WRITES_FLAGS(R_SAVED_2, ARG_ADDRESS_1));
		gen_one(R_SAVED_2);
		gen_address_offset();

		offset = 0;
		for (i = 0; i < ctx->args_l; i++) {
			g(gen_frame_get_pointer(ctx, ctx->args[i].slot, (ctx->args[i].flags & OPCODE_FLAG_FREE_ARGUMENT) != 0, R_SCRATCH_1));
			g(gen_address(ctx, R_SAVED_2, offset, IMM_PURPOSE_STR_OFFSET, OP_SIZE_SLOT));
			gen_insn(INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, R_SCRATCH_1));
			gen_address_offset();
			gen_one(R_SCRATCH_1);
			offset += sizeof(pointer_t);
		}
	}
	g(gen_compress_pointer(ctx, R_SAVED_1, R_SAVED_1));
	g(gen_frame_set_pointer(ctx, slot_r, R_SAVED_1, false, true));
	return true;
}

static bool attr_w gen_array_create_empty_flat(struct codegen_context *ctx, frame_t slot_r, frame_t local_type)
{
	uint32_t escape_label;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_data_alloc_array_flat_types_ptr_mayfail), 4, true));

	g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, R_FRAME));
	g(gen_upcall_argument(ctx, 0));

	g(gen_load_constant(ctx, R_ARG1, local_type));
	g(gen_upcall_argument(ctx, 1));

	g(gen_load_constant(ctx, R_ARG2, ARRAY_PREALLOC_SIZE));
	g(gen_upcall_argument(ctx, 2));

	g(gen_load_constant(ctx, R_ARG3, 0));
	g(gen_upcall_argument(ctx, 3));

	g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_data_alloc_array_flat_types_ptr_mayfail), 4, true));
	g(gen_sanitize_returned_pointer(ctx, R_RET0));
	g(gen_jmp_on_zero(ctx, OP_SIZE_ADDRESS, R_RET0, COND_E, escape_label));

	g(gen_compress_pointer(ctx, R_RET0, R_RET0));
	g(gen_frame_set_pointer(ctx, slot_r, R_RET0, false, true));

	return true;
}

static bool attr_w gen_array_create_empty(struct codegen_context *ctx, frame_t slot_r)
{
	uint32_t escape_label;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_data_alloc_array_pointers_mayfail), 2, true));

	g(gen_load_constant(ctx, R_ARG0, ARRAY_PREALLOC_SIZE));
	g(gen_upcall_argument(ctx, 0));

	g(gen_load_constant(ctx, R_ARG1, 0));
	g(gen_upcall_argument(ctx, 1));

	g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_data_alloc_array_pointers_mayfail), 2, true));
	g(gen_sanitize_returned_pointer(ctx, R_RET0));
	g(gen_jmp_on_zero(ctx, OP_SIZE_ADDRESS, R_RET0, COND_E, escape_label));

	g(gen_compress_pointer(ctx, R_RET0, R_RET0));
	g(gen_frame_set_pointer(ctx, slot_r, R_RET0, false, true));

	return true;
}

static bool attr_w gen_array_fill(struct codegen_context *ctx, frame_t slot_1, frame_t flags, frame_t slot_2, frame_t slot_r)
{
	const struct type *content_type, *array_type;
	uint32_t escape_label;
	unsigned reg1, reg4;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	g(gen_test_1_cached(ctx, slot_2, escape_label));

	content_type = get_type_of_local(ctx, slot_1);
	array_type = get_type_of_local(ctx, slot_r);

	if (TYPE_IS_FLAT(array_type)) {
		int64_t dest_offset;
		size_t i;
		const struct flat_array_definition *def = type_def(array_type,flat_array);

		ajla_assert_lo(TYPE_IS_FLAT(content_type), (file_line, "gen_array_fill: array is flat but content is not: %s", da(ctx->fn,function)->function_name));

		g(gen_test_1_cached(ctx, slot_1, escape_label));

		dest_offset = (size_t)slot_r * slot_size;
		for (i = 0; i < def->n_elements; i++) {
			g(gen_memcpy_from_slot(ctx, R_FRAME, dest_offset, slot_1));
			dest_offset += def->base->size;
		}
		flag_set(ctx, slot_1, false);
		flag_set(ctx, slot_r, false);

		return true;
	}

	if (slot_is_register(ctx, slot_1))
		g(spill(ctx, slot_1));

	if (unlikely((flags & OPCODE_ARRAY_FILL_FLAG_SPARSE) != 0)) {
		uint32_t get_ptr_label, got_ptr_label;

		get_ptr_label = alloc_label(ctx, LABEL_OP_BOUNDARY);
		if (unlikely(!get_ptr_label))
			return false;

		got_ptr_label = alloc_label(ctx, 0);
		if (unlikely(!got_ptr_label))
			return false;

		if (TYPE_IS_FLAT(content_type)) {
			g(gen_test_1_cached(ctx, slot_1, get_ptr_label));

			g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_flat_to_data), 2, true));

			g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, R_FRAME));
			g(gen_upcall_argument(ctx, 0));

			g(gen_load_constant(ctx, R_ARG1, slot_1));
			g(gen_upcall_argument(ctx, 1));

			g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_flat_to_data), 2, true));

			g(gen_mov(ctx, i_size(OP_SIZE_SLOT), R_SCRATCH_4, R_RET0));

			gen_insn(INSN_JMP, 0, 0, 0);
			gen_label_ref(got_ptr_label);
		}

		gen_label(get_ptr_label);

		g(gen_frame_get_pointer(ctx, slot_1, (flags & OPCODE_FLAG_FREE_ARGUMENT) != 0, R_SCRATCH_4));

		gen_label(got_ptr_label);

		g(gen_frame_get(ctx, OP_SIZE_INT, sign_x, slot_2, R_SCRATCH_1, &reg1));
		g(gen_jmp_on_zero(ctx, OP_SIZE_INT, reg1, COND_S, escape_label));

		g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_array_create_sparse), 2, true));
		g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, reg1));
		g(gen_upcall_argument(ctx, 0));

		g(gen_mov(ctx, i_size(OP_SIZE_SLOT), R_ARG1, R_SCRATCH_4));
		g(gen_upcall_argument(ctx, 1));

		g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_array_create_sparse), 2, true));
	} else if (TYPE_IS_FLAT(content_type)) {
		g(gen_test_1_cached(ctx, slot_1, escape_label));
		flag_set(ctx, slot_1, false);

		g(gen_frame_get(ctx, OP_SIZE_INT, sign_x, slot_2, R_SCRATCH_4, &reg4));
		g(gen_jmp_on_zero(ctx, OP_SIZE_INT, reg4, COND_S, escape_label));

		g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_array_create_flat), 3, true));
		g(gen_mov(ctx, i_size(OP_SIZE_INT), R_ARG1, reg4));
		g(gen_upcall_argument(ctx, 1));

		g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, R_FRAME));
		g(gen_upcall_argument(ctx, 0));

		g(gen_load_constant(ctx, R_ARG2, slot_1));
		g(gen_upcall_argument(ctx, 2));

		g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_array_create_flat), 3, true));
	} else {
		if (slot_is_register(ctx, slot_2))
			g(spill(ctx, slot_2));

		g(gen_frame_get_pointer(ctx, slot_1, (flags & OPCODE_FLAG_FREE_ARGUMENT) != 0, R_SCRATCH_1));

		g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_array_create_pointers), 4, true));

		g(gen_mov(ctx, i_size(OP_SIZE_SLOT), R_ARG3, R_SCRATCH_1));
		g(gen_upcall_argument(ctx, 3));

		g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, R_FRAME));
		g(gen_upcall_argument(ctx, 0));

		g(gen_load_constant(ctx, R_ARG1, ctx->instr_start - da(ctx->fn,function)->code));
		g(gen_upcall_argument(ctx, 1));

		g(gen_load_constant(ctx, R_ARG2, slot_2));
		g(gen_upcall_argument(ctx, 2));

		g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_array_create_pointers), 4, true));
	}
	g(gen_frame_set_pointer(ctx, slot_r, R_RET0, false, false));

	return true;
}

static bool attr_w gen_array_string(struct codegen_context *ctx, type_tag_t tag, uint8_t *string, frame_t len, frame_t slot_r)
{
	unsigned src_reg;
	uint32_t escape_label;
	int64_t offset;
	const struct type *type;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_data_alloc_array_flat_tag_mayfail), 2, true));

	g(gen_load_constant(ctx, R_ARG0, tag));
	g(gen_upcall_argument(ctx, 0));

	g(gen_load_constant(ctx, R_ARG1, len));
	g(gen_upcall_argument(ctx, 1));

	g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_data_alloc_array_flat_tag_mayfail), 2, true));
	g(gen_sanitize_returned_pointer(ctx, R_RET0));
	g(gen_jmp_on_zero(ctx, OP_SIZE_ADDRESS, R_RET0, COND_E, escape_label));

	if (len)
		g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_SAVED_1, R_RET0));

	g(gen_compress_pointer(ctx, R_RET0, R_RET0));
	g(gen_frame_set_pointer(ctx, slot_r, R_RET0, false, true));

	if (!len)
		return true;

	g(load_function_offset(ctx, R_SCRATCH_3, offsetof(struct data, u_.function.code)));

	g(gen_address_register(ctx, R_SCRATCH_3, &src_reg));

	offset = string - cast_ptr(uint8_t *, da(ctx->fn,function)->code);

#if !defined(ARCH_M68K) && !defined(ARCH_X86)
	g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, src_reg, src_reg, offset, 0));
	offset = 0;
#endif

	type = type_get_from_tag(tag);
	g(gen_memcpy_raw(ctx, R_SAVED_1, data_array_offset, src_reg, offset, (size_t)len * type->size, align_of(code_t), true, true));

	return true;
}

static bool attr_w gen_scaled_array_address(struct codegen_context *ctx, size_t element_size, unsigned reg_dst, unsigned reg_src, unsigned reg_index, int64_t offset_src)
{
	if (is_power_of_2(element_size)) {
		unsigned shift = log_2(element_size);
#if defined(ARCH_M68K) || defined(ARCH_X86)
		if (shift <= 3 && is_direct_offset(offset_src)) {
			unsigned dest_a = get_address_register(reg_dst);
			g(gen_address_register(ctx, reg_src, &reg_src));
			gen_insn(INSN_LEA3, i_size(OP_SIZE_ADDRESS), shift, 0);
			gen_one(dest_a);
			gen_one(reg_src);
			gen_one(reg_index);
			gen_one(ARG_IMM);
			gen_eight(offset_src);
			if (dest_a != reg_dst) {
				g(gen_mov(ctx, OP_SIZE_ADDRESS, reg_dst, dest_a));
			}
			return true;
		}
#endif
		if (ARCH_HAS_SHIFTED_ADD(shift)) {
			gen_insn(INSN_ALU, i_size(OP_SIZE_ADDRESS), ALU_ADD, ALU_WRITES_FLAGS(i_size(OP_SIZE_ADDRESS), ALU_ADD, false, false, 0));
			gen_one(reg_dst);
			gen_one(reg_src);
			gen_one(ARG_SHIFTED_REGISTER);
			gen_one(ARG_SHIFT_LSL | shift);
			gen_one(reg_index);

			goto add_offset;
		}

		if (shift) {
			g(gen_3address_rot_imm(ctx, OP_SIZE_ADDRESS, ROT_SHL, R_SCRATCH_4, reg_index, shift, 0));
			reg_index = R_SCRATCH_4;
		}
	} else {
		if (ARCH_HAS_MUL) {
			g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_MUL, R_SCRATCH_4, reg_index, element_size, 0));
			reg_index = R_SCRATCH_4;
		} else {
#if defined(R_CONST_IMM)
			size_t e_size = element_size;
			unsigned sh = 0;
			bool first_match = true;

			g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_CONST_IMM, reg_index));
			g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_SCRATCH_4, reg_index));
			reg_index = R_SCRATCH_4;

			if (!e_size)
				g(gen_load_constant(ctx, reg_index, 0));

			while (e_size) {
				if (e_size & 1) {
					if (first_match) {
						if (sh)
							g(gen_3address_rot_imm(ctx, OP_SIZE_ADDRESS, ROT_SHL, reg_index, reg_index, sh, 0));
						first_match = false;
					} else if (ARCH_HAS_SHIFTED_ADD(sh)) {
						gen_insn(INSN_ALU, i_size(OP_SIZE_ADDRESS), ALU_ADD, ALU_WRITES_FLAGS(i_size(OP_SIZE_ADDRESS), ALU_ADD, false, false, 0));
						gen_one(reg_index);
						gen_one(reg_index);
						gen_one(ARG_SHIFTED_REGISTER);
						gen_one(ARG_SHIFT_LSL | sh);
						gen_one(R_CONST_IMM);
					} else {
						if (sh) {
							g(gen_3address_rot_imm(ctx, OP_SIZE_ADDRESS, ROT_SHL, R_CONST_IMM, R_CONST_IMM, sh, 0));
							sh = 0;
						}
						g(gen_3address_alu(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, reg_index, reg_index, R_CONST_IMM, 0));
					}
				}
				sh += 1;
				e_size >>= 1;
			}
#else
			internal(file_line, "gen_scaled_array_address: R_CONST_IMM not defined");
#endif
		}
	}
#if defined(ARCH_S390)
	if (offset_src && is_direct_offset(offset_src)) {
		gen_insn(INSN_LEA3, i_size(OP_SIZE_ADDRESS), 0, 0);
		gen_one(reg_dst);
		gen_one(reg_index);
		gen_one(reg_src);
		gen_one(ARG_IMM);
		gen_eight(offset_src);
		return true;
	}
#endif
	g(gen_3address_alu(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, reg_dst, reg_index, reg_src, 0));
	goto add_offset;

add_offset:
	if (offset_src) {
		g(gen_imm(ctx, offset_src, IMM_PURPOSE_ADD, i_size(OP_SIZE_ADDRESS)));
		gen_insn(INSN_ALU, i_size(OP_SIZE_ADDRESS), ALU_ADD, ALU_WRITES_FLAGS(i_size(OP_SIZE_ADDRESS), ALU_ADD, false, is_imm(), ctx->const_imm));
		gen_one(reg_dst);
		gen_one(reg_dst);
		gen_imm_offset();
	}
	return true;
}

static bool attr_w gen_scaled_array_load(struct codegen_context *ctx, unsigned reg_src, unsigned reg_idx, int64_t offset_src, frame_t slot_r)
{
	const struct type *t = get_type_of_local(ctx, slot_r);
	bool fp = TYPE_TAG_IS_REAL(t->tag);
	unsigned real_type = fp ? (unsigned)TYPE_TAG_IDX_REAL(t->tag) : -1U;
	if (is_power_of_2(t->size)) {
		unsigned op_size = log_2(t->size);
		unsigned addr_mode;
		if (!fp && op_size > OP_SIZE_NATIVE)
			goto gen_memcpy;
		if (!fp && !ARCH_HAS_BWX && op_size < OP_SIZE_4)
			goto gen_memcpy;
		if (fp && !((SUPPORTED_FP >> real_type) & 1))
			goto gen_memcpy;
#if defined(FP_SPLIT_LOAD_STORE)
		if (fp && FP_SPLIT_LOAD_STORE(t->size))
			goto gen_memcpy;
#endif
		if (ARCH_HAS_2REG_M(false, fp, op_size, op_size, offset_src)) {
			short reg;
			unsigned xreg;
			addr_mode = ARG_ADDRESS_2 + op_size;
do_op:
			g(gen_address_register(ctx, reg_src, &reg_src));
			reg = ctx->registers[slot_r];
			if (reg >= 0)
				xreg = reg;
			else
				xreg = !fp ? R_SCRATCH_2 : FR_SCRATCH_1;
			if (!fp && ARCH_REQUIRES_MOV_MASK(op_size)) {
				gen_insn(INSN_MOV_MASK, OP_SIZE_NATIVE, op_size == OP_SIZE_1 ? MOV_MASK_0_8 : MOV_MASK_0_16, MOV_WRITES_FLAGS(xreg, addr_mode));
				gen_one(xreg);
				gen_one(xreg);
				gen_one(addr_mode);
				gen_one(reg_src);
				gen_one(reg_idx);
				gen_eight(offset_src);
			} else {
				gen_insn(!fp && ARCH_PREFERS_SX(op_size) ? INSN_MOVSX : INSN_MOV, op_size, 0, MOV_WRITES_FLAGS(xreg, addr_mode));
				gen_one(xreg);
				gen_one(addr_mode);
				gen_one(reg_src);
				gen_one(reg_idx);
				gen_eight(offset_src);
			}

			if (reg < 0) {
				g(gen_address(ctx, R_FRAME, (size_t)slot_r * slot_size, IMM_PURPOSE_STR_OFFSET, op_size));
				gen_insn(INSN_MOV, op_size, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, xreg));
				gen_address_offset();
				gen_one(xreg);
			}

			return true;
		}
		if (ARCH_HAS_2REG_M(false, fp, op_size, op_size, 0)) {
			g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, R_SCRATCH_1, reg_src, offset_src, 0));
			addr_mode = ARG_ADDRESS_2 + op_size;
			reg_src = R_SCRATCH_1;
			offset_src = 0;
			goto do_op;
		}
		if (ARCH_HAS_SHIFTED_ADD(op_size))
			goto gen_memcpy;
		if (ARCH_HAS_2REG_M(false, fp, op_size, 0, offset_src)) {
			g(gen_3address_rot_imm(ctx, OP_SIZE_ADDRESS, ROT_SHL, R_SCRATCH_2, reg_idx, op_size, 0));

			addr_mode = ARG_ADDRESS_2;
			reg_idx = R_SCRATCH_2;
			goto do_op;
		}
	}

gen_memcpy:
	g(gen_scaled_array_address(ctx, t->size, R_SCRATCH_2, reg_src, reg_idx, 0));

	g(gen_memcpy_to_slot(ctx, slot_r, R_SCRATCH_2, offset_src));

	return true;
}

static bool attr_w gen_scaled_array_store(struct codegen_context *ctx, unsigned reg_src, unsigned reg_idx, int64_t offset_src, frame_t slot_1)
{
	const struct type *t = get_type_of_local(ctx, slot_1);
	bool fp = TYPE_TAG_IS_REAL(t->tag);
	unsigned real_type = fp ? (unsigned)TYPE_TAG_IDX_REAL(t->tag) : -1U;
	if (is_power_of_2(t->size)) {
		unsigned op_size = log_2(t->size);
		unsigned addr_mode;
		if (!fp && op_size > OP_SIZE_NATIVE)
			goto gen_memcpy;
		if (!fp && !ARCH_HAS_BWX && op_size < OP_SIZE_4)
			goto gen_memcpy;
		if (fp && !((SUPPORTED_FP >> real_type) & 1))
			goto gen_memcpy;
#if defined(FP_SPLIT_LOAD_STORE)
		if (fp && FP_SPLIT_LOAD_STORE(t->size))
			goto gen_memcpy;
#endif
		if (ARCH_HAS_2REG_M(true, fp, op_size, op_size, offset_src)) {
			short reg;
			addr_mode = ARG_ADDRESS_2 + op_size;
do_op:
			g(gen_address_register(ctx, reg_src, &reg_src));
			reg = ctx->registers[slot_1];
			if (reg < 0) {
				reg = !fp ? R_SCRATCH_3 : FR_SCRATCH_1;
				if (!fp && ARCH_REQUIRES_MOV_MASK(op_size)) {
					g(gen_address(ctx, R_FRAME, (size_t)slot_1 * slot_size, IMM_PURPOSE_LDR_OFFSET, op_size));
					gen_insn(INSN_MOV_MASK, OP_SIZE_NATIVE, op_size == OP_SIZE_1 ? MOV_MASK_0_8 : MOV_MASK_0_16, MOV_WRITES_FLAGS(reg, ARG_ADDRESS_1));
					gen_one(reg);
					gen_one(reg);
					gen_address_offset();
				} else {
					g(gen_address(ctx, R_FRAME, (size_t)slot_1 * slot_size, IMM_PURPOSE_LDR_OFFSET, op_size));
					gen_insn(!fp && ARCH_PREFERS_SX(op_size) ? INSN_MOVSX : INSN_MOV, op_size, 0, MOV_WRITES_FLAGS(reg, ARG_ADDRESS_1));
					gen_one(reg);
					gen_address_offset();
				}
			}

			gen_insn(INSN_MOV, op_size, 0, MOV_WRITES_FLAGS(addr_mode, reg));
			gen_one(addr_mode);
			gen_one(reg_src);
			gen_one(reg_idx);
			gen_eight(offset_src);
			gen_one(reg);

			return true;
		}
		if (ARCH_HAS_2REG_M(true, fp, op_size, op_size, 0)) {
			g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_ADDRESS), ALU_ADD, R_SCRATCH_1, reg_src, offset_src, 0));
			addr_mode = ARG_ADDRESS_2 + op_size;
			reg_src = R_SCRATCH_1;
			offset_src = 0;
			goto do_op;
		}
		if (ARCH_HAS_SHIFTED_ADD(op_size))
			goto gen_memcpy;
		if (ARCH_HAS_2REG_M(true, fp, op_size, 0, offset_src)) {
			g(gen_3address_rot_imm(ctx, OP_SIZE_ADDRESS, ROT_SHL, R_SCRATCH_2, reg_idx, op_size, 0));
			reg_idx = R_SCRATCH_2;
			addr_mode = ARG_ADDRESS_2;
			goto do_op;
		}
	}

gen_memcpy:
	g(gen_scaled_array_address(ctx, t->size, R_SCRATCH_2, reg_src, reg_idx, 0));

	g(gen_memcpy_from_slot(ctx, R_SCRATCH_2, offset_src, slot_1));

	return true;
}

static bool gen_check_array_len_traps(void)
{
#if defined(HAVE_CODEGEN_TRAPS)
#if defined(ARCH_PARISC)
	if (OS_SUPPORTS_TRAPS)
		return true;
#endif
#if defined(ARCH_POWER)
	if (OS_SUPPORTS_TRAPS)
		return true;
#endif
#if defined(ARCH_S390)
	if (OS_SUPPORTS_TRAPS && cpu_test_feature(CPU_FEATURE_misc_insn_ext_1))
		return true;
#endif
#endif
	return false;
}

static bool attr_w gen_check_array_len(struct codegen_context *ctx, unsigned reg_array, bool allocated, unsigned reg_len, unsigned cond, bool attr_unused trap, uint32_t escape_label)
{
	size_t offset = !allocated ? offsetof(struct data, u_.array_flat.n_used_entries) : offsetof(struct data, u_.array_flat.n_allocated_entries);
#if defined(ARCH_M68K) || defined(ARCH_X86)
	g(gen_address(ctx, reg_array, offset, IMM_PURPOSE_LDR_OFFSET, OP_SIZE_INT));
	gen_insn(INSN_CMP, OP_SIZE_INT, 0, 1);
	gen_one(reg_len);
	gen_address_offset();

	gen_insn(INSN_JMP_COND, OP_SIZE_INT, cond, 0);
	gen_label_ref(escape_label);
	return true;
#endif
#if defined(ARCH_S390)
	if (trap && gen_check_array_len_traps()) {
		g(gen_address(ctx, reg_array, offset, ARCH_PREFERS_SX(OP_SIZE_INT) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, OP_SIZE_INT));
		gen_insn(INSN_CMP_TRAP, OP_SIZE_INT, cond, 0);
		gen_one(reg_len);
		gen_address_offset();
		gen_label_ref(escape_label);
		return true;
	}
#endif
	g(gen_address(ctx, reg_array, offset, ARCH_PREFERS_SX(OP_SIZE_INT) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, OP_SIZE_INT));
	gen_insn(ARCH_PREFERS_SX(OP_SIZE_INT) ? INSN_MOVSX : INSN_MOV, OP_SIZE_INT, 0, MOV_WRITES_FLAGS(R_SCRATCH_3, ARG_ADDRESS_1));
	gen_one(R_SCRATCH_3);
	gen_address_offset();
#if defined(ARCH_POWER) || defined(ARCH_PARISC)
	if (trap && gen_check_array_len_traps()) {
		gen_insn(INSN_CMP_TRAP, OP_SIZE_INT, cond, 0);
		gen_one(reg_len);
		gen_one(R_SCRATCH_3);
		gen_label_ref(escape_label);
		return true;
	}
#endif
	g(gen_cmp_test_jmp(ctx, INSN_CMP, i_size_cmp(OP_SIZE_INT), reg_len, R_SCRATCH_3, cond, escape_label));
	return true;
}

static bool attr_w gen_check_array_len_const(struct codegen_context *ctx, unsigned reg_array, uint32_t len, uint32_t escape_label)
{
	size_t offset = offsetof(struct data, u_.array_flat.n_used_entries);
#if defined(ARCH_M68K) || defined(ARCH_X86)
	g(gen_address(ctx, reg_array, offset, IMM_PURPOSE_LDR_OFFSET, OP_SIZE_INT));
	g(gen_imm(ctx, len, IMM_PURPOSE_CMP, OP_SIZE_INT));
	gen_insn(INSN_CMP, OP_SIZE_INT, 0, 1);
	gen_address_offset();
	gen_imm_offset();

	gen_insn(INSN_JMP_COND, OP_SIZE_INT, COND_BE, 0);
	gen_label_ref(escape_label);
	return true;
#endif
#if defined(ARCH_S390)
	if (gen_check_array_len_traps()) {
		g(gen_load_constant(ctx, R_SCRATCH_3, len));
		g(gen_address(ctx, reg_array, offset, ARCH_PREFERS_SX(OP_SIZE_INT) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, OP_SIZE_INT));
		gen_insn(INSN_CMP_TRAP, OP_SIZE_INT, COND_AE, 0);
		gen_one(R_SCRATCH_3);
		gen_address_offset();
		gen_label_ref(escape_label);
		return true;
	}
#endif
	g(gen_address(ctx, reg_array, offset, ARCH_PREFERS_SX(OP_SIZE_INT) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, OP_SIZE_INT));
	gen_insn(ARCH_PREFERS_SX(OP_SIZE_INT) ? INSN_MOVSX : INSN_MOV, OP_SIZE_INT, 0, MOV_WRITES_FLAGS(R_SCRATCH_3, ARG_ADDRESS_1));
	gen_one(R_SCRATCH_3);
	gen_address_offset();
#if defined(ARCH_POWER)
	if (gen_check_array_len_traps()) {
		g(gen_imm(ctx, len, IMM_PURPOSE_CMP, OP_SIZE_INT));
		gen_insn(INSN_CMP_TRAP, OP_SIZE_INT, COND_BE, 0);
		gen_one(R_SCRATCH_3);
		gen_imm_offset();
		gen_label_ref(escape_label);
		return true;
	}
#endif
	g(gen_cmp_test_imm_jmp(ctx, INSN_CMP, i_size_cmp(OP_SIZE_INT), R_SCRATCH_3, len, COND_BE, escape_label, -1, false));
	return true;
}

static bool attr_w gen_array_load(struct codegen_context *ctx, frame_t slot_1, frame_t slot_idx, frame_t slot_r, frame_t flags)
{
	const struct type *t = get_type_of_local(ctx, slot_1);
	const struct type *tr = get_type_of_local(ctx, slot_r);
	uint32_t escape_label;
	unsigned reg1, reg2;
	bool need_check_array_len;
	unsigned scratch_1;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	if (unlikely(t->tag == TYPE_TAG_flat_array)) {
		const struct flat_array_definition *def = type_def(t,flat_array);

		if (!(flags & OPCODE_ARRAY_INDEX_CONST)) {
			g(gen_test_2_cached(ctx, slot_1, slot_idx, escape_label));
			flag_set(ctx, slot_idx, false);
			flag_set(ctx, slot_1, false);
			g(gen_frame_get(ctx, OP_SIZE_INT, array_index_extension, slot_idx, R_SCRATCH_2, &reg2));
			if (!(flags & OPCODE_ARRAY_INDEX_IN_RANGE))
				g(gen_cmp_test_imm_jmp(ctx, INSN_CMP, OP_SIZE_INT, reg2, def->n_elements, COND_AE, escape_label, -1, false));
			g(gen_scaled_array_load(ctx, R_FRAME, reg2, (size_t)slot_1 * slot_size, slot_r));
		} else {
			g(gen_test_1_cached(ctx, slot_1, escape_label));
			flag_set(ctx, slot_1, false);
			if (unlikely(slot_idx >= def->n_elements)) {
				gen_insn(INSN_JMP, 0, 0, 0);
				gen_label_ref(escape_label);
				return true;
			}
			g(gen_memcpy_to_slot(ctx, slot_r, R_FRAME, (size_t)slot_1 * slot_size + (size_t)tr->size * slot_idx));
		}

		return true;
	}

	if (!(flags & OPCODE_ARRAY_INDEX_CONST)) {
		g(gen_frame_decompress_slot(ctx, slot_1, R_SCRATCH_1, &reg1, escape_label));
		g(gen_test_1_cached(ctx, slot_idx, escape_label));
		flag_set(ctx, slot_idx, false);
		g(gen_frame_get(ctx, OP_SIZE_INT, array_index_extension, slot_idx, R_SCRATCH_2, &reg2));
		scratch_1 = R_SCRATCH_1;
	} else {
		g(gen_frame_decompress_slot(ctx, slot_1, TYPE_IS_FLAT(tr) ? R_SCRATCH_2 : R_SCRATCH_1, &reg1, escape_label));
		scratch_1 = R_SCRATCH_2;
	}

	need_check_array_len = false;
	if (!(flags & OPCODE_ARRAY_INDEX_IN_RANGE)) {
		if (gen_check_array_len_traps()) {
			need_check_array_len = true;
		} else if (!(flags & OPCODE_ARRAY_INDEX_CONST)) {
			g(gen_check_array_len(ctx, reg1, false, reg2, COND_AE, true, escape_label));
		} else {
			g(gen_check_array_len_const(ctx, reg1, slot_idx, escape_label));
		}
	}

	if (TYPE_IS_FLAT(tr)) {
		uint32_t label;
		bool subtract = false;
#if !ARCH_HAS_FLAGS && !defined(ARCH_IA64) && !defined(ARCH_PARISC)
		subtract = true;
#endif
		if (flags & OPCODE_ARRAY_ESCAPE_ON_SLICE) {
			if (da(ctx->fn,function)->local_variables_flags[slot_1].must_be_data < 2)
				g(gen_compare_ptr_tag(ctx, reg1, DATA_TAG_array_flat, COND_NE, escape_label, R_SCRATCH_4, false, false));
			if (!(flags & OPCODE_ARRAY_INDEX_CONST)) {
				if (need_check_array_len)
					g(gen_check_array_len(ctx, reg1, false, reg2, COND_AE, true, escape_label));
				g(gen_scaled_array_load(ctx, reg1, reg2, data_array_offset, slot_r));
			} else {
				if (need_check_array_len)
					g(gen_check_array_len_const(ctx, reg1, slot_idx, escape_label));
				if (reg1 == R_SCRATCH_1) {
					g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), scratch_1, reg1));
					reg1 = scratch_1;
				}
				g(gen_memcpy_to_slot(ctx, slot_r, reg1, data_array_offset + (size_t)tr->size * slot_idx));
			}
			goto skip_slice;
		}

		if (!(ARCH_HAS_CMOV & 0x1f))
			g(gen_mov(ctx, OP_SIZE_NATIVE, scratch_1, reg1));

		g(gen_compare_ptr_tag(ctx, reg1, DATA_TAG_array_slice, COND_A, escape_label, R_SCRATCH_4, subtract, ARCH_HAS_FLAGS));
		if (need_check_array_len) {
			if (!(flags & OPCODE_ARRAY_INDEX_CONST))
				g(gen_check_array_len(ctx, reg1, false, reg2, COND_AE, true, escape_label));
			else
				g(gen_check_array_len_const(ctx, reg1, slot_idx, escape_label));
		}
		if (ARCH_HAS_CMOV & 0x10) {		/* fused cmp-cmov */
			g(gen_mov(ctx, OP_SIZE_NATIVE, scratch_1, reg1));
			g(gen_address(ctx, scratch_1, offsetof(struct data, u_.array_slice.flat_data_minus_data_array_offset), IMM_PURPOSE_LDR_OFFSET, OP_SIZE_ADDRESS));
			gen_insn(INSN_CMP_CMOV, OP_SIZE_ADDRESS, COND_E, 0);
			gen_one(scratch_1);
			gen_one(scratch_1);
			gen_address_offset();
			gen_one(R_SCRATCH_4);
			gen_one(ARG_IMM);
			gen_eight(DATA_TAG_array_slice);
		} else if (ARCH_HAS_CMOV & 0x4) {	/* 2-address memory */
			g(gen_mov(ctx, OP_SIZE_NATIVE, scratch_1, reg1));
			g(gen_address(ctx, reg1, offsetof(struct data, u_.array_slice.flat_data_minus_data_array_offset), IMM_PURPOSE_LDR_OFFSET, OP_SIZE_ADDRESS));
			gen_insn(INSN_CMOV, OP_SIZE_ADDRESS, COND_E, 0);
			gen_one(scratch_1);
			gen_one(scratch_1);
			gen_address_offset();
		} else if (ARCH_HAS_CMOV & 0x2) {	/* 3-address register */
			g(gen_address(ctx, reg1, offsetof(struct data, u_.array_slice.flat_data_minus_data_array_offset), IMM_PURPOSE_LDR_OFFSET, OP_SIZE_ADDRESS));
			gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, MOV_WRITES_FLAGS(R_SCRATCH_3, ARG_ADDRESS_1));
			gen_one(R_SCRATCH_3);
			gen_address_offset();

			gen_insn(INSN_CMOV, i_size(OP_SIZE_ADDRESS), COND_E, 0);
			gen_one(scratch_1);
			gen_one(reg1);
			gen_one(R_SCRATCH_3);
		} else if (ARCH_HAS_CMOV & 0x1) {	/* 2-address register */
			g(gen_mov(ctx, OP_SIZE_NATIVE, scratch_1, reg1));
			g(gen_address(ctx, scratch_1, offsetof(struct data, u_.array_slice.flat_data_minus_data_array_offset), IMM_PURPOSE_LDR_OFFSET, OP_SIZE_ADDRESS));
			gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, MOV_WRITES_FLAGS(R_SCRATCH_3, ARG_ADDRESS_1));
			gen_one(R_SCRATCH_3);
			gen_address_offset();

			gen_insn(INSN_CMOV, i_size(OP_SIZE_ADDRESS), COND_E, 0);
			gen_one(scratch_1);
			gen_one(scratch_1);
			gen_one(R_SCRATCH_3);
		} else if (ARCH_HAS_CMOV & 0x8) {	/* register-dependent */
			g(gen_mov(ctx, OP_SIZE_NATIVE, scratch_1, reg1));
			g(gen_address(ctx, scratch_1, offsetof(struct data, u_.array_slice.flat_data_minus_data_array_offset), IMM_PURPOSE_LDR_OFFSET, OP_SIZE_ADDRESS));
			gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, MOV_WRITES_FLAGS(R_SCRATCH_3, ARG_ADDRESS_1));
			gen_one(R_SCRATCH_3);
			gen_address_offset();
			if (!subtract) {
#if defined(R_CMP_RESULT)
				g(gen_imm(ctx, DATA_TAG_array_slice, IMM_PURPOSE_CMP, OP_SIZE_NATIVE));
				gen_insn(INSN_CMP_DEST_REG, OP_SIZE_NATIVE, COND_E, 0);
				gen_one(R_CMP_RESULT);
				gen_one(R_SCRATCH_4);
				gen_imm_offset();

				gen_insn(INSN_MOVR, OP_SIZE_NATIVE, COND_NE, 0);
				gen_one(scratch_1);
				gen_one(scratch_1);
				gen_one(R_CMP_RESULT);
				gen_one(R_SCRATCH_3);
#else
				internal(file_line, "gen_array_load: R_CMP_RESULT not defined");
#endif
			} else {
				gen_insn(INSN_MOVR, OP_SIZE_NATIVE, COND_E, 0);
				gen_one(scratch_1);
				gen_one(scratch_1);
				gen_one(R_SCRATCH_4);
				gen_one(R_SCRATCH_3);
			}
		} else {
			label = alloc_label(ctx, 0);
			if (unlikely(!label))
				return false;

			if (ARCH_HAS_FLAGS) {
				gen_insn(INSN_JMP_COND, OP_SIZE_4, COND_NE, 0);
				gen_label_ref(label);
			} else {
#if defined(ARCH_SH4)
				gen_insn(INSN_TEST_DEST_REG, OP_SIZE_NATIVE, COND_E, 0);
				gen_one(R_CMP_RESULT);
				gen_one(R_SCRATCH_4);
				gen_one(R_SCRATCH_4);

				gen_insn(INSN_JMP_REG, OP_SIZE_NATIVE, COND_E, 0);
				gen_one(R_CMP_RESULT);
				gen_label_ref(label);
#else
				gen_insn(INSN_JMP_REG, OP_SIZE_NATIVE, COND_NE, 0);
				gen_one(R_SCRATCH_4);
				gen_label_ref(label);
#endif
			}

			g(gen_address(ctx, reg1, offsetof(struct data, u_.array_slice.flat_data_minus_data_array_offset), IMM_PURPOSE_LDR_OFFSET, OP_SIZE_ADDRESS));
			gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, MOV_WRITES_FLAGS(scratch_1, ARG_ADDRESS_1));
			gen_one(scratch_1);
			gen_address_offset();

			gen_label(label);
		}
		if (!(flags & OPCODE_ARRAY_INDEX_CONST))
			g(gen_scaled_array_load(ctx, scratch_1, reg2, data_array_offset, slot_r));
		else
			g(gen_memcpy_to_slot(ctx, slot_r, scratch_1, data_array_offset + (size_t)tr->size * slot_idx));
skip_slice:
		flag_set(ctx, slot_r, false);
		return true;
	} else {
		if (flag_must_be_flat(ctx, slot_r)) {
			gen_insn(INSN_JMP, 0, 0, 0);
			gen_label_ref(escape_label);
			return true;
		}

		g(gen_compare_ptr_tag(ctx, reg1, DATA_TAG_array_pointers, COND_NE, escape_label, R_SCRATCH_3, false, false));

		if (need_check_array_len) {
			if (!(flags & OPCODE_ARRAY_INDEX_CONST))
				g(gen_check_array_len(ctx, reg1, false, reg2, COND_AE, true, escape_label));
			else
				g(gen_check_array_len_const(ctx, reg1, slot_idx, escape_label));
		}

		g(gen_address(ctx, reg1, offsetof(struct data, u_.array_pointers.pointer), IMM_PURPOSE_LDR_OFFSET, OP_SIZE_ADDRESS));
		gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, MOV_WRITES_FLAGS(R_SAVED_1, ARG_ADDRESS_1));
		gen_one(R_SAVED_1);
		gen_address_offset();

		if (flags & OPCODE_ARRAY_INDEX_CONST) {
			g(gen_address(ctx, R_SAVED_1, (size_t)slot_idx << OP_SIZE_SLOT, ARCH_PREFERS_SX(OP_SIZE_SLOT) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, OP_SIZE_SLOT));
			gen_insn(ARCH_PREFERS_SX(OP_SIZE_SLOT) ? INSN_MOVSX : INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(scratch_1, ARG_ADDRESS_1));
			gen_one(scratch_1);
			gen_address_offset();

			goto scaled_load_done;
		}

		if (ARCH_HAS_2REG_M(false, false, OP_SIZE_SLOT, OP_SIZE_SLOT, 0)) {
			gen_insn(INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(scratch_1, ARG_ADDRESS_2 + OP_SIZE_SLOT));
			gen_one(scratch_1);
			gen_one(ARG_ADDRESS_2 + OP_SIZE_SLOT);
			gen_one(R_SAVED_1);
			gen_one(reg2);
			gen_eight(0);

			goto scaled_load_done;
		}

		if (ARCH_HAS_SHIFTED_ADD(OP_SIZE_SLOT)) {
			gen_insn(INSN_ALU, i_size(OP_SIZE_ADDRESS), ALU_ADD, ALU_WRITES_FLAGS(i_size(OP_SIZE_ADDRESS), ALU_ADD, false, false, 0));
			gen_one(R_SCRATCH_2);
			gen_one(ARG_SHIFTED_REGISTER);
			gen_one(ARG_SHIFT_LSL | OP_SIZE_SLOT);
			gen_one(reg2);
			gen_one(R_SAVED_1);

			gen_insn(ARCH_PREFERS_SX(OP_SIZE_SLOT) ? INSN_MOVSX : INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(scratch_1, ARG_ADDRESS_1));
			gen_one(scratch_1);
			gen_one(ARG_ADDRESS_1);
			gen_one(R_SCRATCH_2);
			gen_eight(0);

			goto scaled_load_done;
		}

		if (ARCH_HAS_2REG_M(false, false, OP_SIZE_SLOT, 0, 0)) {
			g(gen_3address_rot_imm(ctx, OP_SIZE_ADDRESS, ROT_SHL, R_SCRATCH_2, reg2, OP_SIZE_SLOT, 0));

			gen_insn(INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(scratch_1, ARG_ADDRESS_2));
			gen_one(scratch_1);
			gen_one(ARG_ADDRESS_2);
			gen_one(R_SAVED_1);
			gen_one(R_SCRATCH_2);
			gen_eight(0);

			goto scaled_load_done;
		}

		g(gen_3address_rot_imm(ctx, OP_SIZE_ADDRESS, ROT_SHL, R_SCRATCH_2, reg2, OP_SIZE_SLOT, 0));

		g(gen_3address_alu(ctx, OP_SIZE_ADDRESS, ALU_ADD, R_SCRATCH_2, R_SCRATCH_2, R_SAVED_1, 0));

		g(gen_address(ctx, R_SCRATCH_2, 0, ARCH_PREFERS_SX(OP_SIZE_SLOT) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, OP_SIZE_SLOT));
		gen_insn(ARCH_PREFERS_SX(OP_SIZE_SLOT) ? INSN_MOVSX : INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(scratch_1, ARG_ADDRESS_1));
		gen_one(scratch_1);
		gen_address_offset();
scaled_load_done:
		g(gen_frame_set_pointer_2(ctx, slot_r, scratch_1, flags, escape_label));
		return true;
	}
}

static bool attr_w gen_array_len(struct codegen_context *ctx, frame_t slot_1, frame_t slot_2, frame_t slot_r, bool fused, int32_t offs_false)
{
	const struct type *t = get_type_of_local(ctx, slot_1);
	uint32_t escape_label;
	unsigned reg, target;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	if (slot_2 != NO_FRAME_T) {
		g(gen_test_1_cached(ctx, slot_2, escape_label));
		flag_set(ctx, slot_2, false);
	}

	if (unlikely(t->tag == TYPE_TAG_flat_array)) {
		if (fused) {
			target = R_SCRATCH_1;
			g(gen_load_constant(ctx, target, type_def(t,flat_array)->n_elements));
			goto do_fused;
		} else if (slot_2 == NO_FRAME_T) {
			g(gen_frame_store_imm(ctx, OP_SIZE_INT, slot_r, 0, (unsigned)type_def(t,flat_array)->n_elements));
		} else {
			g(gen_frame_load_cmp_imm_set_cond(ctx, OP_SIZE_INT, zero_x, slot_2, type_def(t,flat_array)->n_elements, COND_L, slot_r));
		}
		flag_set(ctx, slot_r, false);
	} else {
		g(gen_frame_decompress_slot(ctx, slot_1, R_SCRATCH_1, &reg, escape_label));

		if (offsetof(struct data, u_.array_flat.n_used_entries) != offsetof(struct data, u_.array_slice.n_entries) ||
		    offsetof(struct data, u_.array_flat.n_used_entries) != offsetof(struct data, u_.array_pointers.n_used_entries)) {
			not_reached();
			return false;
		}
		if (DATA_TAG_array_flat != DATA_TAG_array_slice - 1 ||
		    DATA_TAG_array_slice != DATA_TAG_array_pointers - 1 ||
		    DATA_TAG_array_same < DATA_TAG_array_flat ||
		    DATA_TAG_array_btree < DATA_TAG_array_flat ||
		    DATA_TAG_array_incomplete < DATA_TAG_array_flat) {
			not_reached();
			return false;
		}

		g(gen_compare_ptr_tag(ctx, reg, DATA_TAG_array_pointers, COND_A, escape_label, R_SCRATCH_2, false, false));

		if (slot_2 == NO_FRAME_T) {
			target = gen_frame_target(ctx, slot_r, NO_FRAME_T, NO_FRAME_T, R_SCRATCH_1);
		} else {
			target = R_SCRATCH_1;
		}

#if defined(ARCH_M68K) || defined(ARCH_S390) || defined(ARCH_X86)
		if (fused && slot_is_register(ctx, slot_2)) {
			g(gen_address(ctx, reg, offsetof(struct data, u_.array_flat.n_used_entries), ARCH_PREFERS_SX(OP_SIZE_INT) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, OP_SIZE_INT));
			gen_insn(INSN_CMP, OP_SIZE_INT, 0, 1 + COND_IS_LOGICAL(COND_GE));
			gen_one(ctx->registers[slot_2]);
			gen_address_offset();

			g(gen_jump(ctx, offs_false, i_size_cmp(OP_SIZE_INT), COND_GE, -1U, -1U, 0));
			return true;
		}
#endif
		g(gen_address(ctx, reg, offsetof(struct data, u_.array_flat.n_used_entries), ARCH_PREFERS_SX(OP_SIZE_INT) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, OP_SIZE_INT));
		gen_insn(ARCH_PREFERS_SX(OP_SIZE_INT) ? INSN_MOVSX : INSN_MOV, OP_SIZE_INT, 0, MOV_WRITES_FLAGS(target, ARG_ADDRESS_1));
		gen_one(target);
		gen_address_offset();

		if (fused)
do_fused:	{
			enum extend ex = OP_SIZE_INT == i_size_cmp(OP_SIZE_INT) + (unsigned)zero ? garbage : sign_x;
			unsigned reg2;
			unsigned attr_unused final_cond;
			if (ARCH_HAS_JMP_2REGS(COND_LE)) {
				g(gen_frame_get(ctx, OP_SIZE_INT, ex, slot_2, R_SCRATCH_2, &reg2));
				g(gen_jump(ctx, offs_false, i_size_cmp(OP_SIZE_INT), COND_LE, target, reg2, 0));
				return true;
			}
#if ARCH_HAS_FLAGS
			g(gen_frame_load_cmp(ctx, OP_SIZE_INT, COND_IS_LOGICAL(COND_LE), ex, false, slot_2, 0, false, target));
			g(gen_jump(ctx, offs_false, i_size_cmp(OP_SIZE_INT), COND_LE, -1U, -1U, 0));
#else
			final_cond = COND_E;
			g(gen_frame_get(ctx, OP_SIZE_INT, ex, slot_2, R_SCRATCH_2, &reg2));
			g(gen_cmp_dest_reg(ctx, i_size_cmp(OP_SIZE_INT), target, reg2, R_CMP_RESULT, 0, COND_G, &final_cond));
			g(gen_jump(ctx, offs_false, OP_SIZE_NATIVE, final_cond, R_CMP_RESULT, -1U, 0));
#endif
		} else if (slot_2 == NO_FRAME_T) {
			g(gen_frame_store(ctx, OP_SIZE_INT, slot_r, 0, target));
		} else {
			g(gen_frame_load_cmp_set_cond(ctx, OP_SIZE_INT, zero_x, slot_2, R_SCRATCH_1, COND_G, slot_r));
		}
		flag_set(ctx, slot_r, false);
	}
	return true;
}

static bool attr_w gen_array_sub(struct codegen_context *ctx, frame_t slot_array, frame_t slot_from, frame_t slot_to, frame_t slot_r, frame_t flags)
{
	const struct type *t = get_type_of_local(ctx, slot_array);
	uint32_t escape_label, upcall_label;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	upcall_label = alloc_label(ctx, 0);
	if (unlikely(!upcall_label))
		return false;

	if (unlikely(TYPE_IS_FLAT(t))) {
		g(gen_test_1_jz_cached(ctx, slot_array, escape_label));
	}

	g(gen_test_2_cached(ctx, slot_from, slot_to, escape_label));

	if (slot_is_register(ctx, slot_array))
		g(spill(ctx, slot_array));
	if (slot_is_register(ctx, slot_from))
		g(spill(ctx, slot_from));
	if (slot_is_register(ctx, slot_to))
		g(spill(ctx, slot_to));

	g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_array_sub), 4, true));

	g(gen_load_raw(ctx, OP_SIZE_SLOT, garbage, R_FRAME, slot_array, 0, false, R_ARG0));
	g(gen_upcall_argument(ctx, 0));

	g(gen_load_raw(ctx, OP_SIZE_INT, garbage, R_FRAME, slot_from, 0, false, R_ARG1));
	g(gen_upcall_argument(ctx, 1));

	g(gen_load_raw(ctx, OP_SIZE_INT, garbage, R_FRAME, slot_to, 0, false, R_ARG2));
	g(gen_upcall_argument(ctx, 2));

	g(gen_load_constant(ctx, R_ARG3, (flags & OPCODE_FLAG_FREE_ARGUMENT) != 0));
	g(gen_upcall_argument(ctx, 3));

	if ((flags & OPCODE_FLAG_FREE_ARGUMENT) != 0) {
		g(gen_test_1_cached(ctx, slot_array, upcall_label));
		g(gen_load_constant(ctx, R_ARG3, 0));
		g(gen_upcall_argument(ctx, 3));
	}

	gen_label(upcall_label);
	g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_array_sub), 4, true));

	g(gen_jmp_on_zero(ctx, OP_SIZE_SLOT, R_RET0, COND_E, escape_label));

	if (slot_array != slot_r) {
		if (flags & OPCODE_FLAG_FREE_ARGUMENT) {
			g(gen_set_1(ctx, R_FRAME, slot_array, 0, false));
			g(gen_frame_clear(ctx, OP_SIZE_SLOT, slot_array));
			flag_set(ctx, slot_array, false);
		}
	}

	g(gen_frame_set_pointer(ctx, slot_r, R_RET0, false, false));

	return true;
}

static bool attr_w gen_array_skip(struct codegen_context *ctx, frame_t slot_array, frame_t slot_from, frame_t slot_r, frame_t flags)
{
	const struct type *t = get_type_of_local(ctx, slot_array);
	uint32_t escape_label, upcall_label;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	upcall_label = alloc_label(ctx, 0);
	if (unlikely(!upcall_label))
		return false;

	if (unlikely(TYPE_IS_FLAT(t))) {
		g(gen_test_1_jz_cached(ctx, slot_array, escape_label));
	}

	g(gen_test_1_cached(ctx, slot_from, escape_label));

	if (slot_is_register(ctx, slot_array))
		g(spill(ctx, slot_array));
	if (slot_is_register(ctx, slot_from))
		g(spill(ctx, slot_from));

	g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_array_skip), 3, true));

	g(gen_load_raw(ctx, OP_SIZE_SLOT, garbage, R_FRAME, slot_array, 0, false, R_ARG0));
	g(gen_upcall_argument(ctx, 0));

	g(gen_load_raw(ctx, OP_SIZE_INT, garbage, R_FRAME, slot_from, 0, false, R_ARG1));
	g(gen_upcall_argument(ctx, 1));

	g(gen_load_constant(ctx, R_ARG2, (flags & OPCODE_FLAG_FREE_ARGUMENT) != 0));
	g(gen_upcall_argument(ctx, 2));

	if ((flags & OPCODE_FLAG_FREE_ARGUMENT) != 0) {
		g(gen_test_1_cached(ctx, slot_array, upcall_label));
		g(gen_load_constant(ctx, R_ARG2, 0));
		g(gen_upcall_argument(ctx, 2));
	}

	gen_label(upcall_label);
	g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_array_skip), 3, true));

	g(gen_jmp_on_zero(ctx, OP_SIZE_SLOT, R_RET0, COND_E, escape_label));

	if (slot_array != slot_r) {
		if (flags & OPCODE_FLAG_FREE_ARGUMENT) {
			g(gen_set_1(ctx, R_FRAME, slot_array, 0, false));
			g(gen_frame_clear(ctx, OP_SIZE_SLOT, slot_array));
			flag_set(ctx, slot_array, false);
		}
	}

	g(gen_frame_set_pointer(ctx, slot_r, R_RET0, false, false));

	return true;
}

static bool attr_w gen_array_append(struct codegen_context *ctx, frame_t slot_1, frame_t slot_2, frame_t slot_r, frame_t flags)
{
	uint32_t escape_label;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	if (unlikely(TYPE_IS_FLAT(get_type_of_local(ctx, slot_1))))
		g(gen_test_1_jz_cached(ctx, slot_1, escape_label));
	if (unlikely(TYPE_IS_FLAT(get_type_of_local(ctx, slot_2))))
		g(gen_test_1_jz_cached(ctx, slot_2, escape_label));

	g(gen_frame_load(ctx, OP_SIZE_SLOT, zero_x, slot_1, 0, false, R_SCRATCH_1));
	g(gen_frame_load(ctx, OP_SIZE_SLOT, zero_x, slot_2, 0, false, R_SCRATCH_2));
	g(gen_ptr_is_thunk(ctx, R_SCRATCH_1, slot_1, escape_label));
	g(gen_ptr_is_thunk(ctx, R_SCRATCH_2, slot_2, escape_label));

	g(gen_compare_da_tag(ctx, R_SCRATCH_1, DATA_TAG_array_incomplete, COND_E, escape_label, R_SCRATCH_1));
	g(gen_compare_da_tag(ctx, R_SCRATCH_2, DATA_TAG_array_incomplete, COND_E, escape_label, R_SCRATCH_2));

	g(gen_frame_get_pointer(ctx, slot_2, (flags & OPCODE_FLAG_FREE_ARGUMENT_2) != 0, R_SAVED_1));
	g(gen_frame_get_pointer(ctx, slot_1, (flags & OPCODE_FLAG_FREE_ARGUMENT) != 0, R_SCRATCH_1));
	g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_array_join), 2, true));
	g(gen_mov(ctx, i_size(OP_SIZE_SLOT), R_ARG0, R_SCRATCH_1));
	g(gen_upcall_argument(ctx, 0));
	g(gen_mov(ctx, i_size(OP_SIZE_SLOT), R_ARG1, R_SAVED_1));
	g(gen_upcall_argument(ctx, 1));
	g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_array_join), 2, true));
	g(gen_frame_set_pointer(ctx, slot_r, R_RET0, false, false));
	return true;
}

static bool attr_w gen_array_append_one_flat(struct codegen_context *ctx, frame_t slot_1, frame_t slot_2, frame_t slot_r, frame_t flags)
{
	uint32_t escape_label;
	unsigned reg;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	if (unlikely(!(flags & OPCODE_FLAG_FREE_ARGUMENT))) {
		gen_insn(INSN_JMP, 0, 0, 0);
		gen_label_ref(escape_label);
		return true;
	}

	g(gen_test_1_jz_cached(ctx, slot_1, escape_label));
	g(gen_test_1_cached(ctx, slot_2, escape_label));
	flag_set(ctx, slot_2, false);

	g(gen_frame_decompress_slot(ctx, slot_1, R_SAVED_1, &reg, escape_label));

	g(gen_compare_tag_and_refcount(ctx, reg, DATA_TAG_array_flat, escape_label, R_SCRATCH_1));

	g(gen_address(ctx, reg, offsetof(struct data, u_.array_flat.n_used_entries), ARCH_PREFERS_SX(OP_SIZE_INT) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, OP_SIZE_INT));
	gen_insn(ARCH_PREFERS_SX(OP_SIZE_INT) ? INSN_MOVSX : INSN_MOV, OP_SIZE_INT, 0, MOV_WRITES_FLAGS(R_SCRATCH_2, ARG_ADDRESS_1));
	gen_one(R_SCRATCH_2);
	gen_address_offset();

	g(gen_check_array_len(ctx, reg, true, R_SCRATCH_2, COND_E, false, escape_label));

	g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_INT), ALU_ADD, R_SCRATCH_1, R_SCRATCH_2, 1, 0));

	g(gen_address(ctx, reg, offsetof(struct data, u_.array_flat.n_used_entries), IMM_PURPOSE_STR_OFFSET, OP_SIZE_INT));
	gen_insn(INSN_MOV, OP_SIZE_INT, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, R_SCRATCH_1));
	gen_address_offset();
	gen_one(R_SCRATCH_1);

	g(gen_scaled_array_store(ctx, reg, R_SCRATCH_2, data_array_offset, slot_2));

	if (slot_1 != slot_r) {
#if !defined(POINTER_COMPRESSION)
		g(gen_frame_set_pointer(ctx, slot_r, reg, false, true));
#else
		unsigned target = gen_frame_target(ctx, slot_r, NO_FRAME_T, NO_FRAME_T, R_SAVED_1);
		g(gen_compress_pointer(ctx, target, reg));
		g(gen_frame_set_pointer(ctx, slot_r, target, false, true));
#endif
		g(gen_frame_clear(ctx, OP_SIZE_SLOT, slot_1));
		g(gen_set_1(ctx, R_FRAME, slot_1, 0, false));
		flag_set(ctx, slot_1, false);
	}

	return true;
}

static bool attr_w gen_array_append_one(struct codegen_context *ctx, frame_t slot_1, frame_t slot_2, frame_t slot_r, frame_t flags)
{
	uint32_t escape_label;
	unsigned reg;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	if (unlikely(!(flags & OPCODE_FLAG_FREE_ARGUMENT))) {
		gen_insn(INSN_JMP, 0, 0, 0);
		gen_label_ref(escape_label);
		return true;
	}

	g(gen_test_1_jz_cached(ctx, slot_1, escape_label));

	g(gen_frame_decompress_slot(ctx, slot_1, R_SAVED_1, &reg, escape_label));

	g(gen_compare_tag_and_refcount(ctx, reg, DATA_TAG_array_pointers, escape_label, R_SCRATCH_1));

	g(gen_address(ctx, reg, offsetof(struct data, u_.array_pointers.n_used_entries), ARCH_PREFERS_SX(OP_SIZE_INT) ? IMM_PURPOSE_LDR_SX_OFFSET : IMM_PURPOSE_LDR_OFFSET, OP_SIZE_INT));
	gen_insn(ARCH_PREFERS_SX(OP_SIZE_INT) ? INSN_MOVSX : INSN_MOV, OP_SIZE_INT, 0, MOV_WRITES_FLAGS(R_SAVED_2, ARG_ADDRESS_1));
	gen_one(R_SAVED_2);
	gen_address_offset();

	g(gen_check_array_len(ctx, reg, true, R_SAVED_2, COND_E, false, escape_label));

	g(gen_frame_get_pointer(ctx, slot_2, (flags & OPCODE_FLAG_FREE_ARGUMENT_2) != 0, R_SCRATCH_2));

	g(gen_3address_alu_imm(ctx, i_size(OP_SIZE_INT), ALU_ADD, R_SCRATCH_1, R_SAVED_2, 1, 0));

	g(gen_address(ctx, reg, offsetof(struct data, u_.array_pointers.n_used_entries), IMM_PURPOSE_STR_OFFSET, OP_SIZE_INT));
	gen_insn(INSN_MOV, OP_SIZE_INT, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, R_SCRATCH_1));
	gen_address_offset();
	gen_one(R_SCRATCH_1);

	g(gen_address(ctx, reg, offsetof(struct data, u_.array_pointers.pointer), IMM_PURPOSE_LDR_OFFSET, OP_SIZE_ADDRESS));
	gen_insn(INSN_MOV, OP_SIZE_ADDRESS, 0, MOV_WRITES_FLAGS(R_SCRATCH_3, ARG_ADDRESS_1));
	gen_one(R_SCRATCH_3);
	gen_address_offset();

	g(gen_scaled_array_address(ctx, slot_size, R_SAVED_2, R_SCRATCH_3, R_SAVED_2, 0));

	g(gen_address(ctx, R_SAVED_2, 0, IMM_PURPOSE_STR_OFFSET, OP_SIZE_SLOT));
	gen_insn(INSN_MOV, OP_SIZE_SLOT, 0, MOV_WRITES_FLAGS(ARG_ADDRESS_1, R_SCRATCH_2));
	gen_address_offset();
	gen_one(R_SCRATCH_2);

	if (slot_1 != slot_r) {
#if !defined(POINTER_COMPRESSION)
		g(gen_frame_set_pointer(ctx, slot_r, reg, false, true));
#else
		unsigned target = gen_frame_target(ctx, slot_r, NO_FRAME_T, NO_FRAME_T, R_SAVED_1);
		g(gen_compress_pointer(ctx, target, reg));
		g(gen_frame_set_pointer(ctx, slot_r, target, false, true));
#endif
		g(gen_frame_clear(ctx, OP_SIZE_SLOT, slot_1));
		g(gen_set_1(ctx, R_FRAME, slot_1, 0, false));
		flag_set(ctx, slot_1, false);
	}

	return true;
}

static bool attr_w gen_array_is_finite(struct codegen_context *ctx, frame_t slot_1, frame_t slot_r)
{
	uint32_t escape_label;
	unsigned reg;

	escape_label = alloc_escape_label(ctx);
	if (unlikely(!escape_label))
		return false;

	g(gen_frame_decompress_slot(ctx, slot_1, R_SCRATCH_1, &reg, escape_label));

	g(gen_compare_ptr_tag(ctx, reg, DATA_TAG_array_incomplete, COND_E, escape_label, R_SCRATCH_2, false, false));

	flag_set(ctx, slot_r, false);
	g(gen_frame_store_imm(ctx, log_2(sizeof(ajla_flat_option_t)), slot_r, 0, 1));

	return true;

}

LIBC_CALLBACK static int compare_frame_t(const void *p1, const void *p2)
{
	frame_t f1 = *cast_ptr(const frame_t *, p1);
	frame_t f2 = *cast_ptr(const frame_t *, p2);
	if (f1 < f2)
		return -1;
	if (f1 > f2)
		return 1;
	return 0;
}

static bool attr_w gen_io(struct codegen_context *ctx, frame_t code, frame_t slot_1, frame_t slot_2, frame_t slot_3)
{
	uint32_t reload_label, escape_label;
	frame_t n_unspill, n_test_duplicate;
	frame_t i, j;
	size_t idx;

	reload_label = alloc_reload_label(ctx);
	if (unlikely(!reload_label))
		return false;

	g(gen_spill_all(ctx));
	g(gen_spill_x87(ctx));

	if (ctx->var_aux_2) {
		mem_free(ctx->var_aux_2);
		ctx->var_aux_2 = NULL;
	}
	ctx->var_aux_2 = mem_alloc_array_mayfail(mem_alloc_mayfail, frame_t *, 0, 0, slot_1, sizeof(frame_t), &ctx->err);
	if (unlikely(!ctx->var_aux_2))
		return false;

	n_unspill = 0;
	for (i = 0; i < slot_1; i++) {
		frame_t v = get_uint32(ctx);
		ctx->var_aux_2[i] = v;
		if (!slot_is_register(ctx, v))
			continue;
		for (j = 0; j < n_unspill; j++)
			if (ctx->var_aux[j] == v)
				goto duplicate;
		ctx->var_aux[n_unspill++] = v;
duplicate:;
	}
	n_test_duplicate = n_unspill;
	for (idx = 0; idx < ctx->need_spill_l; idx++) {
		frame_t v = ctx->need_spill[idx];
		for (j = 0; j < n_test_duplicate; j++)
			if (ctx->var_aux[j] == v)
				goto duplicate2;
		ctx->var_aux[n_unspill++] = v;
duplicate2:;
	}
	qsort(ctx->var_aux, n_unspill, sizeof(frame_t), QSORT_TYPE compare_frame_t);

	for (i = 0; i < slot_2 + slot_3; i++)
		get_uint32(ctx);

	/*gen_insn(INSN_JMP, 0, 0, 0); gen_label_ref(alloc_escape_label(ctx));*/

	g(gen_upcall_start(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_ipret_io), 3, false));
	g(gen_mov(ctx, i_size(OP_SIZE_ADDRESS), R_ARG0, R_FRAME));
	g(gen_upcall_argument(ctx, 0));

	g(gen_load_constant(ctx, R_ARG1, ctx->instr_start - da(ctx->fn,function)->code));
	g(gen_upcall_argument(ctx, 1));

	g(gen_load_constant(ctx, R_ARG2, ((uint32_t)code << 24) | ((uint32_t)slot_1 << 16) | ((uint32_t)slot_2 << 8) | slot_3));
	g(gen_upcall_argument(ctx, 2));
	/*debug("arg2: %08x", ((uint32_t)code << 24) | ((uint32_t)slot_1 << 16) | ((uint32_t)slot_2 << 8) | slot_3);*/

	g(gen_upcall(ctx, offsetof(struct cg_upcall_vector_s, cg_upcall_ipret_io), 3, false));
	g(gen_sanitize_returned_pointer(ctx, R_RET0));

	g(gen_cmp_test_imm_jmp(ctx, INSN_CMP, OP_SIZE_ADDRESS, R_RET0, ptr_to_num(POINTER_FOLLOW_THUNK_GO), COND_NE, reload_label, -1, false));

	g(gen_unspill_multiple(ctx, ctx->var_aux, n_unspill));
	g(gen_unspill_x87(ctx));

	for (i = 0; i < slot_1; i++)
		flag_set_unknown(ctx, ctx->var_aux_2[i]);

	escape_label = alloc_escape_label_for_ip(ctx, ctx->current_position, CG_EXIT_FLAG_NONFLAT);
	if (unlikely(!escape_label))
		return false;

	g(gen_test_variable_tags(ctx, ctx->var_aux_2, slot_1, escape_label));
	g(gen_test_variable_content(ctx, ctx->var_aux_2, slot_1, false, escape_label));

	return true;
}
