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

#define  ARM_ALWAYS			0xe0000000U
#define  ARM_WRITE_FLAGS		0x00100000U

#define  ARM_LDR_STR_LD			0x00100000U
#define  ARM_LDR_STR_W			0x00200000U
#define  ARM_LDR_STR_U			0x00800000U
#define  ARM_LDR_STR_P			0x01000000U
#define ARM_STRH_REG		0x000000b0U
#define ARM_LDRD_REG		0x000000d0U
#define ARM_STRD_REG		0x000000f0U
#define ARM_LDRSB_REG		0x001000d0U
#define ARM_LDRSH_REG		0x001000f0U
#define ARM_STRH_IMM		0x004000b0U
#define ARM_LDRD_IMM		0x004000d0U
#define ARM_STRD_IMM		0x004000f0U
#define ARM_LDRSB_IMM		0x005000d0U
#define ARM_LDRSH_IMM		0x005000f0U
#define ARM_STR_IMM		0x04000000U
#define ARM_STRB_IMM		0x04400000U
#define ARM_STR_REG		0x06000000U
#define ARM_STRB_REG		0x06400000U

#define  ARM_ALU_IMM			0x02000000U
#define  ARM_ALU_REG_SHIFTED		0x00000010U
#define  ARM_ROT_LSL			0
#define  ARM_ROT_LSR			1
#define  ARM_ROT_ASR			2
#define  ARM_ROT_ROR			3
#define ARM_AND			0x00000000U
#define ARM_EOR			0x00200000U
#define ARM_SUB			0x00400000U
#define ARM_RSB			0x00600000U
#define ARM_ADD			0x00800000U
#define ARM_ADC			0x00a00000U
#define ARM_SBC			0x00c00000U
#define ARM_RSC			0x00e00000U
#define ARM_TST			0x01100000U
#define ARM_TEQ			0x01300000U
#define ARM_CMP			0x01500000U
#define ARM_CMN			0x01700000U
#define ARM_ORR			0x01800000U
#define ARM_MOV			0x01a00000U
#define ARM_NOP			0x01a00000U
#define ARM_BIC			0x01c00000U
#define ARM_MVN			0x01e00000U

#define ARM_MUL			0x00000090U
#define ARM_MLA			0x00200090U
#define ARM_MLS			0x00600090U
#define ARM_UMULL		0x00800090U
#define ARM_SMULL		0x00c00090U
#define ARM_BX			0x012fff10U
#define ARM_BLX_REG		0x012fff30U
#define ARM_CLZ			0x016f0f10U
#define ARM_MOV_IMM16		0x03000000U
#define ARM_MOVT		0x03400000U
#define ARM_SXTB		0x06af0070U
#define ARM_SXTH		0x06bf0070U
#define ARM_REV			0x06bf0f30U
#define ARM_REV16		0x06bf0fb0U
#define ARM_UXTB		0x06ef0070U
#define ARM_UXTH		0x06ff0070U
#define ARM_RBIT		0x06ff0f30U
#define ARM_SDIV		0x0710f010U
#define ARM_UDIV		0x0730f010U
#define ARM_POP			0x08bd0000U
#define ARM_PUSH		0x092d0000U
#define ARM_B			0x0a000000U
#define ARM_BL			0x0b000000U

#define  ARM_V_D			0x00000100U
#define ARM_VSTM		0x0c000a00U
#define ARM_VLDM		0x0c100a00U
#define ARM_VPOP		0x0cbd0a00U
#define ARM_VSTR		0x0d000a00U
#define ARM_VLDR		0x0d100a00U
#define ARM_VPUSH		0x0d2d0a00U
#define ARM_VMOV_S32_R		0x0e000a10U
#define ARM_VMOV_R_S32		0x0e100a10U
#define ARM_VMUL		0x0e200a00U
#define ARM_VADD		0x0e300a00U
#define ARM_VSUB		0x0e300a40U
#define ARM_VDIV		0x0e800a00U
#define ARM_VFNMS		0x0e900a00U
#define ARM_VFNMA		0x0e900a40U
#define ARM_VFMA		0x0ea00a00U
#define ARM_VFMS		0x0ea00a40U
#define ARM_VMOV_IMM		0x0eb00a00U
#define ARM_VMOV		0x0eb00a40U
#define ARM_VNEG		0x0eb10a40U
#define ARM_VSQRT		0x0eb10ac0U
#define ARM_VCVT_F32_F16	0x0eb20a40U
#define ARM_VCVT_F16_F32	0x0eb30a40U
#define ARM_VCMP		0x0eb40a40U
#define ARM_VCVT_F64_F32	0x0eb70ac0U
#define ARM_VCVT_F32_F64	0x0eb70bc0U
#define ARM_VCVT_F_S32		0x0eb80ac0U
#define ARM_VCVT_S32_F		0x0ebd0ac0U
#define ARM_VMRS_NZCV_FPSCR	0x0ef1fa10U

#define  ARM_V_BYTE			0x00000000U
#define  ARM_V_HALF			0x00000400U
#define ARM_VST1		0xf480000fU
#define ARM_VLD1		0xf4a0000fU
#define  ARM_VCNT_8_Q			0x00000040U
#define ARM_VCNT_8		0xf3b00500U
#define ARM_VPADDL_U8		0xf3b00280U
#define ARM_VPADDL_U16		0xf3b40280U
#define ARM_VPADDL_U32		0xf3b80280U


#define  T1_LDR_STR_LD			0x0800U

#define T1_MOV_REG		0x0000U
#define T1_ROT_IMM		0x0000U
#define T1_ADD_REG		0x1800U
#define T1_SUB_REG		0x1a00U
#define T1_ADD_IMM3		0x1c00U
#define T1_SUB_IMM3		0x1e00U
#define T1_MOV_IMM		0x2000U
#define T1_ADD_IMM8		0x3000U
#define T1_AND_REG		0x4000U
#define T1_EOR_REG		0x4040U
#define T1_ROT_LSL		0x4080U
#define T1_ROT_LSR		0x40c0U
#define T1_ROT_ASR		0x4100U
#define T1_ROT_ROR		0x41c0U
#define T1_TST_REG		0x4200U
#define T1_CMP_REG		0x4280U
#define T1_ORR_REG		0x4300U
#define T1_MUL_REG		0x4340U
#define T1_BIC_REG		0x4380U
#define T1_ADD_REG16		0x4400U
#define T1_CMP_REG16		0x4500U
#define T1_NOP			0x4600U
#define T1_MOV_REG16		0x4600U
#define T1_BLX			0x4780U
#define T1_LDR_STR_REG		0x5000U
#define T1_LDRH_STRH_REG	0x5200U
#define T1_LDRB_STRB_REG	0x5400U
#define T1_LDRSB_REG		0x5600U
#define T1_LDRSH_REG		0x5e00U
#define T1_LDR_STR_IMM		0x6000U
#define T1_LDRB_STRB_IMM	0x7000U
#define T1_LDRH_STRH_IMM	0x8000U
#define T1_LDR_STR_SP		0x9000U
#define T1_ADD_SP_IMM7		0xb000U
#define T1_SUB_SP_IMM7		0xb080U
#define T1_SXTH			0xb200U
#define T1_SXTB			0xb240U
#define T1_UXTH			0xb280U
#define T1_UXTB			0xb2c0U
#define T1_IT			0xbf00U
#define T1_BCC			0xd000U
#define T1_B			0xe000U

#define  T2_LDR_STR_LD			0x00100000U
#define  T2_LDR_STR_W			0x00000100U
#define  T2_LDR_STR_U			0x00000200U
#define  T2_LDR_STR_P			0x00000400U

#define  T2_ALU_AND		0x00000000U
#define  T2_ALU_TST		0x00100f00U
#define  T2_ALU_BIC		0x00200000U
#define  T2_ALU_ORR		0x00400000U
#define  T2_ALU_MVN		0x006f0000U
#define  T2_ALU_EOR		0x00800000U
#define  T2_ALU_ADD		0x01000000U
#define  T2_ALU_CMN		0x01100f00U
#define  T2_ALU_ADC		0x01400000U
#define  T2_ALU_SBC		0x01600000U
#define  T2_ALU_SUB		0x01a00000U
#define  T2_ALU_CMP		0x01b00f00U
#define  T2_ALU_RSB		0x01c00000U

#define T2_STRD_IMM		0xe8400000U
#define T2_LDRD_IMM		0xe8500000U
#define T2_POP			0xe8bd0000U
#define T2_PUSH			0xe92d0000U
#define T2_ALU_REG		0xea000000U
#define T2_MOV_REG		0xea4f0000U
#define T2_VSTM			0xec000a00U
#define T2_VLDM			0xec100a00U
#define T2_VPOP			0xecbd0a00U
#define T2_VSTR			0xed000a00U
#define T2_VLDR			0xed100a00U
#define T2_VPUSH		0xed2d0a00U
#define T2_VMOV_S32_R		0xee000a10U
#define T2_VMOV_R_S32		0xee100a10U
#define T2_VMUL			0xee200a00U
#define T2_VADD			0xee300a00U
#define T2_VSUB			0xee300a40U
#define T2_VDIV			0xee800a00U
#define T2_VFNMS		0xee900a00U
#define T2_VFNMA		0xee900a40U
#define T2_VFMA			0xeea00a00U
#define T2_VFMS			0xeea00a40U
#define T2_VMOV_IMM		0xeeb00a00U
#define T2_VMOV			0xeeb00a40U
#define T2_VNEG			0xeeb10a40U
#define T2_VSQRT		0xeeb10ac0U
#define T2_VCVT_F32_F16		0xeeb20a40U
#define T2_VCVT_F16_F32		0xeeb30a40U
#define T2_VCMP			0xeeb40a40U
#define T2_VCVT_F64_F32		0xeeb70ac0U
#define T2_VCVT_F32_F64		0xeeb70bc0U
#define T2_VCVT_F_S32		0xeeb80ac0U
#define T2_VCVT_S32_F		0xeebd0ac0U
#define T2_VMRS_NZCV_FPSCR	0xeef1fa10U
#define T2_ALU_IMM		0xf0000000U
#define T2_BCC			0xf0008000U
#define T2_B			0xf0009000U
#define T2_BL			0xf000d000U
#define T2_MOV_IMM		0xf04f0000U
#define T2_MVN_IMM		0xf06f0000U
#define T2_ADD_IMM12		0xf2000000U
#define T2_MOV_IMM16		0xf2400000U
#define T2_SUB_IMM12		0xf2a00000U
#define T2_MOVT			0xf2c00000U
#define T2_LDRB_STRB_REG	0xf8000000U
#define T2_LDRB_STRB_IMM8	0xf8000800U
#define T2_LDRH_STRH_REG	0xf8200000U
#define T2_LDRH_STRH_IMM8	0xf8200800U
#define T2_LDR_STR_REG		0xf8400000U
#define T2_LDR_STR_IMM8		0xf8400800U
#define T2_LDRB_STRB_IMM12	0xf8800000U
#define T2_LDRH_STRH_IMM12	0xf8a00000U
#define T2_LDR_STR_IMM12	0xf8c00000U
#define T2_LDRSB_REG		0xf9100000U
#define T2_LDRSB_IMM8		0xf9100800U
#define T2_LDRSH_REG		0xf9300000U
#define T2_LDRSH_IMM8		0xf9300800U
#define T2_VST1			0xf980000fU
#define T2_LDRSB_IMM12		0xf9900000U
#define T2_VLD1			0xf9a0000fU
#define T2_LDRSH_IMM12		0xf9b00000U
#define T2_ROT_REG		0xfa00f000U
#define T2_SXTH			0xfa0ff080U
#define T2_UXTH			0xfa1ff080U
#define T2_SXTB			0xfa4ff080U
#define T2_UXTB			0xfa5ff080U
#define T2_REV			0xfa90f080U
#define T2_REV16		0xfa90f090U
#define T2_RBIT			0xfa90f0a0U
#define T2_CLZ			0xfab0f080U
#define T2_MLA			0xfb000000U
#define T2_MLS			0xfb000010U
#define T2_MUL			0xfb00f000U
#define T2_SMULL		0xfb800000U
#define T2_SDIV			0xfb90f0f0U
#define T2_UMULL		0xfba00000U
#define T2_UDIV			0xfbb0f0f0U
#define T2_VCNT_8		0xffb00500U
#define T2_VPADDL_U8		0xffb00280U
#define T2_VPADDL_U16		0xffb40280U
#define T2_VPADDL_U32		0xffb80280U


#define cgen_arm(mc)		do { ajla_assert_lo(!ARM_T2, (file_line, "cgen_arm called in thumb mode")); cgen_four(mc); } while (0)
#define cgen_t1(mc)		do { ajla_assert_lo(ARM_T2, (file_line, "cgen_t1 called in arm mode")); cgen_two(mc); } while (0)
#define cgen_t2(mc)		do { ajla_assert_lo(ARM_T2, (file_line, "cgen_t2 called in arm mode")); cgen_two((mc) >> 16); cgen_two((mc) & 0xffffU); } while (0)


static const uint32_t alu_codes[7] = {
	ARM_ADD,
	ARM_ORR,
	ARM_ADC,
	ARM_SBC,
	ARM_AND,
	ARM_SUB,
	ARM_EOR,
};

static const uint32_t alu_t2_codes[7] = {
	T2_ALU_ADD,
	T2_ALU_ORR,
	T2_ALU_ADC,
	T2_ALU_SBC,
	T2_ALU_AND,
	T2_ALU_SUB,
	T2_ALU_EOR,
};

static const int8_t jmp_cond[48] = {
	0x6, 0x7, 0x3, 0x2, 0x0, 0x1, 0x9, 0x8,
	0x4, 0x5,  -1,  -1, 0xb, 0xa, 0xd, 0xc,
	 -1,  -1,  -1,  -1,  -1,  -1,  -1,  -1,
	 -1,  -1,  -1,  -1,  -1,  -1,  -1,  -1,
	 -1,  -1, 0x3, 0x2, 0x0, 0x1, 0x9, 0x8,
	 -1,  -1, 0x6, 0x7,  -1,  -1,  -1,  -1,
};

static const int8_t rot_codes[8] = {
	-1,
	ARM_ROT_ROR,
	-1,
	-1,
	ARM_ROT_LSL,
	ARM_ROT_LSR,
	-1,
	ARM_ROT_ASR,
};

static uint32_t encode_t2_imm(uint16_t imm)
{
	uint32_t mc = imm & 0xff;
	mc |= (imm & 0xf700) << 4;
	mc |= (imm & 0x800) << 15;
	return mc;
}

static bool attr_w cgen_t2_it(struct codegen_context *ctx, uint32_t cond)
{
	if (ARM_T2 && unlikely(cond != ARM_ALWAYS)) {
		uint16_t mc = T1_IT | (cond >> 24) | 0x0008;
		cgen_t1(mc);
	}
	return true;
}

static bool attr_w cgen_arm_push_pop(struct codegen_context *ctx, bool pop)
{
	bool need_bx = false;
	uint32_t mc;
	if (!ARM_T2) {
		mc = ARM_ALWAYS;
		mc |= pop ? ARM_POP : ARM_PUSH;
	} else {
		mc = pop ? T2_POP : T2_PUSH;
	}
#if defined(ARM_THUMB)
	if (pop && !ARM_T2) {
		if (unlikely(!cpu_test_feature(CPU_FEATURE_armv5)))
			need_bx = true;
	}
#endif
	mc |= 1U << R_2;
	mc |= 1U << R_4;
	mc |= 1U << R_5;
	mc |= 1U << R_6;
	mc |= 1U << R_7;
	mc |= 1U << R_8;
	mc |= 1U << R_9;
	mc |= 1U << R_10;
	mc |= 1U << R_FP;
	mc |= 1U << (pop && !need_bx ? R_PCN : R_LR);
	if (!ARM_T2) {
		cgen_arm(mc);
		if (need_bx) {
			mc = ARM_ALWAYS | ARM_BX;
			mc |= R_LR;
			cgen_arm(mc);
		}
	} else {
		cgen_t2(mc);
	}
	return true;
}

static bool attr_w cgen_arm_vpush_vpop(struct codegen_context *ctx, bool pop)
{
	uint32_t mc;
	if (!ARM_T2) {
		mc = ARM_ALWAYS;
		mc |= pop ? ARM_VPOP : ARM_VPUSH;
	} else {
		mc = pop ? T2_VPOP : T2_VPUSH;
	}
	mc |= ARM_V_D;
	mc |= (uint32_t)8 << 12;
	mc |= (uint32_t)16;
	if (!ARM_T2)
		cgen_arm(mc);
	else
		cgen_t2(mc);
	return true;
}

static bool attr_w cgen_call_indirect(struct codegen_context *ctx)
{
	uint32_t mc;
	bool bx = false;
	bool blx = false;
	uint8_t reg = cget_one(ctx);

#if defined(ARM_THUMB)
	if (likely(cpu_test_feature(CPU_FEATURE_armv5)))
		blx = true;
	else
		bx = true;
#else
	if (likely(cpu_test_feature(CPU_FEATURE_armv6)))
		blx = true;
#endif

	if (ARM_T2) {
		mc = T1_BLX;
		mc |= (uint32_t)reg << 3;
		cgen_t1(mc);
	} else if (blx) {
		mc = ARM_ALWAYS | ARM_BLX_REG;
		mc |= reg;
		cgen_arm(mc);
	} else {
		mc = ARM_ALWAYS | ARM_MOV;
		mc |= (uint32_t)R_LR << 12;
		mc |= R_PCN;
		cgen_arm(mc);

		if (bx) {
			mc = ARM_ALWAYS | ARM_BX;
			mc |= reg;
			cgen_arm(mc);
		} else {
			mc = ARM_ALWAYS | ARM_MOV;
			mc |= (uint32_t)R_PCN << 12;
			mc |= reg;
			cgen_arm(mc);
		}
	}

	return true;
}

static bool attr_w cgen_t2_ldr_str(struct codegen_context *ctx, bool ld, unsigned size, bool sx, uint8_t reg, uint8_t *address)
{
	int64_t imm;
	uint16_t mc16;
	uint32_t mc32;
	if (address[0] >= ARG_ADDRESS_2 && address[0] <= ARG_ADDRESS_2_8) {
		imm = get_imm(&address[3]);
		if (unlikely(imm != 0))
			goto invalid;
		if (address[0] == ARG_ADDRESS_2 && reg < 8 && address[1] < 8 && address[2] < 8) {
			if (sx) {
				mc16 = size == OP_SIZE_1 ? T1_LDRSB_REG : T1_LDRSH_REG;
			} else {
				mc16 = size == OP_SIZE_1 ? T1_LDRB_STRB_REG : size == OP_SIZE_2 ? T1_LDRH_STRH_REG : T1_LDR_STR_REG;
				if (ld)
					mc16 |= T1_LDR_STR_LD;
			}
			mc16 |= (uint32_t)reg;
			mc16 |= (uint32_t)address[1] << 3;
			mc16 |= (uint32_t)address[2] << 6;
			cgen_t1(mc16);
			return true;
		}
		if (sx) {
			mc32 = size == OP_SIZE_1 ? T2_LDRSB_REG : T2_LDRSH_REG;
		} else {
			mc32 = size == OP_SIZE_1 ? T2_LDRB_STRB_REG : size == OP_SIZE_2 ? T2_LDRH_STRH_REG : T2_LDR_STR_REG;
			if (ld)
				mc32 |= T2_LDR_STR_LD;
		}
		mc32 |= (uint32_t)reg << 12;
		mc32 |= (uint32_t)address[1] << 16;
		mc32 |= (uint32_t)address[2];
		mc32 |= (uint32_t)(address[0] - ARG_ADDRESS_2) << 4;
		cgen_t2(mc32);
		return true;
	}
	if (address[0] == ARG_ADDRESS_1 || address[0] == ARG_ADDRESS_1_PRE_I || address[0] == ARG_ADDRESS_1_POST_I) {
		imm = get_imm(&address[2]);
		if (!(imm >= -255 && imm <= 4095))
			goto invalid;
		if (!sx && address[0] == ARG_ADDRESS_1 && address[1] < 8 && reg < 8) {
			if (imm >= 0 && !(imm & ((1 << size) - 1)) && imm >> size < 32) {
				mc16 = size == OP_SIZE_1 ? T1_LDRB_STRB_IMM : size == OP_SIZE_2 ? T1_LDRH_STRH_IMM : T1_LDR_STR_IMM;
				if (ld)
					mc16 |= T1_LDR_STR_LD;
				mc16 |= reg;
				mc16 |= (uint32_t)address[1] << 3;
				mc16 |= (uint32_t)(imm >> size) << 6;
				cgen_t1(mc16);
				return true;
			}
		}
		if (address[0] == ARG_ADDRESS_1 && address[1] == R_SP && reg < 8 && size == OP_SIZE_4 && imm >= 0 && !(imm & 3) && imm < 1024) {
			mc16 = T1_LDR_STR_SP;
			if (ld)
				mc16 |= T1_LDR_STR_LD;
			mc16 |= imm >> 2;
			mc16 |= reg << 8;
			cgen_t1(mc16);
			return true;
		}
		if (imm >= 256) {
puw0:
			if (unlikely(address[0] != ARG_ADDRESS_1))
				goto invalid;
			if (sx) {
				mc32 = size == OP_SIZE_1 ? T2_LDRSB_IMM12 : T2_LDRSH_IMM12;
			} else {
				mc32 = size == OP_SIZE_1 ? T2_LDRB_STRB_IMM12 : size == OP_SIZE_2 ? T2_LDRH_STRH_IMM12 : T2_LDR_STR_IMM12;
				if (ld)
					mc32 |= T2_LDR_STR_LD;
			}
			mc32 |= imm;
			mc32 |= (uint32_t)reg << 12;
			mc32 |= (uint32_t)address[1] << 16;
			cgen_t2(mc32);
			return true;
		}
		if (sx) {
			mc32 = size == OP_SIZE_1 ? T2_LDRSB_IMM8 : T2_LDRSH_IMM8;
		} else {
			mc32 = size == OP_SIZE_1 ? T2_LDRB_STRB_IMM8 : size == OP_SIZE_2 ? T2_LDRH_STRH_IMM8 : T2_LDR_STR_IMM8;
			if (ld)
				mc32 |= T2_LDR_STR_LD;
		}
		if (imm < 0) {
			imm = -(uint64_t)imm;
		} else {
			mc32 |= T2_LDR_STR_U;
		}
		if (address[0] == ARG_ADDRESS_1) {
			mc32 |= T2_LDR_STR_P;
		} else if (address[0] == ARG_ADDRESS_1_PRE_I) {
			mc32 |= T2_LDR_STR_P;
			mc32 |= T2_LDR_STR_W;
		}
		if ((mc32 & (T2_LDR_STR_P | T2_LDR_STR_U | T2_LDR_STR_W)) == (T2_LDR_STR_P | T2_LDR_STR_U))
			goto puw0;
		mc32 |= imm;
		mc32 |= (uint32_t)reg << 12;
		mc32 |= (uint32_t)address[1] << 16;
		cgen_t2(mc32);
		return true;
	}

	imm = 0;
invalid:
	internal(file_line, "cgen_t2_ldr_str: invalid address: %u, %u, %u, %02x, %02x, %"PRIxMAX"", (unsigned)ld, size, (unsigned)sx, reg, address[0], (uintmax_t)imm);
	return false;
}

static bool attr_w cgen_ldr_str(struct codegen_context *ctx, bool ld, uint32_t cond, unsigned size, bool sx, uint8_t reg, uint8_t *address)
{
	int64_t imm;
	uint32_t mc;
	if (size == OP_SIZE_NATIVE)
		sx = false;
	if (ARM_T2) {
		g(cgen_t2_ldr_str(ctx, ld, size, sx, reg, address));
		return true;
	}
	mc = cond;
	if (ld)
		mc |= ARM_LDR_STR_LD;
	if (address[0] >= ARG_ADDRESS_2 && address[0] <= ARG_ADDRESS_2_8) {
		imm = get_imm(&address[3]);
		if (unlikely(imm != 0))
			goto invalid;
		if (sx || size == OP_SIZE_2) {
			if (unlikely(address[0] != ARG_ADDRESS_2))
				goto invalid;
			if (sx)
				mc |= size == OP_SIZE_2 ? ARM_LDRSH_REG : ARM_LDRSB_REG;
			else
				mc |= ARM_STRH_REG;
		} else {
			mc |= size == OP_SIZE_1 ? ARM_STRB_REG : ARM_STR_REG;
		}
		mc |= ARM_LDR_STR_U;
		mc |= ARM_LDR_STR_P;
		mc |= (uint32_t)address[1] << 16;
		mc |= address[2];
		mc |= (uint32_t)reg << 12;
		mc |= (uint32_t)(address[0] - ARG_ADDRESS_2) << 7;
		cgen_arm(mc);
		return true;
	}
	if (address[0] == ARG_ADDRESS_1 || address[0] == ARG_ADDRESS_1_PRE_I || address[0] == ARG_ADDRESS_1_POST_I) {
		imm = get_imm(&address[2]);
		if (!(imm >= -4095 && imm <= 4095))
			goto invalid;
		if (imm < 0) {
			imm = -(uint64_t)imm;
		} else {
			mc |= ARM_LDR_STR_U;
		}
		if (sx || size == OP_SIZE_2) {
			if (unlikely(imm >= 256))
				goto invalid;
			if (sx)
				mc |= size == OP_SIZE_2 ? ARM_LDRSH_IMM : ARM_LDRSB_IMM;
			else
				mc |= ARM_STRH_IMM;
			mc |= imm & 0xf;
			mc |= (imm & 0xf0) << 4;
		} else {
			mc |= size == OP_SIZE_1 ? ARM_STRB_IMM : ARM_STR_IMM;
			mc |= imm;
		}
		if (address[0] == ARG_ADDRESS_1) {
			mc |= ARM_LDR_STR_P;
		} else if (address[0] == ARG_ADDRESS_1_PRE_I) {
			mc |= ARM_LDR_STR_P;
			mc |= ARM_LDR_STR_W;
		}
		mc |= (uint32_t)address[1] << 16;
		mc |= (uint32_t)reg << 12;
		cgen_arm(mc);
		return true;
	}

	imm = 0;
invalid:
	internal(file_line, "cgen_ldr_str: invalid address: %u, %u, %u, %02x, %02x, %"PRIxMAX"", (unsigned)ld, size, (unsigned)sx, reg, address[0], (uintmax_t)imm);
	return false;
}

static bool attr_w cgen_vldr_vstr(struct codegen_context *ctx, bool ld, uint32_t cond, unsigned size, uint8_t reg, uint8_t *address)
{
	int64_t imm = 0;
	uint32_t mc;

	if (size < OP_SIZE_4) {
		if (!ARM_T2)
			mc = ld ? ARM_VLD1 : ARM_VST1;
		else
			mc = ld ? T2_VLD1 : T2_VST1;
		mc |= size == OP_SIZE_1 ? ARM_V_BYTE : ARM_V_HALF;
		mc |= (uint32_t)address[1] << 16;
		mc |= (uint32_t)(reg & 0x1e) << 11;
		mc |= (uint32_t)(reg & 1) << 22;
		goto gen;
	}

	if (!ARM_T2) {
		mc = cond;
		mc |= ld ? ARM_VLDR : ARM_VSTR;
	} else {
		mc = ld ? T2_VLDR : T2_VSTR;
	}

	if (unlikely(address[0] != ARG_ADDRESS_1))
		goto invalid;

	imm = get_imm(&address[2]);
	if (!(imm >= -1023 && imm <= 1023))
		goto invalid;

	if (imm < 0) {
		imm = -(uint64_t)imm;
	} else {
		mc |= ARM_LDR_STR_U;
	}

	mc |= (uint32_t)address[1] << 16;
	mc |= (uint32_t)(reg & 0x1e) << 11;
	mc |= (uint32_t)(reg & 1) << 22;
	mc |= (imm >> 2) & 0xff;
	if (size == OP_SIZE_8)
		mc |= ARM_V_D;
gen:
	if (!ARM_T2)
		cgen_arm(mc);
	else
		cgen_t2(mc);
	return true;

invalid:
	internal(file_line, "cgen_vldr_vstr: invalid address: %02x, %02x, %"PRIxMAX"", reg, address[0], (uintmax_t)imm);
	return false;
}

static bool attr_w cgen_mov_args(struct codegen_context *ctx, unsigned writes_flags, uint32_t cond, unsigned size, bool sx, uint8_t *arg1, uint8_t *arg2)
{
	int64_t imm;
	uint32_t mc;
	uint16_t mc16;
	g(cgen_t2_it(ctx, cond));
	if (arg1[0] < 16) {
		if (arg2[0] < 16) {
			if (!ARM_T2) {
				if (unlikely(sx)) {
					switch (size) {
						case OP_SIZE_1:	mc = cond | ARM_SXTB; break;
						case OP_SIZE_2:	mc = cond | ARM_SXTH; break;
						case OP_SIZE_4:	mc = cond | ARM_MOV; break;
						default:	internal(file_line, "cgen_mov_args: invalid sign extend size");
					}
				} else {
					switch (size) {
						case OP_SIZE_1:	mc = cond | ARM_UXTB; break;
						case OP_SIZE_2:	mc = cond | ARM_UXTH; break;
						case OP_SIZE_4:	mc = cond | ARM_MOV; break;
						default:	internal(file_line, "cgen_mov_args: invalid zero extend size");
					}
				}
				mc |= arg2[0];
				mc |= (uint32_t)arg1[0] << 12;
				cgen_arm(mc);
				return true;
			} else {
				if (likely(size == OP_SIZE_4)) {
					mc16 = T1_MOV_REG16;
					mc16 |= arg1[0] & 7;
					mc16 |= (uint32_t)arg2[0] << 3;
					mc16 |= (uint32_t)(arg1[0] & 8) << 4;
					cgen_t1(mc16);
					return true;
				}
				if (arg1[0] < 8 && arg2[0] < 8) {
					if (sx)
						mc16 = size == OP_SIZE_1 ? T1_SXTB : T1_SXTH;
					else
						mc16 = size == OP_SIZE_1 ? T1_UXTB : T1_UXTH;
					mc16 |= arg1[0];
					mc16 |= (uint32_t)arg2[0] << 3;
					cgen_t1(mc16);
					return true;
				}
				if (sx)
					mc = size == OP_SIZE_1 ? T2_SXTB : T2_SXTH;
				else
					mc = size == OP_SIZE_1 ? T2_UXTB : T2_UXTH;
				mc |= arg2[0];
				mc |= (uint32_t)arg1[0] << 8;
				cgen_t2(mc);
				return true;
			}
		}
		if (reg_is_fp(arg2[0])) {
			if (unlikely(sx))
				internal(file_line, "cgen_mov_args: unsupported sign extension");
			if (unlikely(size != OP_SIZE_NATIVE))
				internal(file_line, "cgen_mov_args: unsupported size %u", size);
			if (!ARM_T2)
				mc = cond | ARM_VMOV_R_S32;
			else
				mc = T2_VMOV_R_S32;
			mc |= (uint32_t)(arg2[0] & 0x1e) << 15;
			mc |= (uint32_t)(arg2[0] & 1) << 7;
			mc |= (uint32_t)arg1[0] << 12;
			if (!ARM_T2)
				cgen_arm(mc);
			else
				cgen_t2(mc);
			return true;
		}
		if (arg2[0] == ARG_IMM) {
			int imm12;
			imm = get_imm(&arg2[1]);
			if (ARM_T2 && imm >= 0 && imm < 0x100 && arg1[0] < 8 && (!!writes_flags ^ (cond != ARM_ALWAYS))) {
				mc16 = T1_MOV_IMM;
				mc16 |= (uint32_t)arg1[0] << 8;
				mc16 |= imm;
				cgen_t1(mc16);
				return true;
			}
			imm12 = gen_imm12(imm);
			if (imm12 >= 0) {
				if (!ARM_T2) {
					mc = cond | ARM_MOV | ARM_ALU_IMM;
					mc |= (uint32_t)arg1[0] << 12;
					mc |= imm12;
					cgen_arm(mc);
					return true;
				} else {
					mc = T2_MOV_IMM;
					mc |= (uint32_t)arg1[0] << 8;
					mc |= encode_t2_imm(imm12);
					cgen_t2(mc);
					return true;
				}
			}
			imm12 = gen_imm12(~imm);
			if (imm12 >= 0) {
				if (!ARM_T2) {
					mc = cond | ARM_MVN | ARM_ALU_IMM;
					mc |= (uint32_t)arg1[0] << 12;
					mc |= imm12;
					cgen_arm(mc);
					return true;
				} else {
					mc = T2_MVN_IMM;
					mc |= (uint32_t)arg1[0] << 8;
					mc |= encode_t2_imm(imm12);
					cgen_t2(mc);
					return true;
				}
			}
			if ((uint32_t)imm >= 0x10000)
				goto invalid;
			if (!ARM_T2) {
				mc = cond | ARM_MOV_IMM16;
				mc |= (uint32_t)arg1[0] << 12;
				mc |= imm & 0xfff;
				mc |= (imm & 0xf000) << 4;
				cgen_arm(mc);
				return true;
			} else {
				mc = T2_MOV_IMM16;
				mc |= (uint32_t)arg1[0] << 8;
				mc |= encode_t2_imm(imm);
				cgen_t2(mc);
				return true;
			}
		}
		return cgen_ldr_str(ctx, true, cond, size, sx, arg1[0], arg2);
	}
	if (reg_is_fp(arg1[0])) {
		if (arg2[0] < 16) {
			if (unlikely(sx))
				internal(file_line, "cgen_mov_args: unsupported sign extension");
			if (unlikely(size != OP_SIZE_NATIVE))
				internal(file_line, "cgen_mov_args: unsupported size %u", size);
			mc = !ARM_T2 ? cond | ARM_VMOV_S32_R : T2_VMOV_S32_R;
			mc |= (uint32_t)(arg1[0] & 0x1e) << 15;
			mc |= (uint32_t)(arg1[0] & 1) << 7;
			mc |= (uint32_t)arg2[0] << 12;
			if (!ARM_T2)
				cgen_arm(mc);
			else
				cgen_t2(mc);
			return true;
		}
		if (reg_is_fp(arg2[0])) {
			mc = !ARM_T2 ? cond | ARM_VMOV : T2_VMOV;
			switch (size) {
				case OP_SIZE_4:		break;
				case OP_SIZE_8:		mc |= ARM_V_D; break;
				default:		internal(file_line, "cgen_mov_args: invalid size %u", size);
			}
			mc |= (uint32_t)(arg1[0] & 0x1e) << 11;
			mc |= (uint32_t)(arg1[0] & 1) << 22;
			mc |= (uint32_t)(arg2[0] & 0x1e) >> 1;
			mc |= (uint32_t)(arg2[0] & 1) << 5;
			if (!ARM_T2)
				cgen_arm(mc);
			else
				cgen_t2(mc);
			return true;
		}
		return cgen_vldr_vstr(ctx, true, cond, size, arg1[0] & 31, arg2);
	}
	if (arg2[0] < 16) {
		return cgen_ldr_str(ctx, false, cond, size, false, arg2[0], arg1);
	}
	if (reg_is_fp(arg2[0])) {
		return cgen_vldr_vstr(ctx, false, cond, size, arg2[0] & 31, arg1);
	}
invalid:
	internal(file_line, "cgen_mov_args: invalid arguments %02x, %02x", arg1[0], arg2[0]);
	return false;
}

static bool attr_w cgen_mov(struct codegen_context *ctx, unsigned size, bool sx, unsigned writes_flags)
{
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	ctx->code_position = arg2 + arg_size(*arg2);
	g(cgen_mov_args(ctx, writes_flags, ARM_ALWAYS, size, sx, arg1, arg2));
	return true;
}

static bool attr_w cgen_alu_args(struct codegen_context *ctx, unsigned writes_flags, uint32_t mc, uint8_t *arg1, uint8_t *arg2, uint8_t *arg3)
{
	int64_t imm;
	int imm12;
	if (mc == ARM_ADD && arg2[0] == ARG_SHIFTED_REGISTER) {
		uint8_t *arg_swp = arg3;
		arg3 = arg2;
		arg2 = arg_swp;
	}
	if (unlikely(arg1[0] >= 16))
		goto invalid;
	if (unlikely(arg2[0] >= 16))
		goto invalid;
	mc |= ARM_ALWAYS;
	if (writes_flags)
		mc |= ARM_WRITE_FLAGS;
	mc |= (uint32_t)arg1[0] << 12;
	mc |= (uint32_t)arg2[0] << 16;
	if (arg3[0] == ARG_IMM) {
		imm = get_imm(&arg3[1]);
		imm12 = gen_imm12(imm);
		if (unlikely(imm12 < 0))
			goto invalid;
		mc |= ARM_ALU_IMM;
		mc |= imm12;
		cgen_arm(mc);
		return true;
	}
	if (likely(arg3[0] < 16)) {
		mc |= arg3[0];
		cgen_arm(mc);
		return true;
	}
	if (arg3[0] == ARG_SHIFTED_REGISTER) {
		uint32_t mode = arg3[1] >> 6;
		uint32_t amount = (arg3[1] & ARG_SHIFT_AMOUNT) & 0x1f;
		if (!amount)
			mode = 0;
		mc |= arg3[2];
		mc |= mode << 5;
		mc |= amount << 7;
		cgen_arm(mc);
		return true;
	}

invalid:
	internal(file_line, "cgen_alu_args: invalid arguments %02x, %02x, %02x, %08x, %u", arg1[0], arg2[0], arg3[0], (unsigned)mc, writes_flags);
	return false;
}

static bool attr_w cgen_t2_alu_args(struct codegen_context *ctx, unsigned writes_flags, uint32_t mc, uint8_t *arg1, uint8_t *arg2, uint8_t *arg3)
{
	int64_t imm;
	int imm12;
	uint16_t mc16;
	if (mc == T2_ALU_ADD && arg2[0] == ARG_SHIFTED_REGISTER) {
		uint8_t *arg_swp = arg3;
		arg3 = arg2;
		arg2 = arg_swp;
	}
	if (unlikely(arg1[0] >= 16))
		goto invalid;
	if (unlikely(arg2[0] >= 16))
		goto invalid;
	if (mc == T2_ALU_ADD || mc == T2_ALU_SUB) {
		if (writes_flags && arg1[0] < 8 && arg2[0] < 8 && arg3[0] < 8) {
			mc16 = mc == T2_ALU_ADD ? T1_ADD_REG : T1_SUB_REG;
			mc16 |= arg1[0];
			mc16 |= (uint32_t)arg2[0] << 3;
			mc16 |= (uint32_t)arg3[0] << 6;
			cgen_t1(mc16);
			return true;
		}
		if (!writes_flags && mc == T2_ALU_ADD && arg1[0] == arg2[0] && arg3[0] < 16) {
			mc16 = T1_ADD_REG16;
			mc16 |= arg1[0] & 7;
			mc16 |= (uint32_t)arg3[0] << 3;
			mc16 |= (uint32_t)(arg1[0] & 8) << 4;
			cgen_t1(mc16);
			return true;
		}
		if (arg3[0] == ARG_IMM) {
			imm = get_imm(&arg3[1]);
			if (writes_flags && imm >= 0 && imm < 8 && arg1[0] < 8 && arg2[0] < 8) {
				mc16 = mc == T2_ALU_ADD ? T1_ADD_IMM3 : T1_SUB_IMM3;
				mc16 |= arg1[0];
				mc16 |= (uint32_t)arg2[0] << 3;
				mc16 |= imm << 6;
				cgen_t1(mc16);
				return true;
			}
			if (writes_flags && mc == T2_ALU_ADD && imm >= 0 && imm < 0x100 && arg1[0] < 8 && arg1[0] == arg2[0]) {
				mc16 = T1_ADD_IMM8;
				mc16 |= imm;
				mc16 |= arg1[0] << 8;
				cgen_t1(mc16);
				return true;
			}
			if (!writes_flags && imm >= 0 && imm < 0x200 && !(imm & 3) && arg1[0] == R_SP && arg2[0] == R_SP) {
				mc16 = mc == T2_ALU_ADD ? T1_ADD_SP_IMM7 : T1_SUB_SP_IMM7;
				mc16 |= imm >> 2;
				cgen_t1(mc16);
				return true;
			}
			if (!writes_flags && gen_imm12(imm) < 0 && imm >= 0 && imm < 0x1000) {
				mc = mc == T2_ALU_ADD ? T2_ADD_IMM12 : T2_SUB_IMM12;
				mc |= encode_t2_imm(imm);
				mc |= (uint32_t)arg1[0] << 8;
				mc |= (uint32_t)arg2[0] << 16;
				cgen_t2(mc);
				return true;
			}
		}
	}
	if (mc == T2_ALU_AND || mc == T2_ALU_ORR || mc == T2_ALU_EOR || mc == T2_ALU_BIC) {
		if (writes_flags && arg1[0] < 8 && arg2[0] == arg1[0] && arg3[0] < 8) {
			mc16 = mc == T2_ALU_AND ? T1_AND_REG :
			       mc == T2_ALU_ORR ? T1_ORR_REG :
			       mc == T2_ALU_EOR ? T1_EOR_REG :
			       mc == T2_ALU_BIC ? T1_BIC_REG :
			       0xffff;
			mc16 |= arg1[0];
			mc16 |= (uint32_t)arg3[0] << 3;
			cgen_t1(mc16);
			return true;
		}
	}
	if (mc == T2_ALU_CMP) {
		if (arg2[0] < 8 && arg3[0] < 8) {
			mc16 = T1_CMP_REG;
			mc16 |= arg2[0];
			mc16 |= (uint32_t)arg3[0] << 3;
			cgen_t1(mc16);
			return true;
		}
		if (arg3[0] < 16) {
			mc16 = T1_CMP_REG16;
			mc16 |= arg2[0] & 7;
			mc16 |= (uint32_t)arg3[0] << 3;
			mc16 |= (uint32_t)(arg2[0] & 8) << 4;
			cgen_t1(mc16);
			return true;
		}
	}
	if (mc == T2_ALU_TST) {
		if (arg2[0] < 8 && arg3[0] < 8) {
			mc16 = T1_TST_REG;
			mc16 |= arg2[0];
			mc16 |= (uint32_t)arg3[0] << 3;
			cgen_t1(mc16);
			return true;
		}
	}
	if (writes_flags)
		mc |= ARM_WRITE_FLAGS;
	mc |= (uint32_t)arg1[0] << 8;
	mc |= (uint32_t)arg2[0] << 16;
	if (arg3[0] == ARG_IMM) {
		imm = get_imm(&arg3[1]);
		imm12 = gen_imm12(imm);
		if (unlikely(imm12 < 0))
			goto invalid;
		mc |= T2_ALU_IMM;
		mc |= encode_t2_imm(imm12);
		cgen_t2(mc);
		return true;
	}
	if (likely(arg3[0] < 16)) {
		mc |= T2_ALU_REG;
		mc |= arg3[0];
		cgen_t2(mc);
		return true;
	}
	if (arg3[0] == ARG_SHIFTED_REGISTER) {
		uint32_t mode = arg3[1] >> 6;
		uint32_t amount = (arg3[1] & ARG_SHIFT_AMOUNT) & 0x1f;
		if (!amount)
			mode = 0;
		mc |= T2_ALU_REG;
		mc |= arg3[2];
		mc |= mode << 4;
		mc |= (amount & 0x03) << 6;
		mc |= (amount & 0x1c) << 10;
		cgen_t2(mc);
		return true;
	}

invalid:
	internal(file_line, "cgen_t2_alu_args: invalid arguments %02x, %02x, %02x, %08x, %u", arg1[0], arg2[0], arg3[0], (unsigned)mc, writes_flags);
	return false;
}

static bool attr_w cgen_cmp(struct codegen_context *ctx, bool cmn)
{
	uint8_t z = 0;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	ctx->code_position = arg2 + arg_size(*arg2);
	if (!ARM_T2)
		return cgen_alu_args(ctx, true, cmn ? ARM_CMN : ARM_CMP, &z, arg1, arg2);
	else
		return cgen_t2_alu_args(ctx, true, cmn ? T2_ALU_CMN : T2_ALU_CMP, &z, arg1, arg2);
}

static bool attr_w cgen_test(struct codegen_context *ctx)
{
	uint8_t z = 0;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	ctx->code_position = arg2 + arg_size(*arg2);
	if (!ARM_T2)
		return cgen_alu_args(ctx, true, ARM_TST, &z, arg1, arg2);
	else
		return cgen_t2_alu_args(ctx, true, T2_ALU_TST, &z, arg1, arg2);
}

static bool attr_w cgen_alu(struct codegen_context *ctx, unsigned writes_flags, unsigned alu)
{
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	uint8_t *arg3 = arg2 + arg_size(*arg2);
	ctx->code_position = arg3 + arg_size(*arg3);
	if (unlikely(alu >= 7)) {
		uint32_t mc;
		if (alu == ALU_ANDN) {
			if (!ARM_T2)
				return cgen_alu_args(ctx, writes_flags, ARM_BIC, arg1, arg2, arg3);
			else
				return cgen_t2_alu_args(ctx, writes_flags, T2_ALU_BIC, arg1, arg2, arg3);
		}
		mc = !ARM_T2 ? ARM_ALWAYS : 0;
		if (alu == ALU_MUL) {
			mc |= !ARM_T2 ? ARM_MUL : T2_MUL;
		} else if (alu == ALU_UDIV) {
			mc |= !ARM_T2 ? ARM_UDIV : T2_UDIV;
		} else if (alu == ALU_SDIV) {
			mc |= !ARM_T2 ? ARM_SDIV : T2_SDIV;
		} else {
			internal(file_line, "cgen_alu: invalid alu %u", alu);
		}
		if (!ARM_T2) {
			mc |= (uint32_t)arg1[0] << 16;
			mc |= arg2[0];
			mc |= (uint32_t)arg3[0] << 8;
			cgen_arm(mc);
		} else {
			mc |= (uint32_t)arg1[0] << 8;
			mc |= (uint32_t)arg2[0] << 16;
			mc |= arg3[0];
			cgen_t2(mc);
		}
		return true;
	}
	if (!ARM_T2)
		return cgen_alu_args(ctx, writes_flags, alu_codes[alu], arg1, arg2, arg3);
	else
		return cgen_t2_alu_args(ctx, writes_flags, alu_t2_codes[alu], arg1, arg2, arg3);
}

static bool attr_w cgen_alu1(struct codegen_context *ctx, unsigned writes_flags, unsigned alu)
{
	uint32_t mc;
	uint8_t z = 0;
	uint8_t z_imm[9] = { ARG_IMM, 0, 0, 0, 0, 0, 0, 0, 0 };
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	ctx->code_position = arg2 + arg_size(*arg2);
	mc = !ARM_T2 ? ARM_ALWAYS : 0;
	switch (alu) {
		case ALU1_NOT:
			if (!ARM_T2)
				return cgen_alu_args(ctx, writes_flags, ARM_MVN, arg1, &z, arg2);
			else
				return cgen_t2_alu_args(ctx, writes_flags, T2_ALU_MVN, arg1, &z, arg2);
		case ALU1_NEG:
			if (!ARM_T2)
				return cgen_alu_args(ctx, writes_flags, ARM_RSB, arg1, arg2, z_imm);
			else
				return cgen_t2_alu_args(ctx, writes_flags, T2_ALU_RSB, arg1, arg2, z_imm);
		case ALU1_NGC:
			if (!ARM_T2)
				return cgen_alu_args(ctx, writes_flags, ARM_RSC, arg1, arg2, z_imm);
			else
				internal(file_line, "cgen_alu1: RSC not available in thumb2 mode");
		case ALU1_BSWAP:
			mc |= !ARM_T2 ? ARM_REV : T2_REV;
			break;
		case ALU1_BSWAP16:
			mc |= !ARM_T2 ? ARM_REV16 : T2_REV16;
			break;
		case ALU1_BREV:
			mc |= !ARM_T2 ? ARM_RBIT : T2_RBIT;
			break;
		case ALU1_LZCNT:
			mc |= !ARM_T2 ? ARM_CLZ : T2_CLZ;
			break;
		default:
			internal(file_line, "cgen_alu1: invalid alu %u", alu);
			return false;
	}
	if (!ARM_T2) {
		mc |= (uint32_t)arg1[0] << 12;
		mc |= arg2[0];
		cgen_arm(mc);
	} else {
		mc |= (uint32_t)arg1[0] << 8;
		mc |= arg2[0];
		mc |= (uint32_t)arg2[0] << 16;
		cgen_t2(mc);
	}
	return true;
}

static bool attr_w cgen_rot(struct codegen_context *ctx, unsigned writes_flags, unsigned rot)
{
	int8_t arm_rot;
	uint32_t mc;
	uint16_t mc16;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	uint8_t *arg3 = arg2 + arg_size(*arg2);
	ctx->code_position = arg3 + arg_size(*arg3);
	arm_rot = rot_codes[rot];
	if (unlikely(arm_rot < 0))
		internal(file_line, "cgen_rot: invalid rotation %u", rot);
	if (!ARM_T2) {
		mc = ARM_ALWAYS | ARM_MOV;
		if (writes_flags)
			mc |= ARM_WRITE_FLAGS;
		if (arg3[0] == ARG_IMM) {
			uint32_t imm = get_imm(&arg3[1]) & 0x1f;
			if (!imm)
				arm_rot = ARM_ROT_LSL;
			mc |= imm << 7;
		} else {
			mc |= ARM_ALU_REG_SHIFTED;
			mc |= (uint32_t)arg3[0] << 8;
		}
		mc |= (uint32_t)arm_rot << 5;
		mc |= (uint32_t)arg1[0] << 12;
		mc |= arg2[0];
		cgen_arm(mc);
	} else {
		mc = 0;
		if (writes_flags)
			mc |= ARM_WRITE_FLAGS;
		if (arg3[0] == ARG_IMM) {
			uint32_t imm = get_imm(&arg3[1]) & 0x1f;
			if (!imm)
				arm_rot = ARM_ROT_LSL;
			if (writes_flags && arg1[0] < 8 && arg2[0] < 8 && arm_rot != ARM_ROT_ROR) {
				mc16 = T1_ROT_IMM;
				mc16 |= (uint32_t)arm_rot << 11;
				mc16 |= imm << 6;
				mc16 |= arg1[0];
				mc16 |= arg2[0] << 3;
				cgen_t1(mc16);
				return true;
			}
			mc |= T2_MOV_REG;
			mc |= (uint32_t)arm_rot << 4;
			mc |= (imm & 0x03) << 6;
			mc |= (imm & 0x1c) << 10;
			mc |= (uint32_t)arg1[0] << 8;
			mc |= arg2[0];
		} else {
			if (writes_flags && arg1[0] < 8 && arg2[0] == arg1[0] && arg3[0] < 8) {
				mc16 = arm_rot == ARM_ROT_LSL ? T1_ROT_LSL :
				       arm_rot == ARM_ROT_LSR ? T1_ROT_LSR :
				       arm_rot == ARM_ROT_ASR ? T1_ROT_ASR :
				       arm_rot == ARM_ROT_ROR ? T1_ROT_ROR :
				       0xffff;
				mc16 |= arg1[0];
				mc16 |= (uint32_t)arg3[0] << 3;
				cgen_t1(mc16);
				return true;
			}
			mc |= T2_ROT_REG;
			mc |= (uint32_t)arm_rot << 21;
			mc |= (uint32_t)arg1[0] << 8;
			mc |= (uint32_t)arg2[0] << 16;
			mc |= arg3[0];
		}
		cgen_t2(mc);
	}
	return true;
}

static bool attr_w cgen_mul_l(struct codegen_context *ctx, bool sgn)
{
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	uint8_t *arg3 = arg2 + arg_size(*arg2);
	uint8_t *arg4 = arg3 + arg_size(*arg3);
	ctx->code_position = arg4 + arg_size(*arg4);
	if (unlikely(arg1[0] >= 16) || unlikely(arg2[0] >= 16) || unlikely(arg3[0] >= 16) || unlikely(arg4[0] >= 16))
		internal(file_line, "cgen_madd: invalid arguments");
	if (!ARM_T2) {
		mc = ARM_ALWAYS;
		mc |= sgn ? ARM_SMULL : ARM_UMULL;
		mc |= (uint32_t)arg1[0] << 12;
		mc |= (uint32_t)arg2[0] << 16;
		mc |= arg3[0];
		mc |= (uint32_t)arg4[0] << 8;
		cgen_arm(mc);
	} else {
		mc = sgn ? T2_SMULL : T2_UMULL;
		mc |= (uint32_t)arg1[0] << 12;
		mc |= (uint32_t)arg2[0] << 8;
		mc |= (uint32_t)arg3[0] << 16;
		mc |= arg4[0];
		cgen_t2(mc);
	}
	return true;
}

static bool attr_w cgen_madd(struct codegen_context *ctx, bool sub)
{
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	uint8_t *arg3 = arg2 + arg_size(*arg2);
	uint8_t *arg4 = arg3 + arg_size(*arg3);
	ctx->code_position = arg4 + arg_size(*arg4);
	if (unlikely(arg1[0] >= 16) || unlikely(arg2[0] >= 16) || unlikely(arg3[0] >= 16) || unlikely(arg4[0] >= 16))
		internal(file_line, "cgen_madd: invalid arguments");
	if (!ARM_T2) {
		mc = ARM_ALWAYS;
		mc |= sub ? ARM_MLS : ARM_MLA;
		mc |= (uint32_t)arg1[0] << 16;
		mc |= arg2[0];
		mc |= (uint32_t)arg3[0] << 8;
		mc |= (uint32_t)arg4[0] << 12;
		cgen_arm(mc);
	} else {
		mc = sub ? T2_MLS : T2_MLA;
		mc |= (uint32_t)arg1[0] << 8;
		mc |= (uint32_t)arg2[0] << 16;
		mc |= arg3[0];
		mc |= (uint32_t)arg4[0] << 12;
		cgen_t2(mc);
	}
	return true;
}

static bool attr_w cgen_cmov(struct codegen_context *ctx, unsigned size, unsigned aux)
{
	int8_t cond;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	uint8_t *arg3 = arg2 + arg_size(*arg2);
	ctx->code_position = arg3 + arg_size(*arg3);
	if (unlikely(arg1[0] != arg2[0]))
		internal(file_line, "cgen_cmov: invalid arguments");
	cond = jmp_cond[aux];
	if (unlikely(cond < 0))
		internal(file_line, "cgen_cmov: invalid condition %u", aux);
	g(cgen_mov_args(ctx, 0, (uint32_t)cond << 28, size, false, arg1, arg3));
	return true;
}

static bool attr_w cgen_ldp_stp(struct codegen_context *ctx, bool ldr)
{
	uint8_t *arg1, *arg2, *arg3;
	int64_t imm;
	uint32_t mc = ARM_ALWAYS;
	if (!ldr) {
		arg1 = ctx->code_position;
		arg2 = arg1 + arg_size(*arg1);
		arg3 = arg2 + arg_size(*arg2);
		ctx->code_position = arg3 + arg_size(*arg3);
	} else {
		arg2 = ctx->code_position;
		arg3 = arg2 + arg_size(*arg2);
		arg1 = arg3 + arg_size(*arg3);
		ctx->code_position = arg1 + arg_size(*arg1);
	}
	if (unlikely(arg2[0] >= 16) || unlikely(arg3[0] >= 16))
		goto invalid;
	if (ARM_T2) {
		if (arg1[0] == ARG_ADDRESS_1 || arg1[0] == ARG_ADDRESS_1_PRE_I || arg1[0] == ARG_ADDRESS_1_POST_I) {
			mc = !ldr ? T2_STRD_IMM : T2_LDRD_IMM;
			if (arg1[0] == ARG_ADDRESS_1) {
				mc |= ARM_LDR_STR_P;
			} else if (arg1[0] == ARG_ADDRESS_1_PRE_I) {
				mc |= ARM_LDR_STR_P;
				mc |= ARM_LDR_STR_W;
			}
			imm = get_imm(&arg1[2]);
			if (imm & 3 || !(imm >= -1023 && imm <= 1023))
				goto invalid;
			if (imm < 0) {
				imm = -(uint64_t)imm;
			} else {
				mc |= ARM_LDR_STR_U;
			}
			mc |= imm >> 2;
			mc |= (uint32_t)arg1[1] << 16;
			mc |= (uint32_t)arg2[0] << 12;
			mc |= (uint32_t)arg3[0] << 8;
			cgen_t2(mc);
			return true;
		}
		goto invalid;
	}
	if (unlikely((arg2[0] & 1) != 0) || unlikely(arg3[0] != arg2[0] + 1))
		goto invalid;
	if (arg1[0] == ARG_ADDRESS_1 || arg1[0] == ARG_ADDRESS_1_PRE_I || arg1[0] == ARG_ADDRESS_1_POST_I) {
		mc |= !ldr ? ARM_STRD_IMM : ARM_LDRD_IMM;
		if (arg1[0] == ARG_ADDRESS_1) {
			mc |= ARM_LDR_STR_P;
		} else if (arg1[0] == ARG_ADDRESS_1_PRE_I) {
			mc |= ARM_LDR_STR_P;
			mc |= ARM_LDR_STR_W;
		}
		imm = get_imm(&arg1[2]);
		if (!(imm >= -255 && imm <= 255))
			goto invalid;
		if (imm < 0) {
			imm = -(uint64_t)imm;
		} else {
			mc |= ARM_LDR_STR_U;
		}
		mc |= imm & 0xf;
		mc |= (imm & 0xf0) << 4;
	} else if (arg1[0] == ARG_ADDRESS_2) {
		imm = get_imm(&arg1[3]);
		if (unlikely(imm != 0))
			goto invalid;
		mc |= !ldr ? ARM_STRD_REG : ARM_LDRD_REG;
		mc |= ARM_LDR_STR_P;
		mc |= ARM_LDR_STR_U;
		mc |= arg1[2];
	} else {
		goto invalid;
	}
	mc |= (uint32_t)arg1[1] << 16;
	mc |= (uint32_t)arg2[0] << 12;
	cgen_arm(mc);
	return true;

invalid:
	internal(file_line, "cgen_ldp_stp: invalid arguments %02x, %02x, %02x", arg1[0], arg2[0], arg3[0]);
	return false;
}

static bool attr_w cgen_mov_mask(struct codegen_context *ctx, unsigned aux)
{
	uint32_t mc;
	uint64_t imm;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	uint8_t *arg3 = arg2 + arg_size(*arg2);
	ctx->code_position = arg3 + arg_size(*arg3);
	if (unlikely(arg1[0] >= 16) || unlikely(arg2[0] >= 16) || unlikely(arg3[0] != ARG_IMM) || unlikely(aux != MOV_MASK_16_32))
		internal(file_line, "cgen_mov_mask: bad arguments");
	imm = get_imm(&arg3[1]);
	if (unlikely(imm >= 0x10000))
		internal(file_line, "cgen_mov_mask: bad number");
	if (!ARM_T2) {
		mc = ARM_ALWAYS | ARM_MOVT;
		mc |= (uint32_t)arg1[0] << 12;
		mc |= imm & 0xfff;
		mc |= (imm & 0xf000) << 4;
		cgen_arm(mc);
	} else {
		mc = T2_MOVT;
		mc |= (uint32_t)arg1[0] << 8;
		mc |= encode_t2_imm(imm);
		cgen_t2(mc);
	}
	return true;
}

static bool attr_w cgen_fp_ldc(struct codegen_context *ctx, unsigned op_size, unsigned aux)
{
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	ctx->code_position = arg1 + arg_size(*arg1);
	mc = !ARM_T2 ? ARM_ALWAYS | ARM_VMOV_IMM : T2_VMOV_IMM;
	switch (op_size) {
		case OP_SIZE_4:		break;
		case OP_SIZE_8:		mc |= ARM_V_D; break;
		default:		internal(file_line, "cgen_fp_ldc: invalid size %u", op_size);
	}
	mc |= (uint32_t)(arg1[0] & 0x1e) << 11;
	mc |= (uint32_t)(arg1[0] & 1) << 22;
	mc |= aux & 0xf;
	mc |= (uint32_t)(aux & 0xf0) << 12;
	if (!ARM_T2)
		cgen_arm(mc);
	else
		cgen_t2(mc);
	return true;
}

static bool attr_w cgen_fp_cmp(struct codegen_context *ctx, unsigned op_size)
{
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	ctx->code_position = arg2 + arg_size(*arg2);
	mc = !ARM_T2 ? ARM_ALWAYS | ARM_VCMP : T2_VCMP;
	switch (op_size) {
		case OP_SIZE_4:		break;
		case OP_SIZE_8:		mc |= ARM_V_D; break;
		default:		internal(file_line, "cgen_fp_cmp: invalid size %u", op_size);
	}
	mc |= (uint32_t)(arg1[0] & 0x1e) << 11;
	mc |= (uint32_t)(arg1[0] & 1) << 22;
	mc |= (uint32_t)(arg2[0] & 0x1e) >> 1;
	mc |= (uint32_t)(arg2[0] & 1) << 5;
	if (!ARM_T2)
		cgen_arm(mc);
	else
		cgen_t2(mc);
	return true;
}

static bool attr_w cgen_fp_alu(struct codegen_context *ctx, unsigned op_size, unsigned aux)
{
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	uint8_t *arg3 = arg2 + arg_size(*arg2);
	ctx->code_position = arg3 + arg_size(*arg3);
	switch (aux) {
		case FP_ALU_ADD:	mc = !ARM_T2 ? ARM_ALWAYS | ARM_VADD : T2_VADD; break;
		case FP_ALU_SUB:	mc = !ARM_T2 ? ARM_ALWAYS | ARM_VSUB : T2_VSUB; break;
		case FP_ALU_MUL:	mc = !ARM_T2 ? ARM_ALWAYS | ARM_VMUL : T2_VMUL; break;
		case FP_ALU_DIV:	mc = !ARM_T2 ? ARM_ALWAYS | ARM_VDIV : T2_VDIV; break;
		default:		internal(file_line, "cgen_fp_alu: invalid alu %u", aux);
	}
	switch (op_size) {
		case OP_SIZE_4:		break;
		case OP_SIZE_8:		mc |= ARM_V_D; break;
		default:		internal(file_line, "cgen_fp_alu: invalid size %u", op_size);
	}
	mc |= (uint32_t)(arg1[0] & 0x1e) << 11;
	mc |= (uint32_t)(arg1[0] & 1) << 22;
	mc |= (uint32_t)(arg2[0] & 0x1e) << 15;
	mc |= (uint32_t)(arg2[0] & 1) << 7;
	mc |= (uint32_t)(arg3[0] & 0x1e) >> 1;
	mc |= (uint32_t)(arg3[0] & 1) << 5;
	if (!ARM_T2)
		cgen_arm(mc);
	else
		cgen_t2(mc);
	return true;
}

static bool attr_w cgen_fp_alu1(struct codegen_context *ctx, unsigned op_size, unsigned aux)
{
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	ctx->code_position = arg2 + arg_size(*arg2);
	switch (aux) {
		case FP_ALU1_NEG:	mc = !ARM_T2 ? ARM_ALWAYS | ARM_VNEG : T2_VNEG; break;
		case FP_ALU1_SQRT:	mc = !ARM_T2 ? ARM_ALWAYS | ARM_VSQRT : T2_VSQRT; break;
		case FP_ALU1_VCNT8:	mc = !ARM_T2 ? ARM_VCNT_8 : T2_VCNT_8; goto do_regs;
		case FP_ALU1_VPADDL1:	mc = !ARM_T2 ? ARM_VPADDL_U8 : T2_VPADDL_U8; goto do_regs;
		case FP_ALU1_VPADDL2:	mc = !ARM_T2 ? ARM_VPADDL_U16 : T2_VPADDL_U16; goto do_regs;
		case FP_ALU1_VPADDL4:	mc = !ARM_T2 ? ARM_VPADDL_U32 : T2_VPADDL_U32; goto do_regs;
		default:		internal(file_line, "cgen_fp_alu1: invalid alu %u", aux);
	}
	switch (op_size) {
		case OP_SIZE_4:		break;
		case OP_SIZE_8:		mc |= ARM_V_D; break;
		default:		internal(file_line, "cgen_fp_alu1: invalid size %u", op_size);
	}
do_regs:
	mc |= (uint32_t)(arg1[0] & 0x1e) << 11;
	mc |= (uint32_t)(arg1[0] & 1) << 22;
	mc |= (uint32_t)(arg2[0] & 0x1e) >> 1;
	mc |= (uint32_t)(arg2[0] & 1) << 5;
	if (!ARM_T2)
		cgen_arm(mc);
	else
		cgen_t2(mc);
	return true;
}

static bool attr_w cgen_fp_alu3(struct codegen_context *ctx, unsigned op_size, unsigned aux)
{
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	uint8_t *arg3 = arg2 + arg_size(*arg2);
	uint8_t *arg4 = arg3 + arg_size(*arg3);
	ctx->code_position = arg4 + arg_size(*arg4);
	switch (aux) {
		case FP_ALU3_FMADD:	mc = !ARM_T2 ? ARM_ALWAYS | ARM_VFMA : T2_VFMA; break;
		case FP_ALU3_FMSUB:	mc = !ARM_T2 ? ARM_ALWAYS | ARM_VFNMS : T2_VFNMS; break;
		case FP_ALU3_FNMADD:	mc = !ARM_T2 ? ARM_ALWAYS | ARM_VFMS : T2_VFMS; break;
		case FP_ALU3_FNMSUB:	mc = !ARM_T2 ? ARM_ALWAYS | ARM_VFNMA : T2_VFNMA; break;
		default:		internal(file_line, "cgen_fp_alu3: invalid alu %u", aux);
	}
	switch (op_size) {
		case OP_SIZE_4:		break;
		case OP_SIZE_8:		mc |= ARM_V_D; break;
		default:		internal(file_line, "cgen_fp_alu3: invalid size %u", op_size);
	}
	if (arg1[0] != arg4[0])
		internal(file_line, "cgen_fp_alu3: invalid registers %02x, %02x, %02x, %02x", arg1[0], arg2[0], arg3[0], arg4[0]);
	mc |= (uint32_t)(arg1[0] & 0x1e) << 11;
	mc |= (uint32_t)(arg1[0] & 1) << 22;
	mc |= (uint32_t)(arg2[0] & 0x1e) << 15;
	mc |= (uint32_t)(arg2[0] & 1) << 7;
	mc |= (uint32_t)(arg3[0] & 0x1e) >> 1;
	mc |= (uint32_t)(arg3[0] & 1) << 5;
	if (!ARM_T2)
		cgen_arm(mc);
	else
		cgen_t2(mc);
	return true;
}

static bool attr_w cgen_fp_to_int(struct codegen_context *ctx, unsigned fp_op_size)
{
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	ctx->code_position = arg2 + arg_size(*arg2);
	mc = !ARM_T2 ? ARM_ALWAYS | ARM_VCVT_S32_F : T2_VCVT_S32_F;
	switch (fp_op_size) {
		case OP_SIZE_4:		break;
		case OP_SIZE_8:		mc |= ARM_V_D; break;
		default:		internal(file_line, "cgen_fp_to_int: invalid size %u", fp_op_size);
	}
	mc |= (uint32_t)(arg1[0] & 0x1e) << 11;
	mc |= (uint32_t)(arg1[0] & 1) << 22;
	mc |= (uint32_t)(arg2[0] & 0x1e) >> 1;
	mc |= (uint32_t)(arg2[0] & 1) << 5;
	if (!ARM_T2)
		cgen_arm(mc);
	else
		cgen_t2(mc);
	return true;
}

static bool attr_w cgen_fp_from_int(struct codegen_context *ctx, unsigned fp_op_size)
{
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	ctx->code_position = arg2 + arg_size(*arg2);
	mc = !ARM_T2 ? ARM_ALWAYS | ARM_VCVT_F_S32 : T2_VCVT_F_S32;
	switch (fp_op_size) {
		case OP_SIZE_4:		break;
		case OP_SIZE_8:		mc |= ARM_V_D; break;
		default:		internal(file_line, "cgen_fp_from_int: invalid size %u", fp_op_size);
	}
	mc |= (uint32_t)(arg1[0] & 0x1e) << 11;
	mc |= (uint32_t)(arg1[0] & 1) << 22;
	mc |= (uint32_t)(arg2[0] & 0x1e) >> 1;
	mc |= (uint32_t)(arg2[0] & 1) << 5;
	if (!ARM_T2)
		cgen_arm(mc);
	else
		cgen_t2(mc);
	return true;
}

static bool attr_w cgen_fp_cvt(struct codegen_context *ctx, unsigned from_op_size, unsigned to_op_size)
{
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	ctx->code_position = arg2 + arg_size(*arg2);
	if (from_op_size == OP_SIZE_2 && to_op_size == OP_SIZE_4) {
		mc = !ARM_T2 ? ARM_ALWAYS | ARM_VCVT_F32_F16 : T2_VCVT_F32_F16;
	} else if (from_op_size == OP_SIZE_4 && to_op_size == OP_SIZE_2) {
		mc = !ARM_T2 ? ARM_ALWAYS | ARM_VCVT_F16_F32 : T2_VCVT_F16_F32;
	} else if (from_op_size == OP_SIZE_4 && to_op_size == OP_SIZE_8) {
		mc = !ARM_T2 ? ARM_ALWAYS | ARM_VCVT_F64_F32 : T2_VCVT_F64_F32;
	} else if (from_op_size == OP_SIZE_8 && to_op_size == OP_SIZE_4) {
		mc = !ARM_T2 ? ARM_ALWAYS | ARM_VCVT_F32_F64 : T2_VCVT_F32_F64;
	} else {
		internal(file_line, "cgen_fp_cvt: invalid types %u, %u", from_op_size, to_op_size);
	}
	mc |= (uint32_t)(arg1[0] & 0x1e) << 11;
	mc |= (uint32_t)(arg1[0] & 1) << 22;
	mc |= (uint32_t)(arg2[0] & 0x1e) >> 1;
	mc |= (uint32_t)(arg2[0] & 1) << 5;
	if (!ARM_T2)
		cgen_arm(mc);
	else
		cgen_t2(mc);
	return true;
}

static bool attr_w cgen_jmp(struct codegen_context *ctx, unsigned length, bool call)
{
	if (!ARM_T2) {
		if (unlikely(length != JMP_SHORTEST))
			internal(file_line, "cgen_jmp: invalid length %u", length);
		g(add_relocation(ctx, length, 0, NULL));
		cgen_arm(ARM_ALWAYS | (!call ? ARM_B : ARM_BL));
	} else {
		if (length <= JMP_SHORT && !call) {
			length = JMP_SHORT;
		} else {
			length = JMP_EXTRA_LONG;
		}
		g(add_relocation(ctx, length, 0, NULL));
		if (length == JMP_SHORT)
			cgen_t1(T1_B);
		else
			cgen_t2(!call ? T2_B : T2_BL);
	}
	return true;
}

static bool attr_w cgen_jmp_cond(struct codegen_context *ctx, unsigned aux, unsigned length)
{
	int8_t cond;
	uint32_t mc;
	cond = jmp_cond[aux];
	if (unlikely(cond < 0))
		internal(file_line, "cgen_jmp_cond: invalid condition %u", aux);
	if (!ARM_T2) {
		if (unlikely(length != JMP_SHORTEST))
			internal(file_line, "cgen_jmp_cond: invalid length %u", length);
		g(add_relocation(ctx, length, 0, NULL));
		mc = (uint32_t)cond << 28;
		mc |= ARM_B;
		cgen_arm(mc);
	} else {
		switch (length) {
			case JMP_SHORTEST:
				g(add_relocation(ctx, JMP_SHORTEST, 0, NULL));
				cgen_t1(T1_BCC | ((uint32_t)cond << 8));
				break;
			case JMP_SHORT:
			case JMP_LONG:
				g(add_relocation(ctx, JMP_LONG, 0, NULL));
				cgen_t2(T2_BCC | ((uint32_t)cond << 22));
				break;
			case JMP_EXTRA_LONG:
				cond ^= 1;
				cgen_t1(T1_BCC | ((uint32_t)cond << 8) | 1);
				g(add_relocation(ctx, JMP_EXTRA_LONG, 0, NULL));
				cgen_t2(T2_B);
				break;
			default:
				internal(file_line, "cgen_jmp_cond: invalid length %u", length);
		}
	}
	return true;
}

static bool attr_w cgen_jmp_indirect(struct codegen_context *ctx)
{
	uint8_t pc = R_PCN;
	uint8_t *arg1 = ctx->code_position;
	ctx->code_position = arg1 + arg_size(*arg1);
	g(cgen_mov_args(ctx, 0, ARM_ALWAYS, OP_SIZE_ADDRESS, false, &pc, arg1));
	return true;
}

static bool attr_w resolve_relocation(struct codegen_context *ctx, struct relocation *reloc)
{
	uint32_t mc;
	uint16_t mc16;
	if (!ARM_T2) {
		int64_t offs = (int64_t)(ctx->label_to_pos[reloc->label_id] >> 2) - (int64_t)(reloc->position >> 2) - 2;
		switch (reloc->length) {
			case JMP_SHORTEST:
				if (unlikely(offs < -0x00800000) || unlikely(offs >= 0x00800000))
					return false;
				memcpy(&mc, ctx->mcode + reloc->position, 4);
				mc &= 0xff000000U;
				mc |= offs & 0x00ffffffU;
				memcpy(ctx->mcode + reloc->position, &mc, 4);
				return true;
			default:
				internal(file_line, "resolve_relocation: invalid relocation length %u", reloc->length);
		}
	} else {
		int64_t offs = (int64_t)(ctx->label_to_pos[reloc->label_id] >> 1) - (int64_t)(reloc->position >> 1) - 2;
		switch (reloc->length) {
			case JMP_SHORTEST:
				if (unlikely(offs < -0x80) || unlikely(offs >= 0x80))
					return false;
				memcpy(&mc16, ctx->mcode + reloc->position, 2);
				mc16 &= 0xff00;
				mc16 |= offs & 0xff;
				memcpy(ctx->mcode + reloc->position, &mc16, 2);
				return true;
			case JMP_SHORT:
				if (unlikely(offs < -0x400) || unlikely(offs >= 0x400))
					return false;
				memcpy(&mc16, ctx->mcode + reloc->position, 2);
				mc16 &= 0xf800;
				mc16 |= offs & 0x7ff;
				memcpy(ctx->mcode + reloc->position, &mc16, 2);
				return true;
			case JMP_LONG:
				if (unlikely(offs < -0x80000) || unlikely(offs >= 0x80000))
					return false;
				memcpy(&mc, ctx->mcode + reloc->position, 4);
				mc = (mc >> 16) | (mc << 16);
				mc &= 0xfbc0d000U;
				mc |= (uint32_t)offs & 0x7ff;
				mc |= ((uint32_t)offs & 0x1f800) << 5;
				mc |= ((uint32_t)offs & 0x20000) >> 4;
				mc |= ((uint32_t)offs & 0x40000) >> 7;
				mc |= ((uint32_t)offs & 0x80000) << 7;
				mc = (mc >> 16) | (mc << 16);
				memcpy(ctx->mcode + reloc->position, &mc, 4);
				return true;
			case JMP_EXTRA_LONG:
				if (unlikely(offs < -0x800000) || unlikely(offs >= 0x800000))
					return false;
				memcpy(&mc, ctx->mcode + reloc->position, 4);
				mc = (mc >> 16) | (mc << 16);
				mc &= 0xf800d000U;
				mc |= (uint32_t)offs & 0x7ff;
				mc |= ((uint32_t)offs & 0x1ff800) << 5;
				mc |= ((uint32_t)offs & 0x200000) >> 8;
				mc |= ((uint32_t)offs & 0x400000) >> 11;
				mc |= ((uint32_t)offs & 0x800000) << 3;
				if (offs >= 0)
					mc ^= 0x2800;
				mc = (mc >> 16) | (mc << 16);
				memcpy(ctx->mcode + reloc->position, &mc, 4);
				return true;
			default:
				internal(file_line, "resolve_relocation: invalid relocation length %u", reloc->length);
		}
	}
	return false;
}

static bool validate_gr(uint8_t reg)
{
	return reg < 0x10;
}

static bool validate_address(const uint8_t *arg, int64_t limit)
{
	if (arg[0] == ARG_ADDRESS_1 && validate_gr(arg[1])) {
		int64_t imm = get_imm(&arg[2]);
		if (!ARM_T2)
			return imm >= -limit && imm <= limit;
		else
			return imm >= -255 && imm <= 4095;
	}
	if (arg[0] == ARG_ADDRESS_2 && validate_gr(arg[1]) && validate_gr(arg[2])) {
		int64_t imm = get_imm(&arg[3]);
		return !imm;
	}
	return false;
}

static bool validate_mov(const struct insn_details attr_unused *d)
{
	const uint8_t *arg1 = d->start + 4;
	const uint8_t *arg2 = arg1 + arg_size(*arg1);
	unsigned size = insn_op_size(d->insn);
	bool sx = d->insn == INSN_MOVSX;
	if (validate_gr(arg1[0]) && validate_gr(arg2[0])) {
		return size == OP_SIZE_4 || (size <= OP_SIZE_2 && cpu_test_feature(CPU_FEATURE_armv6));
	}
	if (validate_gr(arg1[0]) && arg2[0] == ARG_IMM && !sx && size == OP_SIZE_4) {
		int64_t imm = get_imm(&arg2[1]);
		return is_direct_const(imm, IMM_PURPOSE_CMOV, size);
	}
	if (validate_gr(arg1[0]) && validate_address(arg2, sx || size == OP_SIZE_2 ? 255 : 4095)) {
		return true;
	}
	if (validate_address(arg1, sx || size == OP_SIZE_2 ? 255 : 4095) && validate_gr(arg2[0])) {
		return true;
	}
	return false;
}

static bool validate_ldp_stp(unsigned size, const uint8_t *mem, const uint8_t *reg1, const uint8_t *reg2)
{
	int64_t imm;
	if (unlikely(!cpu_test_feature(CPU_FEATURE_armv6)))
		return false;
	if (size != OP_SIZE_4)
		return false;
	if (!validate_gr(reg1[0]) || !validate_gr(reg2[0]))
		return false;
	if (mem[0] != ARG_ADDRESS_1 || mem[1] != R_FRAME)
		return false;
	imm = get_imm(&mem[2]);
	if (unlikely((imm & 3) != 0))
		return false;
	if (!validate_gr(reg1[0]))
		return false;
	if (!ARM_T2) {
		if (!(imm >= -255 && imm <= 255))
			return false;
		if (reg1[0] & 1 || reg2[0] != reg1[0] + 1)
			return false;
	} else {
		if (!(imm >= -1023 && imm <= 1023))
			return false;
	}
	return true;
}

static bool validate_insn(const struct insn_details *d)
{
	switch (insn_opcode(d->insn)) {
		case INSN_MOV:
		case INSN_MOVSX: {
			return validate_mov(d);
		}
		case INSN_STP: {
			const uint8_t *arg1 = d->start + 4;
			const uint8_t *arg2 = arg1 + arg_size(*arg1);
			const uint8_t *arg3 = arg2 + arg_size(*arg2);
			return validate_ldp_stp(insn_op_size(d->insn), arg1, arg2, arg3);
		}
		case INSN_LDP: {
			const uint8_t *arg1 = d->start + 4;
			const uint8_t *arg2 = arg1 + arg_size(*arg1);
			const uint8_t *arg3 = arg2 + arg_size(*arg2);
			if (unlikely(arg1[0] == arg2[0]))
				return false;
			return validate_ldp_stp(insn_op_size(d->insn), arg3, arg1, arg2);
		}
	}
	return false;
}

static bool attr_w cgen_insn(struct codegen_context *ctx, uint32_t insn)
{
	/*debug("insn: %08x (%s)", insn, da(ctx->fn,function)->function_name);*/
	switch (insn_opcode(insn)) {
		case INSN_LABEL:
			g(cgen_label(ctx));
			return true;
		case INSN_CLAIM_RANGE:
			g(cgen_claim_range(ctx));
			return true;
		case INSN_NOP:
			if (!ARM_T2)
				cgen_arm(ARM_ALWAYS | ARM_NOP);
			else
				cgen_t1(T1_NOP);
			return true;
		case INSN_RET: {
			uint8_t pc = R_PCN;
			uint8_t lr = R_LR;
			g(cgen_mov_args(ctx, 0, ARM_ALWAYS, OP_SIZE_ADDRESS, false, &pc, &lr));
			return true;
		}
		case INSN_ARM_PUSH:
		case INSN_ARM_POP:
			g(cgen_arm_push_pop(ctx, insn_opcode(insn) == INSN_ARM_POP));
			return true;
		case INSN_ARM_VPUSH:
		case INSN_ARM_VPOP:
			g(cgen_arm_vpush_vpop(ctx, insn_opcode(insn) == INSN_ARM_VPOP));
			return true;
		case INSN_CALL:
			g(cgen_jmp(ctx, insn_jump_size(insn), true));
			return true;
		case INSN_CALL_INDIRECT:
			g(cgen_call_indirect(ctx));
			return true;
		case INSN_MOV:
			g(cgen_mov(ctx, insn_op_size(insn), false, insn_writes_flags(insn)));
			return true;
		case INSN_MOVSX:
			g(cgen_mov(ctx, insn_op_size(insn), true, insn_writes_flags(insn)));
			return true;
		case INSN_CMP:
			if (unlikely(insn_op_size(insn) != OP_SIZE_NATIVE))
				goto invalid_insn;
			g(cgen_cmp(ctx, false));
			return true;
		case INSN_CMN:
			if (unlikely(insn_op_size(insn) != OP_SIZE_NATIVE))
				goto invalid_insn;
			g(cgen_cmp(ctx, true));
			return true;
		case INSN_TEST:
			if (unlikely(insn_op_size(insn) != OP_SIZE_NATIVE))
				goto invalid_insn;
			g(cgen_test(ctx));
			return true;
		case INSN_ALU:
			if (unlikely(insn_op_size(insn) != OP_SIZE_NATIVE))
				goto invalid_insn;
			g(cgen_alu(ctx, insn_writes_flags(insn), insn_aux(insn)));
			return true;
		case INSN_ALU1:
			if (unlikely(insn_op_size(insn) != OP_SIZE_NATIVE))
				goto invalid_insn;
			g(cgen_alu1(ctx, insn_writes_flags(insn), insn_aux(insn)));
			return true;
		case INSN_ROT:
			if (unlikely(insn_op_size(insn) != OP_SIZE_NATIVE))
				goto invalid_insn;
			g(cgen_rot(ctx, insn_writes_flags(insn), insn_aux(insn)));
			return true;
		case INSN_MUL_L:
			if (unlikely(insn_op_size(insn) != OP_SIZE_NATIVE))
				goto invalid_insn;
			g(cgen_mul_l(ctx, insn_aux(insn)));
			return true;
		case INSN_MADD:
			if (unlikely(insn_op_size(insn) != OP_SIZE_NATIVE))
				goto invalid_insn;
			g(cgen_madd(ctx, insn_aux(insn)));
			return true;
		case INSN_CMOV:
			g(cgen_cmov(ctx, insn_op_size(insn), insn_aux(insn)));
			return true;
		case INSN_STP:
		case INSN_LDP:
			if (unlikely(insn_op_size(insn) != OP_SIZE_NATIVE))
				goto invalid_insn;
			g(cgen_ldp_stp(ctx, insn_opcode(insn) == INSN_LDP));
			return true;
		case INSN_MOV_MASK:
			if (unlikely(insn_op_size(insn) != OP_SIZE_NATIVE))
				goto invalid_insn;
			g(cgen_mov_mask(ctx, insn_aux(insn)));
			return true;
		case INSN_FP_LDC:
			g(cgen_fp_ldc(ctx, insn_op_size(insn), insn_aux(insn)));
			return true;
		case INSN_FP_CMP:
			g(cgen_fp_cmp(ctx, insn_op_size(insn)));
			return true;
		case INSN_FP_TO_INT_FLAGS:
			if (!ARM_T2)
				cgen_arm(ARM_ALWAYS | ARM_VMRS_NZCV_FPSCR);
			else
				cgen_t2(T2_VMRS_NZCV_FPSCR);
			return true;
		case INSN_FP_ALU:
			g(cgen_fp_alu(ctx, insn_op_size(insn), insn_aux(insn)));
			return true;
		case INSN_FP_ALU1:
			g(cgen_fp_alu1(ctx, insn_op_size(insn), insn_aux(insn)));
			return true;
		case INSN_FP_ALU3:
			g(cgen_fp_alu3(ctx, insn_op_size(insn), insn_aux(insn)));
			return true;
		case INSN_FP_TO_INT32:
			g(cgen_fp_to_int(ctx, insn_op_size(insn)));
			return true;
		case INSN_FP_FROM_INT32:
			g(cgen_fp_from_int(ctx, insn_op_size(insn)));
			return true;
		case INSN_FP_CVT:
			g(cgen_fp_cvt(ctx, insn_op_size(insn), insn_aux(insn)));
			return true;
		case INSN_JMP:
			g(cgen_jmp(ctx, insn_jump_size(insn), false));
			return true;
		case INSN_JMP_COND:
			g(cgen_jmp_cond(ctx, insn_aux(insn), insn_jump_size(insn)));
			return true;
		case INSN_JMP_INDIRECT:
			g(cgen_jmp_indirect(ctx));
			return true;
		invalid_insn:
		default:
			internal(file_line, "cgen_insn: invalid insn %08x", insn);
			return false;
	}
}
