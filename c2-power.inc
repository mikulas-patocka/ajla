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

#define		POWER_RC		0x00000001U
#define		POWER_OE		0x00000400U
#define		POWER_CMP_L		0x00200000U

#define		POWER_TRAP_UA		0x00200000U
#define		POWER_TRAP_UB		0x00400000U
#define		POWER_TRAP_E		0x00800000U
#define		POWER_TRAP_SA		0x01000000U
#define		POWER_TRAP_SB		0x02000000U


#define POWER_TDI		0x08000000U
#define POWER_TWI		0x0c000000U
#define POWER_VSEL		0x1000002aU
#define POWER_MULLI		0x1c000000U
#define POWER_SUBFIC		0x20000000U
#define POWER_CMPLI		0x28000000U
#define POWER_CMPI		0x2c000000U
#define POWER_ADDIC		0x30000000U
#define POWER_ADDIC_		0x34000000U
#define POWER_ADDI		0x38000000U
#define POWER_ADDIS		0x3c000000U
#define POWER_B_CLEAR		0x40800000U
#define POWER_BGE		0x40800000U
#define POWER_BLE		0x40810000U
#define POWER_BNE		0x40820000U
#define POWER_BNS		0x40830000U
#define POWER_B_SET		0x41800000U
#define POWER_BLT		0x41800000U
#define POWER_BGT		0x41810000U
#define POWER_BEQ		0x41820000U
#define POWER_BSO		0x41830000U
#define POWER_B			0x48000000U
#define POWER_BL		0x48000001U
#define POWER_CRNOR		0x4c000042U
#define POWER_CRANDC		0x4c000102U
#define POWER_CRXOR		0x4c000182U
#define POWER_CRNAND		0x4c0001c2U
#define POWER_CRAND		0x4c000202U
#define POWER_CREQV		0x4c000242U
#define POWER_CRORC		0x4c000342U
#define POWER_CROR		0x4c000382U
#define POWER_BLR		0x4e800020U
#define POWER_BCTR		0x4e800420U
#define POWER_BCTRL		0x4e800421U
#define POWER_RLWINM		0x54000000U
#define POWER_RLWNM		0x5c000000U
#define POWER_NOP		0x60000000U
#define POWER_ORI		0x60000000U
#define POWER_ORIS		0x64000000U
#define POWER_XORI		0x68000000U
#define POWER_XORIS		0x6c000000U
#define POWER_ANDI_		0x70000000U
#define POWER_ANDIS_		0x74000000U
#define POWER_RLDICL		0x78000000U
#define POWER_RLDICR		0x78000004U
#define POWER_RLDCL		0x78000010U
#define POWER_RLDCR		0x78000012U
#define POWER_CMP		0x7c000000U
#define POWER_TW		0x7c000008U
#define POWER_SUBFC		0x7c000010U
#define POWER_ADDC		0x7c000014U
#define POWER_ISEL		0x7c00001eU
#define POWER_ISELLT		0x7c00001eU
#define POWER_MFCR		0x7c000026U
#define POWER_LDX		0x7c00002aU
#define POWER_LWZX		0x7c00002eU
#define POWER_SLW		0x7c000030U
#define POWER_CNTLZW		0x7c000034U
#define POWER_SLD		0x7c000036U
#define POWER_AND		0x7c000038U
#define POWER_CMPL		0x7c000040U
#define POWER_SUBF		0x7c000050U
#define POWER_ISELGT		0x7c00005eU
#define POWER_CNTLZD		0x7c000074U
#define POWER_ANDC		0x7c000078U
#define POWER_TD		0x7c000088U
#define POWER_ISELEQ		0x7c00009eU
#define POWER_LBZX		0x7c0000aeU
#define POWER_NEG		0x7c0000d0U
#define POWER_ISELSO		0x7c0000deU
#define POWER_NOR		0x7c0000f8U
#define POWER_SUBFE		0x7c000110U
#define POWER_ADDE		0x7c000114U
#define POWER_MTCRF		0x7c000120U
#define POWER_STDX		0x7c00012aU
#define POWER_STWX		0x7c00012eU
#define POWER_BRW		0x7c000136U
#define POWER_MTVSRD		0x7c000166U
#define POWER_BRD		0x7c000176U
#define POWER_SUBFZE		0x7c000190U
#define POWER_ADDZE		0x7c000194U
#define POWER_STBX		0x7c0001aeU
#define POWER_BRH		0x7c0001b6U
#define POWER_MULLD		0x7c0001d2U
#define POWER_ADDME		0x7c0001d4U
#define POWER_MULLW		0x7c0001d6U
#define POWER_MODUD		0x7c000212U
#define POWER_MODUW		0x7c000216U
#define POWER_ADD		0x7c000214U
#define POWER_LXVX		0x7c000218U
#define POWER_LHZX		0x7c00022eU
#define POWER_EQV		0x7c000238U
#define POWER_XOR		0x7c000278U
#define POWER_LWAX		0x7c0002aaU
#define POWER_LHAX		0x7c0002aeU
#define POWER_POPCNTW		0x7c0002f4U
#define POWER_SETBC		0x7c000300U
#define POWER_SETBC_LT		0x7c000300U
#define POWER_STXVX		0x7c000318U
#define POWER_STHX		0x7c00032eU
#define POWER_ORC		0x7c000338U
#define POWER_SETBC_GE		0x7c000340U
#define POWER_OR		0x7c000378U
#define POWER_DIVDU		0x7c000392U
#define POWER_DIVWU		0x7c000396U
#define POWER_NAND		0x7c0003b8U
#define POWER_DIVD		0x7c0003d2U
#define POWER_DIVW		0x7c0003d6U
#define POWER_POPCNTD		0x7c0003f4U
#define POWER_LFSX		0x7c00042eU
#define POWER_SRW		0x7c000430U
#define POWER_CNTTZW		0x7c000434U
#define POWER_SRD		0x7c000436U
#define POWER_CNTTZD		0x7c000474U
#define POWER_LXSDX		0x7c000498U
#define POWER_LFDX		0x7c0004aeU
#define POWER_STFSX		0x7c00052eU
#define POWER_STXSDX		0x7c000598U
#define POWER_STFDX		0x7c0005aeU
#define POWER_MODSD		0x7c000612U
#define POWER_MODSW		0x7c000616U
#define POWER_SRAW		0x7c000630U
#define POWER_SRAD		0x7c000634U
#define POWER_LXSIHZX		0x7c00065aU
#define POWER_SRAWI		0x7c000670U
#define POWER_SRADI		0x7c000674U
#define POWER_EXTSH		0x7c000734U
#define POWER_STXSIHX		0x7c00075aU
#define POWER_EXTSB		0x7c000774U
#define POWER_EXTSW		0x7c0007b4U
#define POWER_SETBC_GT		0x7c010300U
#define POWER_SETBC_LE		0x7c010340U
#define POWER_MFXER		0x7c0102a6U
#define POWER_MTXER		0x7c0103a6U
#define POWER_SETBC_EQ		0x7c020300U
#define POWER_SETBC_NE		0x7c020340U
#define POWER_SETBC_SO		0x7c030300U
#define POWER_SETBC_NS		0x7c030340U
#define POWER_MFLR		0x7c0802a6U
#define POWER_MTLR		0x7c0803a6U
#define POWER_MFCTR		0x7c0902a6U
#define POWER_MTCTR		0x7c0903a6U
#define POWER_LWZ		0x80000000U
#define POWER_LBZ		0x88000000U
#define POWER_STW		0x90000000U
#define POWER_STWU		0x94000000U
#define POWER_STB		0x98000000U
#define POWER_STBU		0x9c000000U
#define POWER_LHZ		0xa0000000U
#define POWER_LHA		0xa8000000U
#define POWER_STH		0xb0000000U
#define POWER_STHU		0xb4000000U
#define POWER_LFS		0xc0000000U
#define POWER_STFS		0xd0000000U
#define POWER_LFD		0xc8000000U
#define POWER_STFD		0xd8000000U
#define POWER_LQ		0xe0000000U
#define POWER_LXSD		0xe4000002U
#define POWER_LD		0xe8000000U
#define POWER_LWA		0xe8000002U
#define POWER_FDIVS		0xec000024U
#define POWER_FSUBS		0xec000028U
#define POWER_FADDS		0xec00002aU
#define POWER_FSQRTS		0xec00002cU
#define POWER_FMULS		0xec000032U
#define POWER_FMSUBS		0xec000038U
#define POWER_FMADDS		0xec00003aU
#define POWER_FNMSUBS		0xec00003cU
#define POWER_FNMADDS		0xec00003eU
#define POWER_FCFIDS		0xec00069cU
#define POWER_XXLOR		0xf0000497U
#define POWER_XSCMPEQDP		0xf0000018U
#define POWER_XSCMPGTDP		0xf0000058U
#define POWER_XSMAXJDP		0xf0000480U
#define POWER_XSMINJDP		0xf00004c0U
#define POWER_XSCVHPDP		0xf010056cU
#define POWER_XSCVDPHP		0xf011056cU
#define POWER_LXV		0xf4000001U
#define POWER_STXSD		0xf4000002U
#define POWER_STXV		0xf4000005U
#define POWER_STD		0xf8000000U
#define POWER_STDU		0xf8000001U
#define POWER_STQ		0xf8000002U
#define POWER_FCMPU		0xfc000000U
#define POWER_XSADDQP		0xfc000008U
#define POWER_FRSP		0xfc000018U
#define POWER_FDIV		0xfc000024U
#define POWER_FSUB		0xfc000028U
#define POWER_FADD		0xfc00002aU
#define POWER_FSQRT		0xfc00002cU
#define POWER_FSEL		0xfc00002eU
#define POWER_FMUL		0xfc000032U
#define POWER_FMSUB		0xfc000038U
#define POWER_FMADD		0xfc00003aU
#define POWER_FNMSUB		0xfc00003cU
#define POWER_FNMADD		0xfc00003eU
#define POWER_FCMPO		0xfc000040U
#define POWER_XSMULQP		0xfc000048U
#define POWER_FNEG		0xfc000050U
#define POWER_XSCMPEQQP		0xfc000088U
#define POWER_FMR		0xfc000090U
#define POWER_XSCMPOQP		0xfc000108U
#define POWER_XSCMPGTQP		0xfc0001c8U
#define POWER_XSMADDQP		0xfc000308U
#define POWER_XSMSUBQP		0xfc000348U
#define POWER_XSNMADDQP		0xfc000388U
#define POWER_XSNMSUBQP		0xfc0003c8U
#define POWER_XSSUBQP		0xfc000408U
#define POWER_XSDIVQP		0xfc000448U
#define POWER_XSCMPUQP		0xfc000508U
#define POWER_FCTIDZ		0xfc00065eU
#define POWER_FCFID		0xfc00069cU
#define POWER_XSCVSDQP		0xfc0a0688U
#define POWER_XSNEGQP		0xfc100648U
#define POWER_XSCVQPSDZ		0xfc190688U

#define PREFIX_0		0x0400000000000000ULL
#define PREFIX_2		0x0600000000000000ULL

#define POWER_PADDI		(PREFIX_2 | POWER_ADDI)
#define POWER_PLBZ		(PREFIX_2 | POWER_LBZ)
#define POWER_PLHZ		(PREFIX_2 | POWER_LHZ)
#define POWER_PLWZ		(PREFIX_2 | POWER_LWZ)
#define POWER_PLD		(PREFIX_0 | 0xe4000000U)
#define POWER_PLHA		(PREFIX_2 | POWER_LHA)
#define POWER_PLWA		(PREFIX_0 | 0xa4000000U)
#define POWER_PSTB		(PREFIX_2 | POWER_STB)
#define POWER_PSTH		(PREFIX_2 | POWER_STH)
#define POWER_PSTW		(PREFIX_2 | POWER_STW)
#define POWER_PSTD		(PREFIX_0 | 0xf4000000U)

#define POWER_PLFS		(PREFIX_2 | POWER_LFS)
#define POWER_PLFD		(PREFIX_2 | POWER_LFD)
#define POWER_PSTFS		(PREFIX_2 | POWER_STFS)
#define POWER_PSTFD		(PREFIX_2 | POWER_STFD)

#define POWER_PLXV		(PREFIX_0 | 0xc8000000U)
#define POWER_PSTXV		(PREFIX_0 | 0xd8000000U)
#define POWER_PLXSD		(PREFIX_0 | 0xa8000000U)
#define POWER_PSTXSD		(PREFIX_0 | 0xb8000000U)

#define cgen_xform(mc, rt, ra, rb, flags) \
	cgen_four((mc) | ((uint32_t)(rt) << 21) | ((uint32_t)((ra) << 16)) | ((uint32_t)(rb) << 11) | (((uint32_t)(flags) & 1) * POWER_RC))

#define cgen_x4form(mc, rt, ra, rb, rc, flags) \
	cgen_four((mc) | ((uint32_t)(rt) << 21) | ((uint32_t)((ra) << 16)) | ((uint32_t)(rb) << 11) | ((uint32_t)(rc) << 6) | (((uint32_t)(flags) & 1) * POWER_RC))

#define cgen_dform(mc, rt, ra, imm) \
	cgen_four((mc) | ((uint32_t)(rt) << 21) | ((uint32_t)((ra) << 16)) | (uint16_t)(imm))

#define cgen_prefix(mc, rt, ra, imm)					\
do {									\
	uint64_t bias;							\
	if ((ctx->mcode_size & 63) == 60)				\
		cgen_four(POWER_NOP);					\
	bias = (ra) == R_PCN ? -ctx->mcode_size : 0;			\
	if ((ra) == R_PCN && !((int64_t)((imm) + bias) >= -0x200000000LL && (int64_t)((imm) + bias) < 0x200000000LL)) {\
		ctx->pc_relative_addressing_failed = true;		\
		return false;						\
	}								\
	cgen_four((mc) >> 32 | (uint32_t)((ra) == R_PCN) << 20 | ((((uint64_t)(imm) + bias) >> 16) & 0x3ffffU));\
	cgen_dform((uint32_t)(mc), (rt), (ra) == R_PCN ? 0 : (ra), (imm) + bias);\
} while (0)

static const uint8_t load_a1_mask[8] = { 0, 0, 0, 3, 0, 0, 3, 0 };
static const uint32_t load_a1[8] = { POWER_LBZ, POWER_LHZ, POWER_LWZ, POWER_LD, 0, POWER_LHA, POWER_LWA, 0 };
static const uint64_t load_a1p[8] = { POWER_PLBZ, POWER_PLHZ, POWER_PLWZ, POWER_PLD, 0, POWER_PLHA, POWER_PLWA, 0 };
static const uint32_t load_a2[8] = { POWER_LBZX, POWER_LHZX, POWER_LWZX, POWER_LDX, 0, POWER_LHAX, POWER_LWAX, 0 };

static const uint8_t store_a1_mask[8] = { 0, 0, 0, 3 };
static const uint32_t store_a1[4] = { POWER_STB, POWER_STH, POWER_STW, POWER_STD };
static const uint64_t store_a1p[4] = { POWER_PSTB, POWER_PSTH, POWER_PSTW, POWER_PSTD };
static const uint32_t store_a1u[4] = { POWER_STBU, POWER_STHU, POWER_STWU, POWER_STDU };
static const uint32_t store_a2[4] = { POWER_STBX, POWER_STHX, POWER_STWX, POWER_STDX };

static const uint32_t alu_imm[0x22] = {
	POWER_ADDI, POWER_ADDIS,
	POWER_ORI, POWER_ORIS,
	0, 0,
	0, 0,
	POWER_ANDI_, POWER_ANDIS_,
	0, 0,
	POWER_XORI, POWER_XORIS,
	0, 0,

	0, 0,
	0, 0,
	0, 0,
	0, 0,
	0, 0,
	0, 0,
	0, 0,
	0, 0,

	POWER_MULLI, 0,
};

static const uint32_t alu_reg[0x45] = {
	POWER_ADD, POWER_ADD, 1,
	POWER_OR, POWER_OR, 0,
	POWER_ADDE, POWER_ADDE, 1,
	POWER_SUBFE, POWER_SUBFE, 3,
	POWER_AND, POWER_AND, 0,
	POWER_SUBF, POWER_SUBF, 3,
	POWER_XOR, POWER_XOR, 0,
	0, 0, 0,

	POWER_ORC, POWER_ORC, 0,
	POWER_ANDC, POWER_ANDC, 0,
	POWER_EQV, POWER_EQV, 0,
	0, 0, 0,
	0, 0, 0,
	0, 0, 0,
	0, 0, 0,
	0, 0, 0,

	POWER_MULLW, POWER_MULLD, 1,
	0, 0, 0,
	0, 0, 0,
	POWER_DIVWU, POWER_DIVDU, 1,
	POWER_DIVW, POWER_DIVD, 1,
	POWER_MODUW, POWER_MODUD, 1,
	POWER_MODSW, POWER_MODSD, 1,
};

static const uint32_t jmp_cond[0x2c] = {
	POWER_BSO, POWER_BNS, POWER_BLT, POWER_BGE,
	POWER_BEQ, POWER_BNE, POWER_BLE, POWER_BGT,
	POWER_BLT, POWER_BGE, 0, 0,
	POWER_BLT, POWER_BGE, POWER_BLE, POWER_BGT,
	0, 0, 0, 0,
	0, 0, 0, 0,
	0, 0, 0, 0,
	0, 0, 0, 0,

	0, 0, POWER_BLT, POWER_BGE,
	POWER_BEQ, POWER_BNE, POWER_BLE, POWER_BGT,
	0, 0, POWER_BSO, POWER_BNS,
};

static const uint32_t setbc_cond[0x2c] = {
	POWER_SETBC_SO, POWER_SETBC_NS, POWER_SETBC_LT, POWER_SETBC_GE,
	POWER_SETBC_EQ, POWER_SETBC_NE, POWER_SETBC_LE, POWER_SETBC_GT,
	POWER_SETBC_LT, POWER_SETBC_GE, 0, 0,
	POWER_SETBC_LT, POWER_SETBC_GE, POWER_SETBC_LE, POWER_SETBC_GT,
	0, 0, 0, 0,
	0, 0, 0, 0,
	0, 0, 0, 0,
	0, 0, 0, 0,

	0, 0, POWER_SETBC_LT, POWER_SETBC_GE,
	POWER_SETBC_EQ, POWER_SETBC_NE, POWER_SETBC_LE, POWER_SETBC_GT,
	0, 0, POWER_SETBC_SO, POWER_SETBC_NS,
};

static const int8_t cr_cond[0x2c] = {
	0x23, 0x03, 0x20, 0x00,
	0x22, 0x02, 0x01, 0x21,
	0x20, 0x00, -1, -1,
	0x20, 0x00, 0x01, 0x21,
	-1, -1, -1, -1,
	-1, -1, -1, -1,
	-1, -1, -1, -1,
	-1, -1, -1, -1,

	-1, -1, 0x20, 0x00,
	0x22, 0x02, 0x01, 0x21,
	-1, -1, 0x23, 0x03,
};

static const uint32_t trap_cond[0x10] = {
	0, 0, POWER_TRAP_UB, POWER_TRAP_UA | POWER_TRAP_E,
	POWER_TRAP_E, POWER_TRAP_UA | POWER_TRAP_UB, POWER_TRAP_UB | POWER_TRAP_E, POWER_TRAP_UA,
	0, 0, 0, 0,
	POWER_TRAP_SB, POWER_TRAP_E | POWER_TRAP_SA, POWER_TRAP_SB | POWER_TRAP_E, POWER_TRAP_SA,
};

static bool attr_w cgen_gr_to_cr(struct codegen_context *ctx, unsigned cr, unsigned gr)
{
	if (ctx) {
		cgen_dform(POWER_CMPLI, R_CG_CR_SCRATCH & 31, gr, 0);
		cgen_xform(POWER_CRNOR, cr, (R_CG_CR_SCRATCH + 2) & 31, (R_CG_CR_SCRATCH + 2) & 31, 0);
	}
	return true;
}

static bool attr_w cgen_cr_to_gr(struct codegen_context *ctx, unsigned gr, unsigned cr, int i)
{
	if (ctx) {
		if (cpu_test_feature(CPU_FEATURE_v31) && i == 1) {
			cgen_xform(POWER_SETBC, gr, cr & 31, 0, 0);
		} else if (cpu_test_feature(CPU_FEATURE_v203)) {
			cgen_dform(POWER_ADDI, gr, 0, i);
			if (gr == R_0) {
				cgen_x4form(POWER_ISEL, gr, 0, gr, cr & 31, 0);
				cgen_dform(POWER_XORI, gr, gr, 1);
			} else {
				cgen_x4form(POWER_ISEL, gr, gr, R_ZERO, cr & 31, 0);
			}
		} else {
			cgen_dform(POWER_ADDI, gr, 0, 0);
			cgen_dform(POWER_B_CLEAR, 0, cr & 31, 8);
			cgen_dform(POWER_ADDI, gr, 0, i);
		}
	}
	return true;
}

static bool attr_w cgen_moves(struct codegen_context *ctx, unsigned size, bool sx, const uint8_t *arg1, const uint8_t *arg2)
{
	uint32_t mc;
	uint64_t mc64;
	int64_t imm;
	uint8_t z = R_ZERO;
	uint8_t scr = R_CG_SCRATCH;
	if (size >= OP_SIZE_NATIVE)
		sx = false;
	if (reg_is_cr(arg1[0])) {
		if (reg_is_cr(arg2[0])) {
			if (ctx)
				cgen_xform(POWER_CROR, arg1[0] & 31, arg2[0] & 31, arg2[0] & 31, 0);
			return true;
		}
		if (arg2[0] < 32) {
			g(cgen_gr_to_cr(ctx, arg1[0], arg2[0]));
			return true;
		}
		if (arg2[0] == ARG_IMM) {
			imm = get_imm(&arg2[1]);
			if (unlikely((imm & ~1) != 0))
				goto invl;
			mc = imm ? POWER_CREQV : POWER_CRXOR;
			if (ctx)
				cgen_xform(mc, arg1[0] & 31, arg1[0] & 31, arg1[0] & 31, 0);
			return true;
		}
		g(cgen_moves(ctx, size, sx, &scr, arg2));
		g(cgen_gr_to_cr(ctx, arg1[0], R_CG_SCRATCH));
		return true;
	}
	if (reg_is_cr(arg2[0])) {
		if (arg1[0] < 32) {
			g(cgen_cr_to_gr(ctx, arg1[0], arg2[0], 1));
			return true;
		}
		g(cgen_cr_to_gr(ctx, R_CG_SCRATCH, arg2[0], 1));
		arg2 = &scr;
	}
	if (arg1[0] < 32) {
		if (arg2[0] < 32) {
			if (unlikely(size == OP_SIZE_NATIVE)) {
				if (ctx)
					cgen_xform(POWER_OR, arg2[0], arg1[0], arg2[0], false);
				return true;
			}
			if (sx) {
				switch (size) {
					case OP_SIZE_1:	mc = POWER_EXTSB; break;
					case OP_SIZE_2:	mc = POWER_EXTSH; break;
					case OP_SIZE_4:	mc = POWER_EXTSW; break;
					default:	goto invl;
				}
			} else {
				switch (size) {
					case OP_SIZE_1:	mc = POWER_RLWINM | 0x063eU; break;
					case OP_SIZE_2: mc = POWER_RLWINM | 0x043eU; break;
					case OP_SIZE_4:	mc = POWER_RLDICL | 0x0020U; break;
					default:	goto invl;
				}
			}
			if (ctx)
				cgen_xform(mc, arg2[0], arg1[0], 0, false);
			return true;
		}
		if (arg2[0] == R_CTR && size == OP_SIZE_NATIVE) {
			mc = POWER_MFCTR;
			mc |= (uint32_t)arg1[0] << 21;
			if (ctx)
				cgen_four(mc);
			return true;
		}
		if (arg2[0] == R_LR && size == OP_SIZE_NATIVE) {
			mc = POWER_MFLR;
			mc |= (uint32_t)arg1[0] << 21;
			if (ctx)
				cgen_four(mc);
			return true;
		}
		if (arg2[0] == R_CR && size == OP_SIZE_NATIVE) {
			mc = POWER_MFCR;
			mc |= (uint32_t)arg1[0] << 21;
			if (ctx)
				cgen_four(mc);
			return true;
		}
		if (arg2[0] == ARG_IMM) {
			imm = get_imm(&arg2[1]);
			if (imm >= -0x8000 && imm < 0x8000) {
				if (ctx)
					cgen_dform(POWER_ADDI, arg1[0], 0, imm);
				return true;
			}
			if (!(imm & 0xffffULL) && imm >= -0x80000000LL && imm < 0x80000000LL) {
				if (ctx)
					cgen_dform(POWER_ADDIS, arg1[0], 0, (uint64_t)imm >> 16);
				return true;
			}
			if (cpu_test_feature(CPU_FEATURE_v31) && imm >= -0x200000000LL && imm < 0x200000000LL) {
				if (ctx)
					cgen_prefix(POWER_PADDI, arg1[0], 0, imm);
				return true;
			}
			goto invl;
		}
		if (arg2[0] == ARG_ADDRESS_1 && arg2[1] <= R_PCN) {
			imm = get_imm(&arg2[2]);
			if (imm >= -0x8000 && imm < 0x8000 && !(imm & load_a1_mask[size + (unsigned)sx * 4]) && arg2[1] != R_PCN) {
				mc = load_a1[size + (unsigned)sx * 4];
				if (unlikely(!mc))
					goto invl;
				if (ctx)
					cgen_dform(mc, arg1[0], arg2[1], imm);
				return true;
			}
			if (cpu_test_feature(CPU_FEATURE_v31) && imm >= -0x200000000LL && imm < 0x200000000LL) {
				mc64 = load_a1p[size + (unsigned)sx * 4];
				if (unlikely(!mc64))
					goto invl;
				if (ctx)
					cgen_prefix(mc64, arg1[0], arg2[1], imm);
				return true;
			}
			goto invl;
		}
		if (arg2[0] == ARG_ADDRESS_2 && arg2[1] < 32 && arg2[2] < 32) {
			mc = load_a2[size + (unsigned)sx * 4];
			if (unlikely(!mc))
				goto invl;
			imm = get_imm(&arg2[3]);
			if (imm)
				goto invl;
			if (ctx)
				cgen_xform(mc, arg1[0], arg2[1], arg2[2], false);
			return true;
		}
	}
	if (unlikely(sx))
		goto invl;
	if (arg2[0] == ARG_IMM) {
		imm = get_imm(&arg2[1]);
		if (unlikely(imm != 0))
			goto invl;
		arg2 = &z;
	}
	if (arg1[0] == R_CTR && arg2[0] < 32 && size == OP_SIZE_NATIVE) {
		mc = POWER_MTCTR;
		mc |= (uint32_t)arg2[0] << 21;
		if (ctx)
			cgen_four(mc);
		return true;
	}
	if (arg1[0] == R_LR && arg2[0] < 32 && size == OP_SIZE_NATIVE) {
		mc = POWER_MTLR;
		mc |= (uint32_t)arg2[0] << 21;
		if (ctx)
			cgen_four(mc);
		return true;
	}
	if (arg1[0] == R_CR && arg2[0] < 32 && size == OP_SIZE_NATIVE) {
		mc = POWER_MTCRF;
		mc |= 0x8 << 12;
		mc |= (uint32_t)arg2[0] << 21;
		if (ctx)
			cgen_four(mc);
		mc = POWER_MTCRF;
		mc |= 0x10 << 12;
		mc |= (uint32_t)arg2[0] << 21;
		if (ctx)
			cgen_four(mc);
		mc = POWER_MTCRF;
		mc |= 0x20 << 12;
		mc |= (uint32_t)arg2[0] << 21;
		if (ctx)
			cgen_four(mc);
		return true;
	}
	if (arg2[0] < 32) {
		if (arg1[0] == ARG_ADDRESS_1 && arg1[1] <= R_PCN) {
			imm = get_imm(&arg1[2]);
			if (imm >= -0x8000 && imm < 0x8000 && !(imm & store_a1_mask[size]) && arg1[1] != R_PCN) {
				mc = store_a1[size];
				if (ctx)
					cgen_dform(mc, arg2[0], arg1[1], imm);
				return true;
			}
			if (cpu_test_feature(CPU_FEATURE_v31) && imm >= -0x200000000LL && imm < 0x200000000LL) {
				mc64 = store_a1p[size];
				if (ctx)
					cgen_prefix(mc64, arg2[0], arg1[1], imm);
				return true;
			}
			goto invl;
		}
		if (arg1[0] == ARG_ADDRESS_1_PRE_I && arg1[1] < 32) {
			imm = get_imm(&arg1[2]);
			if (imm >= -0x8000 && imm < 0x8000 && !(imm & store_a1_mask[size])) {
				mc = store_a1u[size];
				if (ctx)
					cgen_dform(mc, arg2[0], arg1[1], imm);
				return true;
			}
			goto invl;
		}
		if (arg1[0] == ARG_ADDRESS_2 && arg1[1] < 32 && arg1[2] < 32) {
			mc = store_a2[size];
			imm = get_imm(&arg1[3]);
			if (imm)
				goto invl;
			if (ctx)
				cgen_xform(mc, arg2[0], arg1[1], arg1[2], false);
			return true;
		}
	}
	if (reg_is_fp(arg1[0]) && size == OP_SIZE_16) {
		if (unlikely(arg2[0] == ARG_ADDRESS_1) && arg2[1] <= R_PCN) {
			imm = get_imm(&arg2[2]);
			if (imm >= -0x8000 && imm < 0x8000 && !(imm & 15) && arg2[1] != R_PCN) {
				mc = POWER_LXV;
				mc |= (arg1[0] & 32) >> 2;
				if (ctx)
					cgen_dform(mc, arg1[0] & 31, arg2[1], imm);
				return true;
			}
			if (cpu_test_feature(CPU_FEATURE_v31) && imm >= -0x200000000LL && imm < 0x200000000LL) {
				mc64 = POWER_PLXV;
				mc64 |= (arg1[0] & 32) >> 5 << 26;
				if (ctx)
					cgen_prefix(mc64, arg1[0] & 31, arg2[1], imm);
				return true;
			}
			goto invl;
		}
		if (unlikely(arg2[0] == ARG_ADDRESS_2) && arg2[1] < 32 && arg2[2] < 32) {
			imm = get_imm(&arg2[3]);
			if (imm)
				goto invl;
			mc = POWER_LXVX;
			if (ctx)
				cgen_xform(mc, arg1[0] & 31, arg2[1], arg2[2], !!(arg1[0] & 32));
			return true;
		}
	}
	if (reg_is_fp(arg2[0]) && size == OP_SIZE_16) {
		if (unlikely(arg1[0] == ARG_ADDRESS_1) && arg1[1] <= R_PCN) {
			imm = get_imm(&arg1[2]);
			if (imm >= -0x8000 && imm < 0x8000 && !(imm & 15) && arg1[1] != R_PCN) {
				mc = POWER_STXV;
				mc |= (arg2[0] & 32) >> 2;
				if (ctx)
					cgen_dform(mc, arg2[0] & 31, arg1[1], imm);
				return true;
			}
			if (cpu_test_feature(CPU_FEATURE_v31) && imm >= -0x200000000LL && imm < 0x200000000LL) {
				mc64 = POWER_PSTXV;
				mc64 |= (arg2[0] & 32) >> 5 << 26;
				if (ctx)
					cgen_prefix(mc64, arg2[0] & 31, arg1[1], imm);
				return true;
			}
			goto invl;
		}
		if (unlikely(arg1[0] == ARG_ADDRESS_2) && arg1[1] < 32 && arg1[2] < 32) {
			imm = get_imm(&arg1[3]);
			if (imm)
				goto invl;
			mc = POWER_STXVX;
			if (ctx)
				cgen_xform(mc, arg2[0] & 31, arg1[1], arg1[2], !!(arg2[0] & 32));
			return true;
		}
	}
	if (reg_is_fp(arg1[0]) && size == OP_SIZE_2) {
		uint8_t a2;
		if (unlikely(arg2[0] == ARG_ADDRESS_1) && arg2[1] < 32) {
			imm = get_imm(&arg2[2]);
			if (imm)
				goto invl;
			a2 = 0;
		} else if (unlikely(arg2[0] == ARG_ADDRESS_2) && arg2[1] < 32 && arg2[2] < 32) {
			imm = get_imm(&arg2[3]);
			if (imm)
				goto invl;
			a2 = arg2[2];
		} else {
			goto invl;
		}
		if (ctx)
			cgen_xform(POWER_LXSIHZX, arg1[0] & 31, a2, arg2[1], !!(arg1[0] & 32));
		return true;
	}
	if (reg_is_fp(arg2[0]) && size == OP_SIZE_2) {
		uint8_t a2;
		if (unlikely(arg1[0] == ARG_ADDRESS_1) && arg1[1] < 32) {
			imm = get_imm(&arg1[2]);
			if (imm)
				goto invl;
			a2 = 0;
		} else if (unlikely(arg1[0] == ARG_ADDRESS_2) && arg1[1] < 32 && arg1[2] < 32) {
			imm = get_imm(&arg1[3]);
			if (imm)
				goto invl;
			a2 = arg1[2];
		} else {
			goto invl;
		}
		if (ctx)
			cgen_xform(POWER_STXSIHX, arg2[0] & 31, a2, arg1[1], !!(arg2[0] & 32));
		return true;
	}
	if (reg_is_vs(arg1[0]) && size == OP_SIZE_8) {
		if (unlikely(arg2[0] == ARG_ADDRESS_1) && arg2[1] <= R_PCN) {
			imm = get_imm(&arg2[2]);
			if (imm >= -0x8000 && imm < 0x8000 && !(imm & 3) && arg2[1] != R_PCN) {
				mc = POWER_LXSD;
				if (ctx)
					cgen_dform(mc, arg1[0] & 31, arg2[1], imm);
				return true;
			}
			if (cpu_test_feature(CPU_FEATURE_v31) && imm >= -0x200000000LL && imm < 0x200000000LL) {
				mc64 = POWER_PLXSD;
				if (ctx)
					cgen_prefix(mc64, arg1[0] & 31, arg2[1], imm);
				return true;
			}
			goto invl;
		}
		if (unlikely(arg2[0] == ARG_ADDRESS_2) && arg2[1] < 32 && arg2[2] < 32) {
			imm = get_imm(&arg2[3]);
			if (imm)
				goto invl;
			mc = POWER_LXSDX;
			if (ctx)
				cgen_xform(mc, arg1[0] & 31, arg2[1], arg2[2], false);
			return true;
		}
	}
	if (reg_is_vs(arg2[0]) && size == OP_SIZE_8) {
		if (unlikely(arg1[0] == ARG_ADDRESS_1) && arg1[1] <= R_PCN) {
			imm = get_imm(&arg1[2]);
			if (imm >= -0x8000 && imm < 0x8000 && !(imm & 3) && arg1[1] != R_PCN) {
				mc = POWER_STXSD;
				if (ctx)
					cgen_dform(mc, arg2[0] & 31, arg1[1], imm);
				return true;
			}
			if (cpu_test_feature(CPU_FEATURE_v31) && imm >= -0x200000000LL && imm < 0x200000000LL) {
				mc64 = POWER_PSTXSD;
				if (ctx)
					cgen_prefix(mc64, arg2[0] & 31, arg1[1], imm);
				return true;
			}
			goto invl;
		}
		if (unlikely(arg1[0] == ARG_ADDRESS_2) && arg1[1] < 32 && arg2[1] < 32) {
			imm = get_imm(&arg1[3]);
			if (imm)
				goto invl;
			mc = POWER_STXSDX;
			if (ctx)
				cgen_xform(mc, arg2[0] & 31, arg1[1], arg1[2], false);
			return true;
		}
	}
	if (reg_is_fp(arg1[0]) && arg2[0] < 32 && size == OP_SIZE_8) {
		mc = POWER_MTVSRD;
		mc |= (arg1[0] & 32) >> 5;
		if (ctx)
			cgen_xform(mc, arg1[0] & 31, arg2[0], 0, false);
		return true;
	}
	if (reg_is_fp(arg1[0]) && !reg_is_vs(arg1[0]) && (size == OP_SIZE_4 || size == OP_SIZE_8)) {
		if (unlikely(arg2[0] == ARG_ADDRESS_1) && arg2[1] <= R_PCN) {
			imm = get_imm(&arg2[2]);
			if (imm >= -0x8000 && imm < 0x8000 && arg2[1] != R_PCN) {
				mc = size == OP_SIZE_4 ? POWER_LFS : POWER_LFD;
				if (ctx)
					cgen_dform(mc, arg1[0] & 31, arg2[1], imm);
				return true;
			}
			if (cpu_test_feature(CPU_FEATURE_v31) && imm >= -0x200000000LL && imm < 0x200000000LL) {
				mc64 = size == OP_SIZE_4 ? POWER_PLFS : POWER_PLFD;
				if (ctx)
					cgen_prefix(mc64, arg1[0] & 31, arg2[1], imm);
				return true;
			}
			goto invl;
		}
		if (unlikely(arg2[0] == ARG_ADDRESS_2) && arg2[1] < 32 && arg2[2] < 32) {
			imm = get_imm(&arg2[3]);
			if (imm)
				goto invl;
			mc = size == OP_SIZE_4 ? POWER_LFSX : POWER_LFDX;
			if (ctx)
				cgen_xform(mc, arg1[0] & 31, arg2[1], arg2[2], false);
			return true;
		}
	}
	if (reg_is_fp(arg2[0]) && !reg_is_vs(arg2[0]) && (size == OP_SIZE_4 || size == OP_SIZE_8)) {
		if (unlikely(arg1[0] == ARG_ADDRESS_1) && arg1[1] <= R_PCN) {
			imm = get_imm(&arg1[2]);
			if (imm >= -0x8000 && imm < 0x8000 && arg1[1] != R_PCN) {
				mc = size == OP_SIZE_4 ? POWER_STFS : POWER_STFD;
				if (ctx)
					cgen_dform(mc, arg2[0] & 31, arg1[1], imm);
				return true;
			}
			if (cpu_test_feature(CPU_FEATURE_v31) && imm >= -0x200000000LL && imm < 0x200000000LL) {
				mc64 = size == OP_SIZE_4 ? POWER_PSTFS : POWER_PSTFD;
				if (ctx)
					cgen_prefix(mc64, arg2[0] & 31, arg1[1], imm);
				return true;
			}
			goto invl;
		}
		if (unlikely(arg1[0] == ARG_ADDRESS_2) && arg1[1] < 32 && arg1[2] < 32) {
			imm = get_imm(&arg1[3]);
			if (imm)
				goto invl;
			mc = size == OP_SIZE_4 ? POWER_STFSX : POWER_STFDX;
			if (ctx)
				cgen_xform(mc, arg2[0] & 31, arg1[1], arg1[2], false);
			return true;
		}
	}
	if (reg_is_fp(arg1[0]) && !reg_is_vs(arg1[0]) && reg_is_fp(arg2[0]) && !reg_is_vs(arg2[0]) && (size == OP_SIZE_4 || size == OP_SIZE_8)) {
		mc = POWER_FMR;
		if (ctx)
			cgen_xform(mc, arg1[0] & 31, 0, arg2[0] & 31, false);
		return true;
	}
	if (reg_is_vs(arg1[0]) && reg_is_vs(arg2[0])) {
		mc = POWER_XXLOR;
		if (ctx)
			cgen_xform(mc, arg1[0] & 31, arg2[0] & 31, arg2[0] & 31, false);
		return true;
	}

invl:
	if (ctx)
		internal(file_line, "cgen_moves: invalid arguments %u, %02x, %02x", size, arg1[0], arg2[0]);
	return false;
}

static bool attr_w cgen_mov(struct codegen_context *ctx, unsigned size)
{
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	ctx->code_position = arg2 + arg_size(*arg2);

	return cgen_moves(ctx, size, false, arg1, arg2);
}

static bool attr_w cgen_movsx(struct codegen_context *ctx, unsigned size)
{
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	ctx->code_position = arg2 + arg_size(*arg2);

	return cgen_moves(ctx, size, true, arg1, arg2);
}

static bool attr_w cgen_cmp(struct codegen_context *ctx, unsigned size, unsigned writes_flags)
{
	uint8_t cr_scratch = R_CG_CR_SCRATCH;
	uint32_t mc;
	int64_t imm;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	ctx->code_position = arg2 + arg_size(*arg2);

	if (reg_is_cr(arg1[0])) {
		if (arg2[0] == ARG_IMM) {
			imm = get_imm(&arg2[1]);
			if (imm)
				goto invl;
			cgen_xform(POWER_CRNOR, R_CR2 & 31, arg1[0] & 31, arg1[0] & 31, 0);
			return true;
		}
		if (arg2[0] < 32) {
			g(cgen_gr_to_cr(ctx, cr_scratch, arg2[0]));
			arg2 = &cr_scratch;
		}
		if (reg_is_cr(arg2[0])) {
			cgen_xform(POWER_CREQV, R_CR2 & 31, arg1[0] & 31, arg2[0] & 31, 0);
			return true;
		}
	}

	if (unlikely(arg1[0] >= 32))
		goto invl;

	if (arg2[0] == ARG_IMM) {
		imm = get_imm(&arg2[1]);
		mc = writes_flags == 1 ? POWER_CMPI : POWER_CMPLI;
		if (size == OP_SIZE_8)
			mc |= POWER_CMP_L;
		cgen_dform(mc, 0, arg1[0], imm);
		return true;
	} else if (arg2[0] < 32) {
		mc = writes_flags == 1 ? POWER_CMP : POWER_CMPL;
		if (size == OP_SIZE_8)
			mc |= POWER_CMP_L;
		cgen_xform(mc, 0, arg1[0], arg2[0], false);
		return true;
	}

invl:
	internal(file_line, "cgen_cmp: invalid arguments %u, %02x, %02x, %u", size, *arg1, *arg2, writes_flags);
	return false;
}

static bool attr_w cgen_cmp_trap(struct codegen_context *ctx, unsigned size, unsigned aux)
{
	uint32_t mc;
	int64_t imm;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	ctx->code_position = arg2 + arg_size(*arg2);
	if (unlikely(arg1[0] >= 32) || unlikely(aux >= 0x10))
		goto invl;
	g(cgen_trap(ctx, cget_four(ctx)));
	if (arg2[0] == ARG_IMM) {
		imm = get_imm(&arg2[1]);
		mc = size == OP_SIZE_4 ? POWER_TWI : POWER_TDI;
		mc |= trap_cond[aux];
		cgen_dform(mc, 0, arg1[0], imm);
		return true;
	} else if (arg2[0] < 32) {
		mc = size == OP_SIZE_4 ? POWER_TW : POWER_TD;
		mc |= trap_cond[aux];
		cgen_xform(mc, 0, arg1[0], arg2[0], false);
		return true;
	}

invl:
	internal(file_line, "cgen_cmp_trap: invalid arguments %u, %02x, %02x, %u", size, *arg1, *arg2, aux);
	return false;
}

static bool attr_w cgen_test(struct codegen_context *ctx)
{
	uint8_t cr_scratch = R_CG_CR_SCRATCH;
	int64_t imm;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	ctx->code_position = arg2 + arg_size(*arg2);

	if (reg_is_cr(arg1[0])) {
		if (arg2[0] < 32) {
			g(cgen_gr_to_cr(ctx, cr_scratch, arg2[0]));
			arg2 = &cr_scratch;
		}
		if (reg_is_cr(arg2[0])) {
			cgen_xform(POWER_CRNAND, R_CR2 & 31, arg1[0] & 31, arg2[0] & 31, 0);
			return true;
		}
	}

	if (unlikely(arg1[0] >= 32))
		goto invl;

	if (arg2[0] == ARG_IMM) {
		imm = get_imm(&arg2[1]);
		if (imm >= 0 && imm < 0x10000) {
			cgen_dform(POWER_ANDI_, arg1[0], R_CG_SCRATCH, imm);
			return true;
		}
		if (imm & 0xffff)
			goto invl;
		if (likely(imm >= 0LL) && likely(imm < 0x100000000LL)) {
			cgen_dform(POWER_ANDIS_, arg1[0], R_CG_SCRATCH, (uint64_t)imm >> 16);
			return true;
		}
		goto invl;
	} else if (arg2[0] < 32) {
		cgen_xform(POWER_AND, arg1[0], R_CG_SCRATCH, arg2[0], 1);
		return true;
	}

invl:
	internal(file_line, "cgen_test: invalid arguments %02x, %02x", *arg1, *arg2);
	return false;
}

static bool attr_w cgen_alus(struct codegen_context *ctx, unsigned size, unsigned alu, uint8_t *arg1, uint8_t *arg2, uint8_t *arg3, unsigned writes_flags)
{
	uint32_t mc;
	int64_t imm;

	if (likely(arg1[0] < 32) && unlikely(arg2[0] == R_PCN) && likely(arg3[0] == ARG_IMM)) {
		imm = get_imm(&arg3[1]);
		cgen_prefix(POWER_PADDI, arg1[0], R_PCN, imm);
		return true;
	}

	if (reg_is_cr(arg1[0]) || reg_is_cr(arg2[0]) || reg_is_cr(arg3[0])) {
		uint8_t cr_scratch = R_CG_CR_SCRATCH;
		if (arg1[0] < 32) {
			g(cgen_alus(ctx, size, alu, &cr_scratch, arg2, arg3, writes_flags));
			g(cgen_cr_to_gr(ctx, arg1[0], R_CG_CR_SCRATCH, 1));
			return true;
		}
		if (arg2[0] < 32) {
			g(cgen_gr_to_cr(ctx, R_CG_CR_SCRATCH, arg2[0]));
			g(cgen_alus(ctx, size, alu, arg1, &cr_scratch, arg3, writes_flags));
			return true;
		}
		if (arg3[0] < 32) {
			g(cgen_gr_to_cr(ctx, R_CG_CR_SCRATCH, arg3[0]));
			g(cgen_alus(ctx, size, alu, arg1, arg2, &cr_scratch, writes_flags));
			return true;
		}
		if (!reg_is_cr(arg2[0]))
			goto invl;
		if (alu == ALU_AND && arg3[0] == ARG_IMM) {
			imm = get_imm(&arg3[1]);
			if (unlikely(imm != 1))
				goto invl;
			if (unlikely(arg1[0] != arg2[0]))
				cgen_xform(POWER_CROR, arg1[0] & 31, arg2[0] & 31, arg2[0] & 31, 0);
			goto wf;
		}
		if (alu == ALU_XOR && arg3[0] == ARG_IMM) {
			imm = get_imm(&arg3[1]);
			if (unlikely(imm != 1))
				goto invl;
			cgen_xform(POWER_CRNOR, arg1[0] & 31, arg2[0] & 31, arg2[0] & 31, 0);
			goto wf;
		}
		if (!reg_is_cr(arg3[0]))
			goto invl;
		switch (alu) {
			case ALU_OR:	mc = POWER_CROR; break;
			case ALU_AND:	mc = POWER_CRAND; break;
			case ALU_XOR:	mc = POWER_CRXOR; break;
			case ALU_ORN:	mc = POWER_CRORC; break;
			case ALU_ANDN:	mc = POWER_CRANDC; break;
			case ALU_XORN:	mc = POWER_CREQV; break;
			default:	goto invl;
		}
		cgen_xform(mc, arg1[0] & 31, arg2[0] & 31, arg3[0] & 31, 0);
wf:
		if (unlikely(writes_flags)) {
			cgen_xform(POWER_CRNOR, R_CR2 & 31, arg1[0] & 31, arg1[0] & 31, 0);
		}
		return true;
	}

	if (unlikely(arg1[0] >= 32) || unlikely(arg2[0] >= 32))
		goto invl;

	if (arg3[0] == ARG_IMM) {
		bool shifted = false;
		imm = get_imm(&arg3[1]);
		if (!imm && (alu == ALU_ADC || alu == ALU_SBB)) {
			mc = alu == ALU_ADC ? POWER_ADDZE : POWER_ADDME;
			if (writes_flags & 1) {
				cgen_four(POWER_MFXER | ((uint32_t)R_CG_SCRATCH << 21));
				cgen_dform(POWER_ANDIS_, R_CG_SCRATCH, R_CG_SCRATCH, 0x2004U);
				cgen_four(POWER_MTXER | ((uint32_t)R_CG_SCRATCH << 21));
				mc |= POWER_OE;
			}
			cgen_xform(mc, arg1[0], arg2[0], 0, writes_flags);
			return true;
		}
		if (unlikely(writes_flags != (alu == ALU_AND)))
			goto invl;
		if (alu == ALU_SUB) {
			imm = -(uint64_t)imm;
			alu = ALU_ADD;
		}
		if (alu == ALU_MUL && size == OP_SIZE_8)
			goto invl;
		switch (alu) {
			case ALU_ADD:
				if (likely(imm >= -0x8000) && likely(imm < 0x8000))
					break;
				if (!(imm & 0xffff) && likely(imm >= -0x80000000LL) && likely(imm < 0x80000000LL)) {
					shifted = true;
					break;
				}
				if (cpu_test_feature(CPU_FEATURE_v31) && imm >= -0x200000000LL && imm < 0x200000000LL) {
					cgen_prefix(POWER_PADDI, arg1[0], arg2[0], imm);
					return true;
				}
				goto invl;
			case ALU_MUL:
				if (likely(imm >= -0x8000) && likely(imm < 0x8000))
					break;
				goto invl;
			case ALU_AND:
			case ALU_OR:
			case ALU_XOR:
				if (likely(imm >= 0) && likely(imm < 0x10000))
					break;
				if (imm & 0xffff)
					goto invl;
				if (likely(imm >= 0LL) && likely(imm < 0x100000000LL)) {
					shifted = true;
					break;
				}
				goto invl;
			default:
				goto invl;
		}
		if (unlikely(alu * 2 + (unsigned)shifted >= n_array_elements(alu_imm)))
			goto invl;
		mc = alu_imm[alu * 2 + (unsigned)shifted];
		if (unlikely(!mc))
			goto invl;
		if (shifted)
			imm = (uint64_t)imm >> 16;
		if (alu == ALU_ADD || alu == ALU_MUL)
			cgen_dform(mc, arg1[0], arg2[0], imm);
		else
			cgen_dform(mc, arg2[0], arg1[0], imm);
		return true;
	}
	if (arg3[0] < 32) {
		int flag;
		if (unlikely(alu * 3 + 2 >= n_array_elements(alu_reg)))
			goto invl;
		mc = alu_reg[alu * 3 + (size == OP_SIZE_8)];
		flag = alu_reg[alu * 3 + 2];
		if (unlikely(!mc))
			goto invl;
		if (writes_flags & 2) {
			switch (alu) {
				case ALU_ADD:	mc = POWER_ADDC; break;
				case ALU_SUB:	mc = POWER_SUBFC; break;
				case ALU_ADC:
				case ALU_SBB:	break;
				default:	goto invl;
			}
		}
		if (flag & 1 && writes_flags & 1) {
			if (alu == ALU_ADC || alu == ALU_SBB) {
				cgen_four(POWER_MFXER | ((uint32_t)R_CG_SCRATCH << 21));
				cgen_dform(POWER_ANDIS_, R_CG_SCRATCH, R_CG_SCRATCH, 0x2004U);
				cgen_four(POWER_MTXER | ((uint32_t)R_CG_SCRATCH << 21));
			} else {
				cgen_four(POWER_MTXER | ((uint32_t)R_ZERO << 21));
			}
			mc |= POWER_OE;
		}
		if (flag & 2) {
			uint8_t *t = arg2;
			arg2 = arg3;
			arg3 = t;
		}
		if (flag & 1)
			cgen_xform(mc, arg1[0], arg2[0], arg3[0], writes_flags);
		else
			cgen_xform(mc, arg2[0], arg1[0], arg3[0], writes_flags);
		return true;
	}

invl:
	internal(file_line, "cgen_alus: invalid arguments %u, %u, %02x, %02x, %02x, %u", size, alu, *arg1, *arg2, *arg3, writes_flags);
	return false;
}

static bool attr_w cgen_alu(struct codegen_context *ctx, unsigned size, unsigned alu, unsigned writes_flags)
{
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	uint8_t *arg3 = arg2 + arg_size(*arg2);
	ctx->code_position = arg3 + arg_size(*arg3);

	g(cgen_alus(ctx, size, alu, arg1, arg2, arg3, writes_flags));

	return true;
}

static bool attr_w cgen_alu1(struct codegen_context *ctx, unsigned size, unsigned alu, unsigned writes_flags)
{
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	ctx->code_position = arg2 + arg_size(*arg2);

	if (unlikely(arg1[0] >= 32) || unlikely(arg2[0] >= 32)) {
		switch (alu) {
			case ALU1_NEG:
				if (unlikely(arg1[0] >= 32))
					goto invl;
				if (unlikely(!reg_is_cr(arg2[0])))
					goto invl;
				g(cgen_cr_to_gr(ctx, arg1[0], arg2[0], -1));
				return true;
		}
		goto invl;
	}

	switch (alu) {
		case ALU1_NOT:
			cgen_xform(POWER_NOR, arg2[0], arg1[0], arg2[0], writes_flags);
			return true;
		case ALU1_NEG:
			if (writes_flags & 2)
				cgen_dform(POWER_SUBFIC, arg1[0], arg2[0], 0);
			else
				cgen_xform(POWER_NEG, arg1[0], arg2[0], 0, writes_flags);
			return true;
		case ALU1_NGC:
			mc = POWER_SUBFZE;
			if (writes_flags & 1) {
				cgen_four(POWER_MFXER | ((uint32_t)R_CG_SCRATCH << 21));
				cgen_dform(POWER_ANDIS_, R_CG_SCRATCH, R_CG_SCRATCH, 0x2004U);
				cgen_four(POWER_MTXER | ((uint32_t)R_CG_SCRATCH << 21));
				mc |= POWER_OE;
			}
			cgen_xform(mc, arg1[0], arg2[0], 0, writes_flags);
			return true;
		case ALU1_BSF:
			cgen_xform(size == OP_SIZE_4 ? POWER_CNTTZW : POWER_CNTTZD, arg2[0], arg1[0], 0, writes_flags);
			return true;
		case ALU1_LZCNT:
			cgen_xform(size == OP_SIZE_4 ? POWER_CNTLZW : POWER_CNTLZD, arg2[0], arg1[0], 0, writes_flags);
			return true;
		case ALU1_POPCNT:
			if (unlikely(writes_flags))
				goto invl;
			cgen_xform(size == OP_SIZE_4 ? POWER_POPCNTW : POWER_POPCNTD, arg2[0], arg1[0], 0, 0);
			return true;
		case ALU1_BSWAP16:
			if (unlikely(writes_flags))
				goto invl;
			cgen_xform(POWER_BRH, arg2[0], arg1[0], 0, false);
			return true;
		case ALU1_BSWAP:
			if (unlikely(writes_flags))
				goto invl;
			cgen_xform(size == OP_SIZE_4 ? POWER_BRW : POWER_BRD, arg2[0], arg1[0], 0, false);
			return true;
		default:
			goto invl;
	}

invl:
	internal(file_line, "cgen_alu1: invalid arguments %u, %u, %02x, %02x, %u", size, alu, *arg1, *arg2, writes_flags);
	return false;
}

static bool attr_w cgen_rots(struct codegen_context *ctx, unsigned size, unsigned alu, uint8_t *arg1, uint8_t *arg2, uint8_t *arg3, unsigned writes_flags)
{
	uint32_t mc;
	int64_t imm;

	if (unlikely(size < OP_SIZE_4))
		goto invl;

	if (reg_is_cr(arg1[0])) {
		uint8_t scr = R_CG_SCRATCH;

		g(cgen_rots(ctx, size, alu, &scr, arg2, arg3, writes_flags));
		cgen_dform(POWER_ANDI_, scr, scr, 1);
		cgen_xform(POWER_CRNOR, arg1[0] & 31, R_CR2 & 31, R_CR2 & 31, 0);

		return true;
	}

	if (unlikely(arg1[0] >= 32) || unlikely(arg2[0] >= 32))
		goto invl;

	if (arg3[0] < 32) {
		switch (alu) {
			case ROT_ROL: mc = size == OP_SIZE_4 ? POWER_RLWNM | (31 << 1) : POWER_RLDCL; break;
			case ROT_SHL: mc = size == OP_SIZE_4 ? POWER_SLW : POWER_SLD; break;
			case ROT_SHR: mc = size == OP_SIZE_4 ? POWER_SRW : POWER_SRD; break;
			case ROT_SAR: mc = size == OP_SIZE_4 ? POWER_SRAW : POWER_SRAD; break;
			default: goto invl;
		}
		cgen_xform(mc, arg2[0], arg1[0], arg3[0], writes_flags);
		return true;
	} else if (arg3[0] == ARG_IMM) {
		uint32_t i32;
		imm = get_imm(&arg3[1]);
		i32 = (uint32_t)imm;
		if (size == OP_SIZE_4) {
			switch (alu) {
				case ROT_ROL:
					mc = POWER_RLWINM | (i32 << 11) | 0x3e;
					break;
				case ROT_SHL:
					mc = POWER_RLWINM | (i32 << 11) | ((31 - i32) << 1);
					break;
				case ROT_SHR:
					mc = POWER_RLWINM | ((-i32 << 11) & 0xf800U) | (i32 << 6) | 0x3eU;
					break;
				case ROT_SAR:
					mc = POWER_SRAWI | (i32 << 11);
					break;
				default:
					goto invl;
			}
		} else {
			switch (alu) {
				case ROT_ROL:
					mc = POWER_RLDICL;
					mc |= (i32 & 0x1f) << 11;
					mc |= (i32 & 0x20) >> 4;
					break;
				case ROT_SHL:
					mc = POWER_RLDICR;
					mc |= (i32 << 11) & 0xf800U;
					mc |= (i32 >> 4) & 0x2U;
					mc |= ((63 - i32) << 6) & 0x07c0U;
					mc |= (63 - i32) & 0x0020U;
					break;
				case ROT_SHR:
					mc = POWER_RLDICL;
					mc |= (-i32 << 11) & 0xf800U;
					mc |= (-i32 >> 4) & 0x2U;
					mc |= (i32 << 6) & 0x07c0U;
					mc |= i32 & 0x0020U;
					break;
				case ROT_SAR:
					mc = POWER_SRADI;
					mc |= (i32 << 11) & 0xf800U;
					mc |= (i32 >> 4) & 0x2U;
					break;
				default:
					goto invl;
			}
		}
		cgen_xform(mc, arg2[0], arg1[0], 0, writes_flags);
		return true;
	}

invl:
	internal(file_line, "cgen_rots: invalid arguments %u, %u, %02x, %02x, %02x", size, alu, *arg1, *arg2, *arg3);
	return false;
}

static bool attr_w cgen_rot(struct codegen_context *ctx, unsigned size, unsigned alu, unsigned writes_flags)
{
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	uint8_t *arg3 = arg2 + arg_size(*arg2);
	ctx->code_position = arg3 + arg_size(*arg3);

	g(cgen_rots(ctx, size, alu, arg1, arg2, arg3, writes_flags));

	return true;
}

static bool attr_w cgen_set_cond(struct codegen_context *ctx, unsigned aux)
{
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	ctx->code_position = arg1 + arg_size(*arg1);

	if (reg_is_cr(arg1[0])) {
		int cond;
		if (unlikely(aux >= n_array_elements(cr_cond)))
			goto invl;
		cond = cr_cond[aux];
		if (unlikely(cond < 0))
			goto invl;

		mc = cond & 0x20 ? POWER_CROR : POWER_CRNOR;
		cgen_xform(mc, arg1[0] & 31, cond & 31, cond & 31, 0);

		return true;
	}

	if (unlikely(arg1[0] >= 32))
		goto invl;

	if (unlikely(!cpu_test_feature(CPU_FEATURE_v31)))
		goto invl;

	if (unlikely(aux >= n_array_elements(setbc_cond)))
		goto invl;
	mc = setbc_cond[aux];
	if (unlikely(!mc))
		goto invl;

	cgen_xform(mc, arg1[0], 0, 0, false);

	return true;

invl:
	internal(file_line, "cgen_set_cond: invalid condition %x", aux);
	return false;
}

static bool attr_w cgen_cmov(struct codegen_context *ctx, unsigned aux)
{
	bool swap;
	uint32_t mc;
	int64_t imm;
	uint8_t z = R_ZERO;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	uint8_t *arg3 = arg2 + arg_size(*arg2);
	ctx->code_position = arg3 + arg_size(*arg3);

	if (arg2[0] == ARG_IMM) {
		imm = get_imm(&arg2[1]);
		if (unlikely(imm != 0))
			goto invl;
		arg2 = &z;
	}
	if (arg3[0] == ARG_IMM) {
		imm = get_imm(&arg3[1]);
		if (unlikely(imm != 0))
			goto invl;
		arg3 = &z;
	}

	if (arg1[0] >= 32 || arg2[0] >= 32 || arg3[0] >= 32)
		goto invl;

	switch (aux) {
		case COND_B:	aux = COND_L; break;
		case COND_BE:	aux = COND_LE; break;
		case COND_A:	aux = COND_G; break;
		case COND_AE:	aux = COND_GE; break;
	}

	switch (aux) {
		case COND_O:	mc = POWER_ISELSO; swap = false; break;
		case COND_E:	mc = POWER_ISELEQ; swap = false; break;
		case COND_L:	mc = POWER_ISELLT; swap = false; break;
		case COND_G:	mc = POWER_ISELGT; swap = false; break;
		case COND_NO:	mc = POWER_ISELSO; swap = true; break;
		case COND_NE:	mc = POWER_ISELEQ; swap = true; break;
		case COND_GE:	mc = POWER_ISELLT; swap = true; break;
		case COND_LE:	mc = POWER_ISELGT; swap = true; break;
		case FP_COND_P:	mc = POWER_ISELSO; swap = false; break;
		case FP_COND_E:	mc = POWER_ISELEQ; swap = false; break;
		case FP_COND_B:	mc = POWER_ISELLT; swap = false; break;
		case FP_COND_A:	mc = POWER_ISELGT; swap = false; break;
		case FP_COND_NP:mc = POWER_ISELSO; swap = true; break;
		case FP_COND_NE:mc = POWER_ISELEQ; swap = true; break;
		case FP_COND_AE:mc = POWER_ISELLT; swap = true; break;
		case FP_COND_BE:mc = POWER_ISELGT; swap = true; break;
		default:	goto invl;
	}

	if (swap) {
		uint8_t *t = arg2;
		arg2 = arg3;
		arg3 = t;
	}

	cgen_xform(mc, arg1[0], arg3[0], arg2[0], false);
	return true;

invl:
	internal(file_line, "cgen_cmov: invalid arguments %u, %02x, %02x, %02x", aux, *arg1, *arg2, *arg3);
	return false;
}

static bool attr_w cgen_fp_ldc(struct codegen_context *ctx, unsigned op_size)
{
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	ctx->code_position = arg1 + arg_size(*arg1);
	mc = op_size <= OP_SIZE_8 ? POWER_FCFID : POWER_XSCVSDQP;
	cgen_xform(mc, arg1[0] & 31, 0, R_ZERO, false);
	return true;
}

static bool attr_w cgen_fp_cmp(struct codegen_context *ctx, unsigned op_size)
{
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	ctx->code_position = arg2 + arg_size(*arg2);
	mc = op_size != OP_SIZE_16 ? POWER_FCMPU : POWER_XSCMPUQP;
	cgen_xform(mc, 0, arg1[0] & 31, arg2[0] & 31, false);
	return true;
}

static bool attr_w cgen_fp_cmp_dest_reg(struct codegen_context *ctx, unsigned op_size, unsigned aux)
{
	uint32_t mc;
	uint8_t *a;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	uint8_t *arg3 = arg2 + arg_size(*arg2);
	ctx->code_position = arg3 + arg_size(*arg3);
	switch (aux) {
		case FP_COND_E:		mc = op_size != OP_SIZE_16 ? POWER_XSCMPEQDP : POWER_XSCMPEQQP;
					break;
		case FP_COND_B:		mc = op_size != OP_SIZE_16 ? POWER_XSCMPGTDP : POWER_XSCMPGTQP;
					a = arg2;
					arg2 = arg3;
					arg3 = a;
					break;
		default:
					internal(file_line, "cgen_fp_cmp_dest_reg: invalid condition %u", aux);
	}
	if (op_size != OP_SIZE_16) {
		mc |= !!(arg1[0] & 32);
		mc |= !!(arg3[0] & 32) << 1;
		mc |= !!(arg2[0] & 32) << 2;
	}
	cgen_xform(mc, arg1[0] & 31, arg2[0] & 31, arg3[0] & 31, false);
	return true;
}

static bool attr_w cgen_fp_alu(struct codegen_context *ctx, unsigned op_size, unsigned aux)
{
	bool use_s = op_size == OP_SIZE_4;
	bool use_vs = op_size == OP_SIZE_16;
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	uint8_t *arg3 = arg2 + arg_size(*arg2);
	ctx->code_position = arg3 + arg_size(*arg3);
	switch (aux) {
		case FP_ALU_ADD:	mc = use_vs ? POWER_XSADDQP : use_s ? POWER_FADDS : POWER_FADD; break;
		case FP_ALU_SUB:	mc = use_vs ? POWER_XSSUBQP : use_s ? POWER_FSUBS : POWER_FSUB; break;
		case FP_ALU_MUL:	mc = use_vs ? POWER_XSMULQP : use_s ? POWER_FMULS : POWER_FMUL; break;
		case FP_ALU_DIV:	mc = use_vs ? POWER_XSDIVQP : use_s ? POWER_FDIVS : POWER_FDIV; break;
		case FP_ALU_MIN:	mc = POWER_XSMINJDP; goto minmax;
		case FP_ALU_MAX:	mc = POWER_XSMAXJDP; goto minmax;
		default:		goto invl;
	}
	if (aux == FP_ALU_MUL && !use_vs)
		cgen_xform(mc | ((arg3[0] & 31) << 6), arg1[0] & 31, arg2[0] & 31, 0, false);
	else
		cgen_xform(mc, arg1[0] & 31, arg2[0] & 31, arg3[0] & 31, false);
	return true;
minmax:
	mc |= !!(arg1[0] & 32);
	mc |= !!(arg3[0] & 32) << 1;
	mc |= !!(arg2[0] & 32) << 2;
	cgen_xform(mc, arg1[0] & 31, arg2[0] & 31, arg3[0] & 31, false);
	return true;
invl:
	internal(file_line, "cgen_fp_alu: invalid arguments %u, %u, %02x, %02x, %02x", op_size, aux, *arg1, *arg2, *arg3);
	return false;
}

static bool attr_w cgen_fp_alu1(struct codegen_context *ctx, unsigned op_size, unsigned aux)
{
	bool use_s = op_size == OP_SIZE_4 && cpu_test_feature(CPU_FEATURE_ppc);
	bool use_vs = op_size == OP_SIZE_16;
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	ctx->code_position = arg2 + arg_size(*arg2);
	switch (aux) {
		case FP_ALU1_NEG:	mc = use_vs ? POWER_XSNEGQP : POWER_FNEG;
					break;
		case FP_ALU1_SQRT:	if (unlikely(use_vs))
						goto invl;
					mc = use_s ? POWER_FSQRTS : POWER_FSQRT; break;
		default:		goto invl;
	}
	cgen_xform(mc, arg1[0] & 31, 0, arg2[0] & 31, false);
	return true;
invl:
	internal(file_line, "cgen_fp_alu1: invalid arguments %u, %u, %02x, %02x", op_size, aux, *arg1, *arg2);
	return false;
}

static bool attr_w cgen_fp_alu3(struct codegen_context *ctx, unsigned op_size, unsigned aux)
{
	bool use_s = op_size == OP_SIZE_4 && cpu_test_feature(CPU_FEATURE_ppc);
	bool use_vs = op_size == OP_SIZE_16;
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	uint8_t *arg3 = arg2 + arg_size(*arg2);
	uint8_t *arg4 = arg3 + arg_size(*arg3);
	ctx->code_position = arg4 + arg_size(*arg4);
	switch (aux) {
		case FP_ALU3_FMADD:     mc = use_vs ? POWER_XSMADDQP : use_s ? POWER_FMADDS : POWER_FMADD; break;
		case FP_ALU3_FMSUB:	mc = use_vs ? POWER_XSMSUBQP : use_s ? POWER_FMSUBS : POWER_FMSUB; break;
		case FP_ALU3_FNMADD:	mc = use_vs ? POWER_XSNMSUBQP : use_s ? POWER_FNMSUBS : POWER_FNMSUB; break;
		case FP_ALU3_FNMSUB:	mc = use_vs ? POWER_XSNMADDQP : use_s ? POWER_FNMADDS : POWER_FNMADD; break;
		default:		goto invl;
	}
	if (!use_vs) {
		cgen_x4form(mc, arg1[0] & 31, arg2[0] & 31, arg4[0] & 31, arg3[0] & 31, false);
	} else {
		if (unlikely(arg1[0] != arg4[0]))
			goto invl;
		cgen_xform(mc, arg1[0] & 31, arg2[0] & 31, arg3[0] & 31, false);
	}
	return true;
invl:
	internal(file_line, "cgen_fp_alu3: invalid arguments %u, %u, %02x, %02x, %02x, %02x", op_size, aux, *arg1, *arg2, *arg3, *arg4);
	return false;
}

static bool attr_w cgen_fp_to_int(struct codegen_context *ctx, unsigned fp_op_size)
{
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	ctx->code_position = arg2 + arg_size(*arg2);
	mc = fp_op_size <= OP_SIZE_8 ? POWER_FCTIDZ : POWER_XSCVQPSDZ;
	cgen_xform(mc, arg1[0] & 31, 0, arg2[0] & 31, false);
	return true;
}

static bool attr_w cgen_fp_from_int(struct codegen_context *ctx, unsigned fp_op_size)
{
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	ctx->code_position = arg2 + arg_size(*arg2);
	mc = fp_op_size == OP_SIZE_4 ? POWER_FCFIDS : fp_op_size == OP_SIZE_8 ? POWER_FCFID : POWER_XSCVSDQP;
	cgen_xform(mc, arg1[0] & 31, 0, arg2[0] & 31, false);
	return true;
}

static bool attr_w cgen_fp_cvt(struct codegen_context *ctx, unsigned from_op_size, unsigned to_op_size)
{
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	ctx->code_position = arg2 + arg_size(*arg2);
	if (from_op_size == OP_SIZE_2 && (to_op_size == OP_SIZE_4 || to_op_size == OP_SIZE_8)) {
		mc = POWER_XSCVHPDP;
		mc |= !!(arg1[0] & 32);
		mc |= !!(arg2[0] & 32) << 1;
	} else if ((from_op_size == OP_SIZE_4 || from_op_size == OP_SIZE_8) && to_op_size == OP_SIZE_2) {
		mc = POWER_XSCVDPHP;
		mc |= !!(arg1[0] & 32);
		mc |= !!(arg2[0] & 32) << 1;
	} else if (from_op_size == OP_SIZE_4 && to_op_size == OP_SIZE_8) {
		if (arg1[0] == arg2[0])
			return true;
		mc = POWER_FMR;
	} else if (from_op_size == OP_SIZE_8 && to_op_size == OP_SIZE_4) {
		mc = POWER_FRSP;
	} else {
		internal(file_line, "cgen_fp_cvt: invalid types %u, %u", from_op_size, to_op_size);
	}
	cgen_xform(mc, arg1[0] & 31, 0, arg2[0] & 31, false);
	return true;
}

static bool attr_w cgen_fp_blend(struct codegen_context *ctx)
{
	uint8_t *arg1 = ctx->code_position;
	uint8_t *arg2 = arg1 + arg_size(*arg1);
	uint8_t *arg3 = arg2 + arg_size(*arg2);
	uint8_t *arg4 = arg3 + arg_size(*arg3);
	ctx->code_position = arg4 + arg_size(*arg4);
	if (!(arg1[0] & 32))
		cgen_x4form(POWER_FSEL, arg1[0] & 31, arg3[0] & 31, arg4[0] & 31, arg2[0] & 31, false);
	else
		cgen_x4form(POWER_VSEL, arg1[0] & 31, arg2[0] & 31, arg4[0] & 31, arg3[0] & 31, false);
	return true;
}

static bool attr_w cgen_jmp_cond(struct codegen_context *ctx, bool lng, unsigned aux)
{
	uint32_t mc;
	if (!lng) {
		g(add_relocation(ctx, JMP_SHORTEST, 0, NULL));
	} else {
		aux ^= 1;
	}
	if (unlikely(aux >= n_array_elements(jmp_cond)))
		goto invl;
	mc = jmp_cond[aux];
	if (unlikely(!mc))
		goto invl;

	if (!lng) {
		cgen_four(mc);
	} else {
		cgen_four(mc | 0x8);
		g(add_relocation(ctx, JMP_SHORT, 0, NULL));
		cgen_four(POWER_B);
	}

	return true;

invl:
	internal(file_line, "cgen_jmp_cond: invalid condition %x", aux);
	return false;
}

static bool attr_w cgen_jmp_reg(struct codegen_context *ctx, bool lng, unsigned aux)
{
	uint32_t mc;
	uint8_t *arg1 = ctx->code_position;
	ctx->code_position = arg1 + arg_size(*arg1);

	if (unlikely(!reg_is_cr(arg1[0])) || unlikely(aux != COND_E && aux != COND_NE))
		goto invl;

	if (!lng) {
		g(add_relocation(ctx, JMP_SHORTEST, 1, NULL));
	} else {
		aux ^= 1;
	}

	mc = aux == COND_E ? POWER_B_CLEAR : POWER_B_SET;

	mc |= ((uint32_t)arg1[0] & 31) << 16;

	if (!lng) {
		cgen_four(mc);
	} else {
		cgen_four(mc | 0x8);
		g(add_relocation(ctx, JMP_SHORT, 1, NULL));
		cgen_four(POWER_B);
	}

	return true;

invl:
	internal(file_line, "cgen_jmp_cond: invalid condition %x", aux);
	return false;
}

static bool attr_w resolve_relocation(struct codegen_context *ctx, struct relocation *reloc)
{
	uint32_t mc;
	int64_t offs = (int64_t)ctx->label_to_pos[reloc->label_id] - (int64_t)reloc->position;
	switch (reloc->length) {
		case JMP_SHORTEST:
			if (unlikely(offs < -0x8000) || unlikely(offs >= 0x8000))
				return false;
			memcpy(&mc, ctx->mcode + reloc->position, 4);
			mc &= 0xffff0003U;
			mc |= offs & 0xfffcU;
			memcpy(ctx->mcode + reloc->position, &mc, 4);
			return true;
		case JMP_SHORT:
			if (unlikely(offs < -0x01000000) || unlikely(offs >= 0x01000000))
				return false;
			memcpy(&mc, ctx->mcode + reloc->position, 4);
			mc &= 0xfc000003U;
			mc |= offs & 0x3fffffcU;
			memcpy(ctx->mcode + reloc->position, &mc, 4);
			return true;
		default:
			internal(file_line, "resolve_relocation: invalid relocation length %u", reloc->length);
	}
	return false;
}

static bool validate_insn(const struct insn_details *d)
{
	switch (insn_opcode(d->insn)) {
		case INSN_MOV:
		case INSN_MOVSX: {
			const uint8_t *arg1 = d->start + 4;
			const uint8_t *arg2 = arg1 + arg_size(*arg1);
			return cgen_moves(NULL, insn_op_size(d->insn), insn_opcode(d->insn) == INSN_MOVSX, arg1, arg2);
		}
	}
	return false;
}

static bool attr_w cgen_insn(struct codegen_context *ctx, uint32_t insn)
{
	uint32_t reg;
	switch (insn_opcode(insn)) {
		case INSN_LABEL:
			g(cgen_label(ctx));
			return true;
		case INSN_CLAIM_RANGE:
			g(cgen_claim_range(ctx));
			return true;
		case INSN_NOP:
			cgen_four(POWER_NOP);
			return true;
		case INSN_RET:
			cgen_four(POWER_BLR);
			return true;
		case INSN_CALL:
			g(add_relocation(ctx, JMP_SHORT, 0, NULL));
			cgen_four(POWER_BL);
			return true;
		case INSN_CALL_INDIRECT:
			reg = cget_one(ctx);
			if (unlikely(reg != R_CTR))
				goto invalid_insn;
			cgen_four(POWER_BCTRL);
			return true;
		case INSN_MOV:
			g(cgen_mov(ctx, insn_op_size(insn)));
			return true;
		case INSN_MOVSX:
			g(cgen_movsx(ctx, insn_op_size(insn)));
			return true;
		case INSN_CMP:
			g(cgen_cmp(ctx, insn_op_size(insn), insn_writes_flags(insn)));
			return true;
		case INSN_CMP_TRAP:
			g(cgen_cmp_trap(ctx, insn_op_size(insn), insn_aux(insn)));
			return true;
		case INSN_TEST:
			if (unlikely(insn_op_size(insn) != OP_SIZE_NATIVE))
				goto invalid_insn;
			g(cgen_test(ctx));
			return true;
		case INSN_ALU:
			if (unlikely(insn_op_size(insn) != OP_SIZE_NATIVE) && !((insn_aux(insn) >= ALU_UDIV && insn_aux(insn) <= ALU_SREM) || insn_aux(insn) == ALU_MUL))
				goto invalid_insn;
			g(cgen_alu(ctx, insn_op_size(insn), insn_aux(insn), insn_writes_flags(insn)));
			return true;
		case INSN_ALU1:
			if (unlikely(insn_op_size(insn) != OP_SIZE_NATIVE)) {
				if (!(insn_op_size(insn) == OP_SIZE_4 && (insn_aux(insn) == ALU1_BSWAP16 || insn_aux(insn) == ALU1_BSWAP)))
					goto invalid_insn;
			}
			g(cgen_alu1(ctx, insn_op_size(insn), insn_aux(insn), insn_writes_flags(insn)));
			return true;
		case INSN_ROT:
			g(cgen_rot(ctx, insn_op_size(insn), insn_aux(insn), insn_writes_flags(insn)));
			return true;
		case INSN_SET_COND:
			if (unlikely(insn_op_size(insn) != OP_SIZE_NATIVE))
				goto invalid_insn;
			g(cgen_set_cond(ctx, insn_aux(insn)));
			return true;
		case INSN_CMOV:
		case INSN_CMOV_XCC:
			if (unlikely(!cpu_test_feature(CPU_FEATURE_v203)))
				goto invalid_insn;
			if (unlikely(insn_op_size(insn) != OP_SIZE_NATIVE))
				goto invalid_insn;
			g(cgen_cmov(ctx, insn_aux(insn)));
			return true;
		case INSN_FP_LDC:
			if (unlikely(insn_aux(insn) != 0))
				goto invalid_insn;
			g(cgen_fp_ldc(ctx, insn_op_size(insn)));
			return true;
		case INSN_FP_CMP:
			g(cgen_fp_cmp(ctx, insn_op_size(insn)));
			return true;
		case INSN_FP_CMP_DEST_REG:
			g(cgen_fp_cmp_dest_reg(ctx, insn_op_size(insn), insn_aux(insn)));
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
		case INSN_FP_TO_INT64:
			g(cgen_fp_to_int(ctx, insn_op_size(insn)));
			return true;
		case INSN_FP_FROM_INT64:
			g(cgen_fp_from_int(ctx, insn_op_size(insn)));
			return true;
		case INSN_FP_CVT:
			g(cgen_fp_cvt(ctx, insn_op_size(insn), insn_aux(insn)));
			return true;
		case INSN_FP_BLEND:
			g(cgen_fp_blend(ctx));
			return true;
		case INSN_JMP:
			g(add_relocation(ctx, JMP_SHORT, 0, NULL));
			cgen_four(POWER_B);
			return true;
		case INSN_JMP_COND:
			g(cgen_jmp_cond(ctx, insn_jump_size(insn) == JMP_SHORT, insn_aux(insn)));
			return true;
		case INSN_JMP_REG:
			g(cgen_jmp_reg(ctx, insn_jump_size(insn) == JMP_SHORT, insn_aux(insn)));
			return true;
		case INSN_JMP_INDIRECT:
			reg = cget_one(ctx);
			if (unlikely(reg != R_CTR))
				goto invalid_insn;
			cgen_four(POWER_BCTR);
			return true;
		invalid_insn:
		default:
			internal(file_line, "cgen_insn: invalid insn %08x", insn);
			return false;
	}
}
