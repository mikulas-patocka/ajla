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

#ifndef AJLA_ARGS_H
#define AJLA_ARGS_H

#define CHICKEN_CG		0x00000001
#define CHICKEN_CG_FLAG_CACHE	0x00000002
#define CHICKEN_CG_MUST_BE_FLAT	0x00000004
#define CHICKEN_CG_MUST_BE_DATA	0x00000008
#define CHICKEN_CG_RA		0x00000010
#define CHICKEN_CG_FUSION	0x00000020
#define CHICKEN_CG_OPTIMIZE	0x00000040
#define CHICKEN_CG_TRAPS	0x00000080
#define CHICKEN_CG_THUMB	0x00000100
#define CHICKEN_OPENCL		0x00000200
typedef uint16_t chicken_mask_t;
extern chicken_mask_t chicken;

extern const char *dump_code;
extern const char *dump_opencl;
extern const char *dump_pcode;
extern const char *dump_z3;
extern const char *verify;

extern bool ipret_strict_calls;
extern bool ipret_is_privileged;
extern bool ipret_compile;
extern bool ipret_compile_run;
extern bool ipret_noinline;
extern bool ipret_verify_light;
extern uint32_t ipret_verify_timeout;
extern bool ipret_warnings;
extern uint32_t ipret_opencl_device;

#define FAST_MATH_AUTOFMA	0x00000001
#define FAST_MATH_UNSIGNED_ZERO	0x00000002
typedef uint8_t fast_math_mask_t;
extern fast_math_mask_t fast_math;

extern bool optimize_int;

extern bool save_disable;
extern bool thread_tick;
extern uint32_t tick_us;

extern uint32_t nr_cpus_override;
extern uint32_t nr_nodes_override;

extern const char * const * args_left;
extern int n_args_left;
extern const char *program_name;
extern const char *arg0;

void args_init(int argc, const char * const argv[]);
void args_done(void);

#endif
