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

#define feature_name		pa20_32bit
#ifdef ARCH_PARISC32
#define static_test_pa20_32bit	0
#define dynamic_test		(qemu || parisc_detect_20())
#else
#define static_test_pa20_32bit	1
#define dynamic_test		1
#endif
#include "asm-1.inc"

#define feature_name		pa20
#ifdef ARCH_PARISC32
#define static_test_pa20	0
#define dynamic_test		parisc_detect_20()
#else
#define static_test_pa20	1
#define dynamic_test		1
#endif
#include "asm-1.inc"
