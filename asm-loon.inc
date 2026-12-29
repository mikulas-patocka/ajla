/*
 * Copyright (C) 2024 Mikulas Patocka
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

#define feature_name		unaligned
#define static_test_unaligned	0
#define dynamic_test		((cpucfg_1 >> 20) & 1)
#include "asm-1.inc"

#define feature_name		lsx
#define static_test_lsx		__loongarch_simd
#define dynamic_test		((cpucfg_2 >> 6) & 1)
#include "asm-1.inc"
