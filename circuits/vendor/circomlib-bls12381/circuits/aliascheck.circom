/*
    Copyright 2018 0KIMS association.

    This file is part of circom (Zero Knowledge Circuit Compiler).

    circom is a free software: you can redistribute it and/or modify it
    under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    circom is distributed in the hope that it will be useful, but WITHOUT
    ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
    or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public
    License for more details.

    You should have received a copy of the GNU General Public License
    along with circom. If not, see <https://www.gnu.org/licenses/>.
*/
pragma circom 2.0.0;

include "compconstant.circom";


// HALP BLS12-381 port: 255-bit input; rejects any bit string whose value is >= q (i.e. > q - 1).
template AliasCheck() {

    signal input in[255];

    component  compConstant = CompConstant(-1);

    for (var i=0; i<255; i++) in[i] ==> compConstant.in[i];

    compConstant.out === 0;
}
