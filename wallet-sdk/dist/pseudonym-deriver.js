"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.derivePseudonym = derivePseudonym;
const buffer_1 = require("buffer");
function derivePseudonym(secret, context) {
    // TODO: derive pseudonym deterministically from secret/context
    return `pseudonym-${buffer_1.Buffer.from(secret + (context || '')).toString('hex').slice(0, 8)}`;
}
