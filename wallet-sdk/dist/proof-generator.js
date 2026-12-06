"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.ProofGenerator = void 0;
class ProofGenerator {
    async generateProof(credential, options) {
        // TODO: generate selective disclosure / SNARK / ZK proof
        return { proof: 'proof-stub' };
    }
}
exports.ProofGenerator = ProofGenerator;
exports.default = new ProofGenerator();
