"use strict";
/**
 * Authentication Protocol Types for HALP System
 * Based on the 4-phase authentication process from the thesis
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.AuthErrorCode = void 0;
var AuthErrorCode;
(function (AuthErrorCode) {
    AuthErrorCode["INVALID_CHALLENGE"] = "INVALID_CHALLENGE";
    AuthErrorCode["CHALLENGE_EXPIRED"] = "CHALLENGE_EXPIRED";
    AuthErrorCode["INVALID_PROOF"] = "INVALID_PROOF";
    AuthErrorCode["NULLIFIER_REUSED"] = "NULLIFIER_REUSED";
    AuthErrorCode["REGISTRY_ROOT_MISMATCH"] = "REGISTRY_ROOT_MISMATCH";
    AuthErrorCode["INTERNAL_ERROR"] = "INTERNAL_ERROR";
})(AuthErrorCode || (exports.AuthErrorCode = AuthErrorCode = {}));
