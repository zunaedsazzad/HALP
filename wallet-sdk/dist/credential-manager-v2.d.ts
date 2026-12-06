interface W3CVerifiableCredential {
    '@context': string[];
    id: string;
    type: string[];
    issuer: {
        id: string;
        name?: string;
    } | string;
    validFrom: string;
    validUntil?: string;
    credentialSubject: {
        id?: string;
        [key: string]: any;
    };
    credentialStatus?: any;
    proof?: any;
}
export declare class CredentialManager {
    private credentials;
    storeCredential(credential: W3CVerifiableCredential): Promise<boolean>;
    getCredential(id: string): Promise<W3CVerifiableCredential | null>;
    getAllCredentials(): Promise<W3CVerifiableCredential[]>;
    requestCredential(issuerUrl: string, payload: any): Promise<W3CVerifiableCredential>;
    private isValidW3CCredential;
}
declare const _default: CredentialManager;
export default _default;
