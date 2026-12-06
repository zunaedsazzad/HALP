export declare class CredentialManager {
    storeCredential(credential: any): Promise<boolean>;
    getCredential(id: string): Promise<any | null>;
    requestCredential(issuerUrl: string, payload: any): Promise<any>;
}
declare const _default: CredentialManager;
export default _default;
