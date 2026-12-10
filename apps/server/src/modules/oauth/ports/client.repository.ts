export const CLIENT_REPOSITORY = Symbol('CLIENT_REPOSITORY');

export const GRANT_AUTHORIZATION_CODE = 'authorization_code';
export const GRANT_REFRESH_TOKEN = 'refresh_token';
export const GRANT_DEVICE_CODE = 'urn:ietf:params:oauth:grant-type:device_code';
// 마이그레이션(20261210100000_auth)이 넣는 CLI 클라이언트
export const CLI_CLIENT_ID = 'vulnwatch-cli';

export type OAuthClient = { id: string; client_name: string; redirect_uris: string[]; grant_types: string[]; created_at: Date };

export interface ClientRepository {
	create(client: Omit<OAuthClient, 'created_at'>): Promise<OAuthClient>;
	findById(id: string): Promise<OAuthClient | null>;
}
