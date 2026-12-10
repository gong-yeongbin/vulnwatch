import { Inject, Injectable } from '@nestjs/common';
import { randomToken } from '@/common/crypto/token';
import { isAllowedRedirectUri } from './domain/redirect-uri';
import { oauthError } from './oauth-error';
import { CLIENT_REPOSITORY, type ClientRepository, GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN } from './ports/client.repository';

const MAX_REDIRECT_URIS = 10;
const MAX_NAME_LENGTH = 100;
const DEFAULT_NAME = 'MCP 클라이언트';
const DCR_GRANTS = [GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN];

export type RegistrationResponse = {
	client_id: string;
	client_id_issued_at: number;
	client_name: string;
	redirect_uris: string[];
	grant_types: string[];
	response_types: ['code'];
	token_endpoint_auth_method: 'none';
};

// 이름은 동의 화면에 나간다. 제어 문자를 빼고 길이를 자른다
const cleanName = (value: unknown): string => {
	if (typeof value !== 'string') return DEFAULT_NAME;
	const name = [...value]
		.filter((char) => char.charCodeAt(0) >= 0x20 && char.charCodeAt(0) !== 0x7f)
		.join('')
		.trim()
		.slice(0, MAX_NAME_LENGTH);
	return name === '' ? DEFAULT_NAME : name;
};

// RFC 7591 DCR. MCP 클라이언트(공개 클라이언트, 인가 코드 + PKCE)만 등록한다. Device Flow는 CLI 고정 클라이언트만 쓴다
@Injectable()
export class ClientRegistrationService {
	constructor(@Inject(CLIENT_REPOSITORY) private readonly clients: ClientRepository) {}

	async register(body: Record<string, unknown>): Promise<RegistrationResponse> {
		const { redirect_uris: redirectUris, grant_types: grantTypes, token_endpoint_auth_method: authMethod } = body;
		if (
			!Array.isArray(redirectUris) ||
			redirectUris.length === 0 ||
			redirectUris.length > MAX_REDIRECT_URIS ||
			!redirectUris.every((uri) => typeof uri === 'string' && isAllowedRedirectUri(uri))
		) {
			throw oauthError('invalid_redirect_uri', 'redirect_uri는 https 주소나 localhost http 주소여야 합니다.');
		}
		if (grantTypes !== undefined && !(Array.isArray(grantTypes) && grantTypes.every((grant) => DCR_GRANTS.includes(grant as string)))) {
			throw oauthError('invalid_client_metadata', 'grant_types는 authorization_code·refresh_token만 쓸 수 있습니다.');
		}
		if (authMethod !== undefined && authMethod !== 'none') {
			throw oauthError('invalid_client_metadata', '공개 클라이언트(token_endpoint_auth_method=none)만 등록할 수 있습니다.');
		}
		const client = await this.clients.create({
			id: randomToken(16),
			client_name: cleanName(body.client_name),
			redirect_uris: redirectUris as string[],
			grant_types: DCR_GRANTS,
		});
		return {
			client_id: client.id,
			client_id_issued_at: Math.floor(client.created_at.getTime() / 1000),
			client_name: client.client_name,
			redirect_uris: client.redirect_uris,
			grant_types: client.grant_types,
			response_types: ['code'],
			token_endpoint_auth_method: 'none',
		};
	}
}
