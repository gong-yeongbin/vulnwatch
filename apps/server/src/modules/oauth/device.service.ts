import { randomInt, randomUUID } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { randomToken } from '@/common/crypto/token';
import { publicUrlOf } from '@/common/public-url';
import { USER_REPOSITORY, type UserRepository } from '@/modules/account/ports/user.repository';
import { generateUserCode, normalizeUserCode } from './domain/user-code';
import { oauthError } from './oauth-error';
import { CLIENT_REPOSITORY, type ClientRepository, GRANT_DEVICE_CODE } from './ports/client.repository';
import { type DeviceGrant, GRANT_STORE, type GrantStore } from './ports/grant.store';
import { type TokenResponse, TokenService } from './token.service';

// 작업 41 아래 결정: 수명 5분(2026-12-11 10분에서 줄임), 폴링 5초(slow_down이면 5초씩 늘림), 틀린 사용자 코드는 로그인 사용자당 10분에 5회(입력·승인 두 단계 합산)
export const DEVICE_CODE_TTL_SEC = 5 * 60;
export const POLL_INTERVAL_SEC = 5;
export const SLOW_DOWN_STEP_SEC = 5;
export const USER_CODE_MAX_FAILURES = 5;
export const USER_CODE_FAILURE_WINDOW_SEC = 10 * 60;
const MAX_USER_AGENT = 200;

export type DeviceAuthorization = {
	device_code: string;
	user_code: string;
	verification_uri: string;
	verification_uri_complete: string;
	expires_in: number;
	interval: number;
};

export type DeviceLookup = { status: 'found'; user_code: string; grant: DeviceGrant } | { status: 'not_found' } | { status: 'locked' };

// RFC 8628 Device Flow. 훅 CLI(vulnwatch-cli)가 쓴다
@Injectable()
export class DeviceService {
	private readonly verificationUri: string;

	constructor(
		@Inject(CLIENT_REPOSITORY) private readonly clients: ClientRepository,
		@Inject(GRANT_STORE) private readonly grants: GrantStore,
		@Inject(USER_REPOSITORY) private readonly users: UserRepository,
		private readonly tokens: TokenService,
		config: ConfigService,
	) {
		this.verificationUri = `${publicUrlOf(config)}/device`;
	}

	// 요청한 기기 정보(User-Agent·IP·시각)는 승인 화면에 보여 준다. 사용자가 자기 기기인지 확인하게 한다
	async start(clientId: string | undefined, device: { user_agent: string; ip: string }, now: Date): Promise<DeviceAuthorization> {
		const client = clientId ? await this.clients.findById(clientId) : null;
		if (!client || !client.grant_types.includes(GRANT_DEVICE_CODE)) throw oauthError('invalid_client', 'Device Flow를 쓸 수 없는 클라이언트입니다.', 401);
		const deviceCode = randomToken();
		const userCode = generateUserCode(randomInt);
		await this.grants.saveDevice(
			deviceCode,
			normalizeUserCode(userCode)!,
			{ client_id: client.id, status: 'pending', user_id: null, user_agent: device.user_agent.slice(0, MAX_USER_AGENT), ip: device.ip, created_at: now.toISOString() },
			DEVICE_CODE_TTL_SEC,
		);
		return {
			device_code: deviceCode,
			user_code: userCode,
			verification_uri: this.verificationUri,
			verification_uri_complete: `${this.verificationUri}?user_code=${userCode}`,
			expires_in: DEVICE_CODE_TTL_SEC,
			interval: POLL_INTERVAL_SEC,
		};
	}

	// 승인 화면의 코드 입력. 틀린 입력은 subject(로그인 사용자)별로 세고, 한도를 넘으면 잠시 막는다(사용자 코드 추측 방지)
	async lookup(input: string, subject: string): Promise<DeviceLookup> {
		const found = await this.findPending(input, subject);
		return found.status === 'found' ? { status: 'found', user_code: found.user_code, grant: found.grant } : found;
	}

	// 승인·거부를 기록한다. 코드 입력과 같은 실패 횟수를 세고 확인한다(확인 단계를 건너뛰고 코드를 바로 보내 추측하지 못하게)
	async decide(input: string, userId: number, approve: boolean, subject: string): Promise<'decided' | 'not_found' | 'locked'> {
		const found = await this.findPending(input, subject);
		if (found.status !== 'found') return found.status;
		await this.grants.decideDevice(found.ref, found.user_code, { ...found.grant, status: approve ? 'approved' : 'denied', user_id: approve ? userId : null });
		return 'decided';
	}

	// 아직 기다리는 요청만 찾는다. 틀리면 subject별 실패를 세고, 한도를 넘었으면 맞는 코드도 받지 않는다
	private async findPending(input: string, subject: string) {
		if ((await this.grants.failureCount(subject)) >= USER_CODE_MAX_FAILURES) return { status: 'locked' as const };
		const userCode = normalizeUserCode(input);
		const found = userCode ? await this.grants.findDeviceByUserCode(userCode) : null;
		if (!userCode || !found || found.grant.status !== 'pending') {
			const failures = await this.grants.countFailure(subject, USER_CODE_FAILURE_WINDOW_SEC);
			return { status: failures >= USER_CODE_MAX_FAILURES ? ('locked' as const) : ('not_found' as const) };
		}
		return { status: 'found' as const, user_code: userCode, ref: found.ref, grant: found.grant };
	}

	// /oauth/token 폴링. 간격보다 빨리 오면 slow_down과 함께 간격을 늘린다. 토큰은 한 번만 내준다
	async poll(deviceCode: string | undefined, clientId: string | undefined, now: Date): Promise<TokenResponse> {
		if (!deviceCode || !clientId) throw oauthError('invalid_request', 'device_code·client_id가 필요합니다.');
		const grant = await this.grants.findDevice(deviceCode);
		if (!grant) throw oauthError('expired_token', '기기 코드가 만료됐습니다. 다시 로그인하세요.');
		if (grant.client_id !== clientId) throw oauthError('invalid_grant', '기기 코드가 유효하지 않습니다.');

		const poll = await this.grants.getPollState(deviceCode);
		const interval = poll?.interval ?? POLL_INTERVAL_SEC;
		if (poll && now.getTime() - poll.last_ms < interval * 1000) {
			await this.grants.setPollState(deviceCode, { interval: interval + SLOW_DOWN_STEP_SEC, last_ms: now.getTime() }, DEVICE_CODE_TTL_SEC);
			throw oauthError('slow_down', `폴링 간격을 ${interval + SLOW_DOWN_STEP_SEC}초로 늘리세요.`);
		}
		await this.grants.setPollState(deviceCode, { interval, last_ms: now.getTime() }, DEVICE_CODE_TTL_SEC);

		if (grant.status === 'pending') throw oauthError('authorization_pending', '브라우저에서 승인을 기다리고 있습니다.');
		if (grant.status === 'denied') throw oauthError('access_denied', '사용자가 거부했습니다.');
		if (!(await this.grants.claimDevice(deviceCode, DEVICE_CODE_TTL_SEC))) throw oauthError('invalid_grant', '이미 토큰을 발급한 기기 코드입니다.');
		const user = grant.user_id === null ? null : await this.users.findById(grant.user_id);
		if (!user) throw oauthError('invalid_grant', '기기 코드가 유효하지 않습니다.');
		return this.tokens.issue(user, clientId, now, randomUUID());
	}
}
