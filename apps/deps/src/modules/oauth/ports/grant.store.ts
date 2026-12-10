export const GRANT_STORE = Symbol('GRANT_STORE');

// 인가 코드에 묶은 값(1회용, 약 1분)
export type AuthCodeGrant = { client_id: string; redirect_uri: string; code_challenge: string; user_id: number };

// Device Flow 요청. 승인 화면이 status를 바꾸고 폴링이 읽는다
export type DeviceGrant = {
	client_id: string;
	status: 'pending' | 'approved' | 'denied';
	user_id: number | null;
	user_agent: string;
	ip: string;
	created_at: string;
};

// 폴링 간격 추적. interval은 slow_down 때마다 늘고, last_ms는 마지막 폴링 시각이다
export type PollState = { interval: number; last_ms: number };

// 짧은 수명의 인가 상태. 모든 키에 코드 원문 대신 해시를 쓴다(Valkey에 TLS·AUTH가 없다, 계획서 6-1)
export interface GrantStore {
	saveAuthCode(code: string, grant: AuthCodeGrant, ttlSec: number): Promise<void>;
	// 꺼내면서 지운다(1회용)
	takeAuthCode(code: string): Promise<AuthCodeGrant | null>;

	saveDevice(deviceCode: string, userCode: string, grant: DeviceGrant, ttlSec: number): Promise<void>;
	findDevice(deviceCode: string): Promise<DeviceGrant | null>;
	// 사용자 코드로 찾는다. 돌려주는 ref는 updateDevice에 넘긴다
	findDeviceByUserCode(userCode: string): Promise<{ ref: string; grant: DeviceGrant } | null>;
	// 승인·거부를 기록하고 사용자 코드를 지운다(남은 수명은 그대로)
	decideDevice(ref: string, userCode: string, grant: DeviceGrant): Promise<void>;
	// 토큰을 한 번만 내주기 위한 표시. 처음이면 true
	claimDevice(deviceCode: string, ttlSec: number): Promise<boolean>;
	getPollState(deviceCode: string): Promise<PollState | null>;
	setPollState(deviceCode: string, state: PollState, ttlSec: number): Promise<void>;

	// 키의 실패 횟수를 1 올리고 창 안의 횟수를 돌려준다
	countFailure(subject: string, windowSec: number): Promise<number>;
	failureCount(subject: string): Promise<number>;

	// 폐기한 계열. 그 계열의 액세스 토큰(최대 1시간)을 가드가 막는다
	markFamilyRevoked(familyId: string, ttlSec: number): Promise<void>;
	isFamilyRevoked(familyId: string): Promise<boolean>;
}
