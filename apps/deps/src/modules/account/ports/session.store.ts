export const SESSION_STORE = Symbol('SESSION_STORE');

// 브라우저 세션. Google 로그인 뒤 authorize 동의나 기기 승인을 마칠 때까지만 쓴다
export type Session = { user_id: number; csrf: string };
// Google 로그인을 시작할 때 만든 state에 묶어 두는 값
export type LoginState = { nonce: string; next: string };

export interface SessionStore {
	// 세션 ID(쿠키 값)를 돌려준다. 저장소에는 ID의 해시만 키로 남는다
	create(session: Session, ttlSec: number): Promise<string>;
	find(id: string): Promise<Session | null>;
	saveLoginState(state: string, value: LoginState, ttlSec: number): Promise<void>;
	// 한 번 꺼내면 지운다(같은 state로 콜백을 두 번 받지 않는다)
	takeLoginState(state: string): Promise<LoginState | null>;
}
