export const USER_REPOSITORY = Symbol('USER_REPOSITORY');

export type User = { id: number; email: string };
export type GoogleProfile = { sub: string; email: string; name: string | null };

export interface UserRepository {
	// 같은 Google 계정(sub)이면 행 하나를 갱신한다
	upsertGoogle(profile: GoogleProfile): Promise<User>;
	findById(id: number): Promise<User | null>;
}
