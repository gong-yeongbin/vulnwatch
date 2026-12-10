// Fastify request·reply 중 이 앱이 쓰는 부분만. fastify는 직접 의존성이 아니라 타입을 import하지 않는다
export type Actor = { user_id: number; email: string; client_id: string; family_id: string };

export type HttpRequest = {
	ip: string;
	url: string;
	headers: Record<string, string | string[] | undefined>;
	// 액세스 토큰 가드가 검증한 뒤 넣는다
	actor?: Actor;
};

export type HttpReply = {
	status(code: number): HttpReply;
	header(name: string, value: string | string[]): HttpReply;
	headers(values: Record<string, string>): HttpReply;
	redirect(url: string, code?: number): HttpReply;
	send(body?: unknown): HttpReply;
};

export const headerOf = (request: HttpRequest, name: string): string | undefined => {
	const value = request.headers[name];
	return Array.isArray(value) ? value[0] : value;
};
