import { HttpException } from '@nestjs/common';
import type { Actor } from '@/common/http/request';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { McpController, type McpReply } from './mcp.controller';
import type { McpExchange, McpService } from './mcp.service';

describe('McpController', () => {
	it('POST는 Fastify 응답을 넘겨받고(hijack) raw 요청·응답·본문과 사용자로 service를 한 번 부른다', async () => {
		const calls: [McpExchange, Actor][] = [];
		const service = { handle: (exchange: McpExchange, actor: Actor) => (calls.push([exchange, actor]), Promise.resolve()) } as unknown as McpService;
		const actor: Actor = { user_id: 42, email: 'a@example.com', client_id: 'c', family_id: 'f' };
		const raw = {} as IncomingMessage;
		const res = {} as ServerResponse;
		let hijacked = 0;
		const reply: McpReply = { raw: res, hijack: () => void hijacked++ };
		const body = { jsonrpc: '2.0', id: 1, method: 'tools/list' };

		await new McpController(service).post({ ip: '127.0.0.1', url: '/mcp', headers: {}, raw, body }, reply, actor);

		expect(hijacked).toBe(1);
		expect(calls).toEqual([[{ req: raw, res, body }, actor]]);
	});

	it('GET·DELETE는 service를 부르지 않고 405 method_not_allowed (T168 (3))', () => {
		let calls = 0;
		const controller = new McpController({ handle: () => (calls++, Promise.resolve()) } as unknown as McpService);
		for (const call of [() => controller.get(), () => controller.delete()]) {
			try {
				call();
				expect.unreachable();
			} catch (error) {
				expect(error).toBeInstanceOf(HttpException);
				expect((error as HttpException).getStatus()).toBe(405);
				expect((error as HttpException).getResponse()).toEqual({ code: 'method_not_allowed', message: '허용되지 않는 메서드입니다.' });
			}
		}
		expect(calls).toBe(0);
	});
});
