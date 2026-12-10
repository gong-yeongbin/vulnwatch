import type { IncomingMessage, ServerResponse } from 'node:http';
import { Controller, Delete, Get, HttpException, HttpStatus, Post, Req, Res } from '@nestjs/common';
import { RateLimit } from '@/common/http/rate-limit.guard';
import type { Actor as ActorType, HttpRequest } from '@/common/http/request';
import { Actor, Authenticated } from '@/modules/auth/decorators';
import { McpService } from './mcp.service';

// Fastify request·reply 중 MCP가 쓰는 부분만(fastify 타입은 import하지 않는다, request.ts와 같은 방식)
export type McpRequest = HttpRequest & { raw: IncomingMessage; body: unknown };
export type McpReply = { raw: ServerResponse; hijack(): void };

const methodNotAllowed = () => new HttpException({ code: 'method_not_allowed', message: '허용되지 않는 메서드입니다.' }, HttpStatus.METHOD_NOT_ALLOWED);

@Controller('mcp')
export class McpController {
	constructor(private readonly mcp: McpService) {}

	// 원격 MCP(Streamable HTTP). 응답은 SDK transport가 raw 응답에 직접 쓰므로 Fastify에서 넘겨받는다(hijack).
	// 본문은 클래스 DTO 없이 받는다(전역 ValidationPipe가 JSON-RPC 본문을 건드리지 않게)
	@Authenticated()
	@RateLimit('mcp')
	@Post()
	async post(@Req() request: McpRequest, @Res() reply: McpReply, @Actor() actor: ActorType): Promise<void> {
		reply.hijack();
		await this.mcp.handle({ req: request.raw, res: reply.raw, body: request.body }, actor);
	}

	// stateless라 SSE 스트림(GET)과 세션 종료(DELETE)가 없다. 인증을 먼저 보고(토큰 없으면 401) 405
	@Authenticated()
	@Get()
	get(): never {
		throw methodNotAllowed();
	}

	@Authenticated()
	@Delete()
	delete(): never {
		throw methodNotAllowed();
	}
}
