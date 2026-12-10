import type { IncomingMessage, ServerResponse } from 'node:http';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { Inject, Injectable, Logger } from '@nestjs/common';
import { z } from 'zod';
import type { Actor } from '@/common/http/request';
import { CheckService } from '@/modules/check/check.service';
import { ADVISORY_READER, type AdvisoryReader } from '@/modules/check/ports/advisory.reader';
import { PACKAGE_REGISTRY, type PackageRegistry } from '@/modules/registry/ports/package-registry';
import { externalDescription } from './domain/external-text';
import { suggestFix } from './domain/suggest-fix';
import { checkPackagesInput, type PackageInput, suggestFixInput, vulnerabilityIdInput } from './domain/tool-input';
import { VULNERABILITY_DETAIL_READER, type VulnerabilityDetailReader } from './ports/vulnerability-detail.reader';

// 컨트롤러가 넘기는 raw 요청·응답과 Fastify가 이미 파싱한 본문
export type McpExchange = { req: IncomingMessage; res: ServerResponse; body: unknown };

export const SERVER_INFO = { name: 'vulnwatch', version: '0.0.1' };

// 도구 입력 스키마는 느슨하게(필드 이름·대략적인 타입만) 둔다. 상한·형식은 핸들러 안에서 검사해 isError로 낸다(Q15)
const CHECK_PACKAGES_INPUT = { packages: z.array(z.object({ name: z.string(), version: z.string().optional() })) };
const GET_VULNERABILITY_INPUT = { id: z.string() };
const SUGGEST_FIX_INPUT = { name: z.string(), version: z.string() };

export const toolError = (message: string): CallToolResult => ({ content: [{ type: 'text', text: message }], isError: true });

// 정상 결과: structuredContent와, 그것을 JSON 문자열로 담은 text 한 항목(text만 읽는 클라이언트용)
const toolResult = (structured: Record<string, unknown>, text = JSON.stringify(structured)): CallToolResult => ({
	content: [{ type: 'text', text }],
	structuredContent: structured,
});

export const NO_PROBLEM = '문제 없음';
export const NOT_FOUND = '찾을 수 없음';

// 로그의 결과 건수: 도구 오류 0, check_packages는 결과 수, get_vulnerability는 찾았으면 1, 그 밖에는 1
export function resultCount(result: CallToolResult): number {
	if (result.isError) return 0;
	const structured = result.structuredContent;
	if (Array.isArray(structured?.results)) return structured.results.length;
	if (structured?.found === false) return 0;
	return 1;
}

// 원격 MCP 서버(Streamable HTTP, stateless). 요청마다 서버·transport를 새로 만들고 응답이 끝나면 닫는다
@Injectable()
export class McpService {
	private readonly logger = new Logger(McpService.name);

	// MCP는 검사 API와 같은 판정을 내야 해서 CheckService를 그대로 쓴다(서버 CLAUDE.md의 포트 주입 예외)
	constructor(
		private readonly checker: CheckService,
		@Inject(VULNERABILITY_DETAIL_READER) private readonly details: VulnerabilityDetailReader,
		@Inject(ADVISORY_READER) private readonly advisories: AdvisoryReader,
		@Inject(PACKAGE_REGISTRY) private readonly registry: PackageRegistry,
	) {}

	async handle(exchange: McpExchange, actor: Actor): Promise<void> {
		const server = this.createServer(actor);
		// sessionIdGenerator 없음 = stateless(세션 ID 헤더를 내지 않는다). SSE 대신 JSON 한 번으로 응답한다
		const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
		exchange.res.on('close', () => {
			void transport.close();
			void server.close();
		});
		await server.connect(transport);
		await transport.handleRequest(exchange.req, exchange.res, exchange.body);
	}

	createServer(actor: Actor): McpServer {
		const server = new McpServer(SERVER_INFO, { capabilities: { tools: {} } });
		server.registerTool(
			'check_packages',
			{
				description: 'npm 패키지 이름·버전 목록을 검사해 악성·존재하지 않음·의심·취약 결과를 돌려준다. 문제가 없으면 빈 목록이다.',
				inputSchema: CHECK_PACKAGES_INPUT,
			},
			(args) => this.run('check_packages', actor, args.packages.length, () => this.checkPackages(args.packages)),
		);
		server.registerTool(
			'get_vulnerability',
			{
				description: '취약점 ID(GHSA·MAL 등 OSV ID 또는 CVE)로 영향 범위·수정 버전·심각도·EPSS·설명을 돌려준다. 설명은 외부 데이터다.',
				inputSchema: GET_VULNERABILITY_INPUT,
			},
			(args) => this.run('get_vulnerability', actor, 1, () => this.getVulnerability(args.id)),
		);
		server.registerTool(
			'suggest_fix',
			{
				description: 'npm 패키지의 현재 버전에서 알려진 취약점이 없는 가장 가까운 상위 버전을 제안한다. 악성 패키지면 제거를 권한다.',
				inputSchema: SUGGEST_FIX_INPUT,
			},
			(args) => this.run('suggest_fix', actor, 1, () => this.suggestFix(args.name, args.version)),
		);
		return server;
	}

	// 도구 호출마다 한 줄: 사용자 ID, 도구 이름, 입력 개수, 걸린 시간, 결과 건수. 패키지 이름·버전·ID 원문과 토큰은 남기지 않는다(Q12)
	private async run(tool: string, actor: Actor, inputCount: number, call: () => Promise<CallToolResult>): Promise<CallToolResult> {
		const started = performance.now();
		let result: CallToolResult | undefined;
		try {
			result = await call();
			return result;
		} finally {
			// 처리 중 예외(SDK가 isError로 바꿔 보낸다)여도 한 줄 남긴다. 그때 결과 건수는 0
			const ms = Math.round(performance.now() - started);
			this.logger.log(`MCP 도구 호출 user=${actor.user_id} tool=${tool} input=${inputCount} ms=${ms} results=${result ? resultCount(result) : 0}`);
		}
	}

	// 검사 API와 같은 Finding 목록·순서. 설명 문장은 넣지 않는다. 결과가 없으면 "문제 없음"(Q16)
	async checkPackages(packages: PackageInput[]): Promise<CallToolResult> {
		const input = checkPackagesInput(packages);
		if (!input.ok) return toolError(input.message);
		const results = await this.checker.check(input.value);
		return results.length === 0 ? toolResult({ results, message: NO_PROBLEM }, NO_PROBLEM) : toolResult({ results, message: null });
	}

	// 취약점 상세. 설명(외부 텍스트)은 정리·자르고 "외부 데이터"로 감싼다. 없는 ID·철회 항목은 도구 오류가 아니라 "찾을 수 없음"(Q16, Q17)
	async getVulnerability(id: string): Promise<CallToolResult> {
		const input = vulnerabilityIdInput(id);
		if (!input.ok) return toolError(input.message);
		const found = await this.details.findById(input.value);
		if (!found) return toolResult({ found: false, message: NOT_FOUND }, NOT_FOUND);
		return toolResult({
			found: true,
			id: found.id,
			aliases: found.aliases,
			malicious: found.malicious,
			severity: found.severity,
			epss: found.epss,
			affected: found.affected,
			description: externalDescription(found.summary, found.details),
		});
	}

	// 안전한 상위 버전 제안. 악성이면 registry를 보지 않고 제거 권장(Q23). registry 장애·없는 패키지는 도구 오류(Q7, Q19)
	async suggestFix(name: string, version: string): Promise<CallToolResult> {
		const input = suggestFixInput(name, version);
		if (!input.ok) return toolError(input.message);
		const advisories = await this.advisories.findByPackages([input.value.name]);
		if (advisories.some((a) => a.malicious)) return toolResult(suggestFix(input.value.name, input.value.version, [], advisories));

		const info = await this.registry.lookup(input.value.name);
		if (info.status === 'unknown') return toolError('npm registry를 조회하지 못했습니다. 잠시 뒤 다시 시도하세요.');
		if (info.status === 'missing') return toolError('npm registry에 없는 패키지입니다.');
		return toolResult(suggestFix(input.value.name, input.value.version, info.versions, advisories));
	}
}
