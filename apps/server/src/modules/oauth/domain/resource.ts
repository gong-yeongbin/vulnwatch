// RFC 8707 resource 파라미터. 액세스 토큰의 aud는 항상 vulnwatch 주소 하나다(CLI와 MCP가 같은 토큰을 쓴다).
// MCP 클라이언트는 MCP 서버 주소(<vulnwatch>/mcp)를 보내므로 그것도 같은 대상으로 받는다. 없으면 기본 대상이다
export function acceptsResource(resource: string | undefined, publicUrl: string): boolean {
	if (resource === undefined || resource === '') return true;
	const trimmed = resource.replace(/\/+$/, '');
	return trimmed === publicUrl || trimmed === `${publicUrl}/mcp`;
}
