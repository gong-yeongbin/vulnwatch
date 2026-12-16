import { Injectable } from '@nestjs/common';
import { PrismaService } from '@/infra/prisma/prisma.service';
import type { RefreshTokenRepository, RefreshTokenRow } from '../ports/refresh-token.repository';

@Injectable()
export class PrismaRefreshTokenRepository implements RefreshTokenRepository {
	constructor(private readonly prisma: PrismaService) {}

	async create(row: { token_hash: string; family_id: string; user_id: number; client_id: string; expires_at: Date }): Promise<void> {
		await this.prisma.refresh_tokens.create({ data: row });
	}

	findByHash(tokenHash: string): Promise<RefreshTokenRow | null> {
		return this.prisma.refresh_tokens.findUnique({ where: { token_hash: tokenHash }, omit: { token_hash: true, created_at: true } });
	}

	async markUsed(id: bigint, now: Date): Promise<boolean> {
		// used_at IS NULL 조건부 갱신이라 동시에 같은 토큰이 와도 한 요청만 1행을 바꾼다
		const { count } = await this.prisma.refresh_tokens.updateMany({ where: { id, used_at: null }, data: { used_at: now } });
		return count === 1;
	}

	async revokeFamily(familyId: string, now: Date): Promise<void> {
		await this.prisma.refresh_tokens.updateMany({ where: { family_id: familyId, revoked_at: null }, data: { revoked_at: now } });
	}

	async deleteExpiredByUser(userId: number, now: Date): Promise<void> {
		await this.prisma.refresh_tokens.deleteMany({ where: { user_id: userId, expires_at: { lte: now } } });
	}
}
