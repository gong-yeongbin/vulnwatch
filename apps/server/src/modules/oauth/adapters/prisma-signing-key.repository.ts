import { Injectable } from '@nestjs/common';
import type { Prisma } from '@/generated/prisma/client';
import { CipherService } from '@/infra/cipher/cipher.service';
import { PrismaService } from '@/infra/prisma/prisma.service';
import type { SigningKeyRepository, StoredSigningKey } from '../ports/signing-key.repository';

// 개인 JWK는 VULNWATCH_KEY_ENCRYPTION_KEY로 암호화해 private_jwk_enc에 둔다. DB가 새어도 서명 키는 바로 쓸 수 없다
@Injectable()
export class PrismaSigningKeyRepository implements SigningKeyRepository {
	constructor(
		private readonly prisma: PrismaService,
		private readonly cipher: CipherService,
	) {}

	async listUsable(retiredAfter: Date): Promise<StoredSigningKey[]> {
		const rows = await this.prisma.signing_keys.findMany({
			where: { OR: [{ retired_at: null }, { retired_at: { gt: retiredAfter } }] },
			orderBy: { created_at: 'desc' },
		});
		return rows.map(({ private_jwk_enc, ...row }) => ({
			...row,
			public_jwk: row.public_jwk as Record<string, unknown>,
			private_jwk: JSON.parse(this.cipher.decrypt(private_jwk_enc)) as Record<string, unknown>,
		}));
	}

	async rotate({ private_jwk, ...next }: Omit<StoredSigningKey, 'retired_at'>, now: Date, retiredBefore: Date): Promise<void> {
		const data = { ...next, public_jwk: next.public_jwk as Prisma.InputJsonValue, private_jwk_enc: this.cipher.encrypt(JSON.stringify(private_jwk)) };
		await this.prisma.$transaction([
			this.prisma.signing_keys.updateMany({ where: { retired_at: null }, data: { retired_at: now } }),
			this.prisma.signing_keys.create({ data }),
			this.prisma.signing_keys.deleteMany({ where: { retired_at: { lt: retiredBefore } } }),
		]);
	}
}
