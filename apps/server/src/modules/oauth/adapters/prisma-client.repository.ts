import { Injectable } from '@nestjs/common';
import { PrismaService } from '@/infra/prisma/prisma.service';
import type { ClientRepository, OAuthClient } from '../ports/client.repository';

@Injectable()
export class PrismaClientRepository implements ClientRepository {
	constructor(private readonly prisma: PrismaService) {}

	findById(id: string): Promise<OAuthClient | null> {
		return this.prisma.oauth_clients.findUnique({ where: { id } });
	}
}
