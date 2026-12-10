import { Injectable } from '@nestjs/common';
import { PrismaService } from '@/infra/prisma/prisma.service';
import type { ClientRepository, OAuthClient } from '../ports/client.repository';

@Injectable()
export class PrismaClientRepository implements ClientRepository {
	constructor(private readonly prisma: PrismaService) {}

	create(client: Omit<OAuthClient, 'created_at'>): Promise<OAuthClient> {
		return this.prisma.oauth_clients.create({ data: client });
	}

	findById(id: string): Promise<OAuthClient | null> {
		return this.prisma.oauth_clients.findUnique({ where: { id } });
	}
}
