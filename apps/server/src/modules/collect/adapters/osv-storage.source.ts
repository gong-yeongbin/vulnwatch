import { createWriteStream } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { ReadableStream } from 'node:stream/web';
import { Injectable } from '@nestjs/common';
import yauzl, { type Entry, type ZipFile } from 'yauzl';
import { HttpsClient } from '@/infra/https/https.client';
import { type ModifiedEntry, parseModifiedLine } from '../domain/modified-list';
import type { OsvDump, OsvSource } from '../ports/osv.source';

// OSV 공개 버킷의 npm 데이터. 형식은 https://google.github.io/osv.dev/data/
export const OSV_BASE_URL = 'https://osv-vulnerabilities.storage.googleapis.com/npm';

const bodyOf = (response: Response) => Readable.fromWeb(response.body as ReadableStream);

function openZip(path: string): Promise<ZipFile> {
	return new Promise((resolve, reject) => yauzl.open(path, { lazyEntries: true }, (error, zip) => (error ? reject(error) : resolve(zip))));
}

function nextEntry(zip: ZipFile): Promise<Entry | null> {
	return new Promise((resolve, reject) => {
		const cleanup = () => {
			zip.off('entry', onEntry);
			zip.off('end', onEnd);
			zip.off('error', onError);
		};
		const onEntry = (entry: Entry) => (cleanup(), resolve(entry));
		const onEnd = () => (cleanup(), resolve(null));
		const onError = (error: Error) => (cleanup(), reject(error));
		zip.on('entry', onEntry);
		zip.on('end', onEnd);
		zip.on('error', onError);
		zip.readEntry();
	});
}

async function readEntry(zip: ZipFile, entry: Entry): Promise<Buffer> {
	const stream = await new Promise<Readable>((resolve, reject) => zip.openReadStream(entry, (error, opened) => (error ? reject(error) : resolve(opened))));
	return Buffer.concat((await stream.toArray()) as Buffer[]);
}

function parseJson(buffer: Buffer): unknown {
	try {
		return JSON.parse(buffer.toString('utf8'));
	} catch {
		return undefined;
	}
}

// zip의 .json 항목을 하나씩. 덤프가 커서 한 번에 메모리에 올리지 않는다
async function* readJsonEntries(path: string): AsyncGenerator<unknown> {
	const zip = await openZip(path);
	try {
		for (let entry = await nextEntry(zip); entry; entry = await nextEntry(zip)) {
			if (entry.fileName.endsWith('.json')) yield parseJson(await readEntry(zip, entry));
		}
	} finally {
		zip.close();
	}
}

@Injectable()
export class OsvStorageSource implements OsvSource {
	constructor(private readonly https: HttpsClient) {}

	// 덤프를 임시 파일로 받아 둔다. dispose()가 지운다
	async downloadDump(): Promise<OsvDump> {
		const dir = await mkdtemp(join(tmpdir(), 'vulnwatch-osv-'));
		const path = join(dir, 'all.zip');
		try {
			await pipeline(bodyOf(await this.https.get(`${OSV_BASE_URL}/all.zip`)), createWriteStream(path));
		} catch (error) {
			await rm(dir, { recursive: true, force: true });
			throw error;
		}
		return { records: () => readJsonEntries(path), dispose: () => rm(dir, { recursive: true, force: true }) };
	}

	// 목록이 최신순이라 since보다 오래된 줄에서 멈추고 나머지는 받지 않는다
	async modifiedSince(since: Date): Promise<ModifiedEntry[]> {
		const body = bodyOf(await this.https.get(`${OSV_BASE_URL}/modified_id.csv`));
		const lines = createInterface({ input: body, crlfDelay: Infinity });
		const entries: ModifiedEntry[] = [];
		try {
			for await (const line of lines) {
				if (line === '') continue;
				const entry = parseModifiedLine(line);
				if (entry.modified < since) break;
				entries.push(entry);
			}
		} finally {
			lines.close();
			body.destroy();
		}
		return entries;
	}

	async fetchRecord(id: string): Promise<unknown> {
		const response = await this.https.find(`${OSV_BASE_URL}/${encodeURIComponent(id)}.json`);
		return response ? response.json() : null;
	}
}
