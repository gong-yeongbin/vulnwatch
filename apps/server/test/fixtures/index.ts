import { readFileSync } from 'node:fs';
import { join } from 'node:path';

// test/fixtures 아래 파일을 읽는다
export const fixturePath = (...parts: string[]) => join(__dirname, ...parts);
export const readFixture = (...parts: string[]) => readFileSync(fixturePath(...parts));
// msw HttpResponse.arrayBuffer()에 넘길 ArrayBuffer(Buffer가 가리키는 구간만)
export const arrayBufferOf = (buffer: Buffer) => buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength) as ArrayBuffer;
export const osvFixture = (id: string): unknown => JSON.parse(readFixture('osv', `${id}.json`).toString('utf8'));
export const kevFixture = (): unknown => JSON.parse(readFixture('kev', 'known_exploited_vulnerabilities.json').toString('utf8'));
export const nodeIndexFixture = (): unknown => JSON.parse(readFixture('node', 'index.json').toString('utf8'));
export const nodeScheduleFixture = (): unknown => JSON.parse(readFixture('node', 'schedule.json').toString('utf8'));
