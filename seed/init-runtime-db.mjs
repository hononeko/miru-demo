#!/usr/bin/env bun
/**
 * Copies the immutable golden seeded SQLite database into the pod/container's ephemeral `/data`
 * scratch directory on startup (takes ~10ms, zero RWO PVC required).
 */
import fs from 'node:fs';
import path from 'node:path';

const sourcePath = process.env.DEMO_SEED_DB_PATH ?? '/app/seed-data/miru.db';
const targetPath = process.env.DEMO_RUNTIME_DB_PATH ?? '/data/miru.db';

if (!fs.existsSync(sourcePath)) {
	console.error(
		`[init-demo-db] Missing golden seed database at '${sourcePath}'. ` +
			'Use a CI-built miru-demo-mocks image with baked seed-data/miru.db or mount a seeded volume.'
	);
	process.exit(1);
}

const targetDir = path.dirname(targetPath);
fs.mkdirSync(targetDir, { recursive: true });

for (const suffix of ['', '-wal', '-shm', '-journal']) {
	fs.rmSync(`${targetPath}${suffix}`, { force: true });
}

fs.copyFileSync(sourcePath, targetPath);
fs.chmodSync(targetPath, 0o644);

const stat = fs.statSync(targetPath);
console.log(
	`[init-demo-db] Initialized ephemeral runtime DB '${targetPath}' from '${sourcePath}' (${stat.size} bytes)`
);
