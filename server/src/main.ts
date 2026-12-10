import 'dotenv/config';
import { app, env, prisma, pool } from './index.js';

const server = app.listen(env.PORT, () => console.log(`TrustVault API listening on ${env.PORT}`));
const shutdown = () => server.close(() => { void prisma.$disconnect(); void pool.end(); });
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
