import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import session from 'express-session';
import pgSession from 'connect-pg-simple';
import { Pool } from 'pg';
import { PrismaClient, Prisma } from '@prisma/client';
import { PrismaPg } from '@prisma/adapter-pg';
import { createHash, randomUUID } from 'node:crypto';
import { mkdir, readFile, writeFile, unlink } from 'node:fs/promises';
import path from 'node:path';
import multer from 'multer';
import argon2 from 'argon2';
import rateLimit from 'express-rate-limit';
import { fileTypeFromBuffer } from 'file-type';
import { z } from 'zod';
import { appendAudit, hashAuditEvent } from './audit.js';

const env = z.object({ DATABASE_URL: z.string().min(1), SESSION_SECRET: z.string().min(32), CLIENT_ORIGIN: z.string().url(), STORAGE_DIR: z.string().default('./storage'), PORT: z.coerce.number().default(4000), MAX_UPLOAD_BYTES: z.coerce.number().default(10_485_760), NODE_ENV: z.string().default('development') }).parse(process.env);
const pool = new Pool({ connectionString: env.DATABASE_URL });
const prisma = new PrismaClient({ adapter: new PrismaPg(pool) });
const PgStore = pgSession(session);
const app = express();
const storageRoot = path.resolve(env.STORAGE_DIR);
await mkdir(storageRoot, { recursive: true });

declare module 'express-session' { interface SessionData { userId?: string; csrf?: string } }
app.set('trust proxy', env.NODE_ENV === 'production' ? 1 : false);
app.use(helmet({ crossOriginResourcePolicy: { policy: 'same-site' }, contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'"], imgSrc: ["'self'", 'data:'], connectSrc: ["'self'"], objectSrc: ["'none'"], frameAncestors: ["'none'"] } } }));
app.use(cors({ origin: env.CLIENT_ORIGIN, credentials: true }));
app.use(express.json({ limit: '32kb' }));
app.use(session({ store: new PgStore({ pool, tableName: 'user_sessions', createTableIfMissing: false }), name: 'trustvault.sid', secret: env.SESSION_SECRET, resave: false, saveUninitialized: false, cookie: { httpOnly: true, secure: env.NODE_ENV === 'production', sameSite: 'lax', maxAge: 8 * 60 * 60 * 1000, path: '/' } }));

const asyncRoute = (fn: express.RequestHandler): express.RequestHandler => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);
const signedIn = asyncRoute(async (req,res,next) => { if (!req.session.userId) return res.status(401).json({ error: 'Authentication required' }); const user = await prisma.user.findFirst({ where: { id: req.session.userId, isActive: true }, select: { id: true, fullName: true, email: true, role: true } }); if (!user) { req.session.destroy(() => {}); return res.status(401).json({ error: 'Authentication required' }); } res.locals.user = user; next(); });
const csrf = (req: express.Request,res: express.Response,next: express.NextFunction) => { if (['GET','HEAD','OPTIONS'].includes(req.method)) return next(); const origin = req.get('origin'); if (origin !== env.CLIENT_ORIGIN || !req.session.csrf || req.get('x-csrf-token') !== req.session.csrf) return res.status(403).json({ error: 'Request verification failed' }); next(); };
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false });
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: env.MAX_UPLOAD_BYTES, files: 1 } });
const user = (res: express.Response) => res.locals.user as { id: string; fullName: string; email: string; role: string };
const tx = <T,>(fn: (db: Prisma.TransactionClient)=>Promise<T>):Promise<T> => prisma.$transaction(fn);

app.get('/api/v1/health', (_req,res) => res.json({ status: 'ok' }));
app.post('/api/v1/auth/register', authLimiter, asyncRoute(async (req,res) => {
  const input = z.object({ fullName: z.string().trim().min(1).max(120), email: z.string().trim().email().max(254), password: z.string().min(12).max(128) }).parse(req.body);
  const passwordHash = await argon2.hash(input.password, { type: argon2.argon2id });
  try { const created = await prisma.user.create({ data: { fullName: input.fullName, email: input.email.toLowerCase(), passwordHash }, select: { id: true } }); await new Promise<void>((resolve,reject)=>req.session.regenerate(e=>e?reject(e):resolve())); req.session.userId=created.id; req.session.csrf=randomUUID(); res.status(201).json({ user: { ...created, fullName: input.fullName, email: input.email.toLowerCase() }, csrfToken: req.session.csrf }); }
  catch (e) { if (e instanceof Prisma.PrismaClientKnownRequestError && e.code==='P2002') return res.status(409).json({error:'Account could not be created'}); throw e; }
}));
app.post('/api/v1/auth/login', authLimiter, asyncRoute(async (req,res) => {
  const input = z.object({ email: z.string().email().max(254), password: z.string().min(1).max(128) }).parse(req.body);
  const found=await prisma.user.findUnique({where:{email:input.email.toLowerCase()}}); const valid=found?.isActive && await argon2.verify(found.passwordHash,input.password);
  if(!valid) return res.status(401).json({error:'Email or password is incorrect'});
  await new Promise<void>((resolve,reject)=>req.session.regenerate(e=>e?reject(e):resolve())); req.session.userId=found!.id; req.session.csrf=randomUUID();
  await tx(db=>appendAudit(db,{actorId:found!.id,action:'LOGIN'})); res.json({user:{id:found!.id,fullName:found!.fullName,email:found!.email,role:found!.role},csrfToken:req.session.csrf});
}));
app.use('/api/v1', csrf);
app.get('/api/v1/auth/me',signedIn,(req,res)=>res.json({user:user(res),csrfToken:req.session.csrf}));
app.post('/api/v1/auth/logout',signedIn,asyncRoute(async(req,res)=>{req.session.destroy(e=>{if(e) return res.status(500).json({error:'Could not end session'});res.clearCookie('trustvault.sid',{path:'/'});res.status(204).end();});}));

async function access(docId:string, actorId:string, mode:'view'|'download') {
  const doc=await prisma.document.findFirst({where:{id:docId,deletedAt:null}}); if(!doc) return null;
  if(doc.ownerId===actorId) return doc;
  const account=await prisma.user.findFirst({where:{id:actorId,isActive:true},select:{role:true}}); if(account?.role==='ADMIN') return doc;
  const share=await prisma.documentShare.findFirst({where:{documentId:docId,recipientId:actorId,revokedAt:null}});
  if(!share || (mode==='download' && share.permission!=='DOWNLOAD')) return null;
  return doc;
}
const listDoc={id:true,originalFilename:true,mimeType:true,fileSize:true,checksum:true,createdAt:true,ownerId:true} as const;
app.get('/api/v1/documents/owned',signedIn,asyncRoute(async(_req,res)=>{const rows=await prisma.document.findMany({where:{ownerId:user(res).id,deletedAt:null},select:listDoc,orderBy:{createdAt:'desc'}});res.json(rows.map(d=>({...d,fileSize:d.fileSize.toString()})));}));
app.get('/api/v1/documents/shared',signedIn,asyncRoute(async(_req,res)=>{const rows=await prisma.documentShare.findMany({where:{recipientId:user(res).id,revokedAt:null,document:{deletedAt:null}},include:{document:{select:listDoc}},orderBy:{createdAt:'desc'}});res.json(rows.map(s=>({...s,document:{...s.document,fileSize:s.document.fileSize.toString()}})));}));
app.post('/api/v1/documents',signedIn,upload.single('file'),asyncRoute(async(req,res)=>{
  if(!req.file) return res.status(400).json({error:'Select a file'}); const type=await fileTypeFromBuffer(req.file.buffer); const allowed=new Set(['application/pdf','image/png','image/jpeg']);
  if(!type || !allowed.has(type.mime)) return res.status(415).json({error:'Only PDF, PNG, and JPEG files are supported'});
  const id=randomUUID(), storageKey=randomUUID(), safeName=path.basename(req.file.originalname).replace(/[\u0000-\u001f\u007f]/g,'_').slice(0,255)||'document'; const target=path.join(storageRoot,storageKey); await writeFile(target,req.file.buffer,{flag:'wx',mode:0o600});
  try { const result=await tx(async db=>{const d=await db.document.create({data:{id,ownerId:user(res).id,originalFilename:safeName,storageKey,mimeType:type.mime,fileSize:BigInt(req.file!.size),checksum:createHash('sha256').update(req.file!.buffer).digest('hex')}});await appendAudit(db,{actorId:user(res).id,action:'UPLOAD',documentId:id,metadata:{fileSize:req.file!.size,mimeType:type.mime}});return d;}); res.status(201).json({id:result.id,originalFilename:result.originalFilename,mimeType:result.mimeType,fileSize:result.fileSize.toString(),checksum:result.checksum,createdAt:result.createdAt}); }
  catch(e){await unlink(target).catch(()=>{});throw e;}
}));
app.get('/api/v1/documents/:id',signedIn,asyncRoute(async(req,res)=>{const doc=await access(req.params.id!,user(res).id,'view');if(!doc)return res.status(404).json({error:'Document not found'});res.json({id:doc.id,originalFilename:doc.originalFilename,mimeType:doc.mimeType,fileSize:doc.fileSize.toString(),createdAt:doc.createdAt,ownerId:doc.ownerId});}));
const streamDoc=(mode:'view'|'download'):express.RequestHandler=>asyncRoute(async(req,res)=>{const actor=user(res);const doc=await access(req.params.id!,actor.id,mode);if(!doc)return res.status(404).json({error:'Document not found'});const bytes=await readFile(path.join(storageRoot,doc.storageKey));await tx(db=>appendAudit(db,{actorId:actor.id,action:mode==='view'?'VIEW':'DOWNLOAD',documentId:doc.id}));res.set({'Cache-Control':'private, no-store','Pragma':'no-cache','X-Content-Type-Options':'nosniff','Content-Type':doc.mimeType,'Content-Length':String(bytes.length),'Content-Disposition':`${mode==='view'?'inline':'attachment'}; filename="${doc.originalFilename.replace(/["\\\r\n]/g,'_')}"`});res.send(bytes);});
app.get('/api/v1/documents/:id/view',signedIn,streamDoc('view'));
app.get('/api/v1/documents/:id/download',signedIn,streamDoc('download'));
app.get('/api/v1/documents/:id/shares',signedIn,asyncRoute(async(req,res)=>{if(!await prisma.document.findFirst({where:{id:req.params.id,ownerId:user(res).id,deletedAt:null}}))return res.status(404).json({error:'Document not found'});res.json(await prisma.documentShare.findMany({where:{documentId:req.params.id},include:{recipient:{select:{id:true,fullName:true,email:true}}},orderBy:{createdAt:'desc'}}));}));
app.post('/api/v1/documents/:id/shares',signedIn,asyncRoute(async(req,res)=>{const input=z.object({email:z.string().email(),permission:z.enum(['view','download'])}).parse(req.body);const owner=user(res);const result=await tx(async db=>{const doc=await db.document.findFirst({where:{id:req.params.id,ownerId:owner.id,deletedAt:null}});if(!doc) return null;const recipient=await db.user.findUnique({where:{email:input.email.toLowerCase()}});if(!recipient||recipient.id===owner.id||!recipient.isActive)return null;const permission=input.permission==='view'?'VIEW':'DOWNLOAD';const existing=await db.documentShare.findUnique({where:{documentId_recipientId:{documentId:doc.id,recipientId:recipient.id}}});const share=existing?await db.documentShare.update({where:{id:existing.id},data:{permission,revokedAt:null}}):await db.documentShare.create({data:{documentId:doc.id,ownerId:owner.id,recipientId:recipient.id,permission}});await appendAudit(db,{actorId:owner.id,action:'SHARE',documentId:doc.id,targetUserId:recipient.id,metadata:{permission:input.permission}});return share;});if(!result)return res.status(404).json({error:'Document or recipient not found'});res.status(201).json(result);}));
app.patch('/api/v1/documents/:id/shares/:shareId',signedIn,asyncRoute(async(req,res)=>{const input=z.object({permission:z.enum(['view','download'])}).parse(req.body);const owner=user(res);const result=await tx(async db=>{const share=await db.documentShare.findFirst({where:{id:req.params.shareId,documentId:req.params.id,ownerId:owner.id,revokedAt:null,document:{deletedAt:null}}});if(!share)return null;const updated=await db.documentShare.update({where:{id:share.id},data:{permission:input.permission==='view'?'VIEW':'DOWNLOAD'}});await appendAudit(db,{actorId:owner.id,action:'PERMISSION_CHANGE',documentId:share.documentId,targetUserId:share.recipientId,metadata:{permission:input.permission}});return updated;});if(!result)return res.status(404).json({error:'Share not found'});res.json(result);}));
app.delete('/api/v1/documents/:id/shares/:shareId',signedIn,asyncRoute(async(req,res)=>{const owner=user(res);const result=await tx(async db=>{const share=await db.documentShare.findFirst({where:{id:req.params.shareId,documentId:req.params.id,ownerId:owner.id,revokedAt:null,document:{deletedAt:null}}});if(!share)return null;await db.documentShare.update({where:{id:share.id},data:{revokedAt:new Date()}});await appendAudit(db,{actorId:owner.id,action:'REVOKE',documentId:share.documentId,targetUserId:share.recipientId});return true;});if(!result)return res.status(404).json({error:'Share not found'});res.status(204).end();}));
app.delete('/api/v1/documents/:id',signedIn,asyncRoute(async(req,res)=>{const owner=user(res);const result=await tx(async db=>{const doc=await db.document.findFirst({where:{id:req.params.id,ownerId:owner.id,deletedAt:null}});if(!doc)return null;await db.document.update({where:{id:doc.id},data:{deletedAt:new Date()}});await appendAudit(db,{actorId:owner.id,action:'DELETE',documentId:doc.id});return doc;});if(!result)return res.status(404).json({error:'Document not found'});await unlink(path.join(storageRoot,result.storageKey)).catch(()=>{});res.status(204).end();}));
app.get('/api/v1/documents/:id/audit',signedIn,asyncRoute(async(req,res)=>{const actor=user(res);const doc=await prisma.document.findFirst({where:{id:req.params.id,deletedAt:null,OR:[{ownerId:actor.id},{shares:{some:{recipientId:actor.id,revokedAt:null}}}]}});if(!doc)return res.status(404).json({error:'Document not found'});const rows=await prisma.auditLog.findMany({where:{documentId:doc.id},orderBy:{sequenceNumber:'desc'},take:100,select:{sequenceNumber:true,action:true,actorId:true,targetUserId:true,timestamp:true,metadata:true,currentHash:true,previousHash:true}});res.json(rows.map(row=>({...row,sequenceNumber:row.sequenceNumber.toString()})));}));
app.get('/api/v1/audit/verify',signedIn,asyncRoute(async(_req,res)=>{const actor=user(res);if(actor.role!=='ADMIN')return res.status(403).json({error:'Administrator access required'});const rows=await prisma.auditLog.findMany({orderBy:{sequenceNumber:'asc'}});let previous='0'.repeat(64);for(const row of rows){const current=hashAuditEvent({actorId:row.actorId,action:row.action,documentId:row.documentId,targetUserId:row.targetUserId,timestamp:row.timestamp.toISOString(),metadata:row.metadata,previousHash:row.previousHash});if(row.previousHash!==previous||row.currentHash!==current)return res.json({valid:false,checked:rows.length,failedAt:row.sequenceNumber.toString()});previous=row.currentHash;}res.json({valid:true,checked:rows.length});}));
app.get('/api/v1/audit',signedIn,asyncRoute(async(_req,res)=>{const actor=user(res);const rows=await prisma.auditLog.findMany({where:actor.role==='ADMIN'?{}:{OR:[{actorId:actor.id},{document:{ownerId:actor.id}}]},orderBy:{sequenceNumber:'desc'},take:100,select:{sequenceNumber:true,action:true,actorId:true,documentId:true,targetUserId:true,timestamp:true,metadata:true,currentHash:true}});res.json(rows.map(row=>({...row,sequenceNumber:row.sequenceNumber.toString()})));}));
const adminOnly=(req:express.Request,res:express.Response,next:express.NextFunction)=>user(res).role==='ADMIN'?next():res.status(403).json({error:'Administrator access required'});
app.get('/api/v1/admin/users',signedIn,adminOnly,asyncRoute(async(_req,res)=>res.json(await prisma.user.findMany({select:{id:true,fullName:true,email:true,role:true,isActive:true,createdAt:true},orderBy:{createdAt:'desc'},take:200}))));
app.get('/api/v1/admin/documents',signedIn,adminOnly,asyncRoute(async(_req,res)=>{const rows=await prisma.document.findMany({where:{deletedAt:null},include:{owner:{select:{id:true,fullName:true,email:true}}},orderBy:{createdAt:'desc'},take:200});res.json(rows.map(d=>({...d,fileSize:d.fileSize.toString(),storageKey:undefined})));}));
app.use((err:unknown,_req:express.Request,res:express.Response,_next:express.NextFunction)=>{console.error(err);if(err instanceof z.ZodError)return res.status(400).json({error:'Invalid request'});if(err instanceof multer.MulterError)return res.status(400).json({error:'Upload rejected'});res.status(500).json({error:'Internal server error'});});
const server=app.listen(env.PORT,()=>console.log(`TrustVault API listening on ${env.PORT}`));
const shutdown=()=>{server.close(()=>{void prisma.$disconnect();void pool.end();});};process.on('SIGTERM',shutdown);process.on('SIGINT',shutdown);