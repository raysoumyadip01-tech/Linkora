import express from 'express';
import { getDatabaseStatus } from '../db/client.ts';

export const healthRouter = express.Router();

healthRouter.get('/', async (_req, res) => {
  const dbStatus = await getDatabaseStatus();
  res.json({
    status: 'operational',
    service: 'Linkora',
    tagline: 'Stop. Scan. Stay Safe.',
    timestamp: new Date().toISOString(),
    accountsAvailable: dbStatus.connected,
  });
});

healthRouter.get('/db', async (_req, res) => {
  const status = await getDatabaseStatus();
  res.json({
    connected: status.connected,
    type: status.type,
    message: status.message,
  });
});
