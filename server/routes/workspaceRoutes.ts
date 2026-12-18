import express from 'express';
import crypto from 'node:crypto';
import {
  createIncidentRecord,
  deleteIncidentRecord,
  getDatabaseStatus,
  getUserAwarenessProgress,
  getUserIncidentById,
  listUserIncidents,
  saveUserAwarenessProgress,
  updateIncidentRecord,
} from '../db/client.ts';
import {
  analyzeSecurityHeadersUrl,
  checkIpOrDomainReputation,
  performDnsLookup,
  ToolValidationError,
} from '../engine/toolsLab.ts';
import {
  INCIDENT_PLAYBOOKS,
  INCIDENT_WORKFLOW_STEPS,
  sanitizeMultilineText,
  sanitizeSingleLineText,
  VALID_INCIDENT_CATEGORIES,
  VALID_INCIDENT_SEVERITIES,
  VALID_INCIDENT_STATUSES,
} from '../engine/incidentCatalog.ts';
import {
  AWARENESS_SCENARIOS,
  AWARENESS_TOPICS,
  getAwarenessScenarioById,
  getAwarenessTopicById,
  getDailyCyberTip,
  gradeTopicQuiz,
} from '../engine/awarenessCatalog.ts';
import { requireAuth, verifySameOrigin } from '../security/auth.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import type {
  AwarenessTopicId,
  IncidentCategory,
  IncidentEvidenceAttachment,
  IncidentRecord,
  IncidentSeverity,
  IncidentStatus,
  IncidentTimelineEntry,
} from '../types/index.ts';

export const workspaceRouter = express.Router();

const workspaceMutationLimit = createRateLimiter({
  windowMs: 60 * 1000,
  maxRequests: 60,
  message: 'Too many workspace updates. Please wait a minute before trying again.',
});

const ALLOWED_EVIDENCE_EXTENSIONS = new Set(['.txt', '.eml', '.json', '.csv', '.log']);
const ALLOWED_EVIDENCE_MIMES = new Set([
  '',
  'text/plain',
  'message/rfc822',
  'application/json',
  'text/csv',
  'application/vnd.ms-excel',
]);
const MAX_EVIDENCE_BYTES = 256 * 1024; // 256 KB strict cap

function validateEvidenceFileInput(raw: unknown): {
  valid: boolean;
  attachment?: IncidentEvidenceAttachment;
  error?: string;
} {
  if (!raw || typeof raw !== 'object') {
    return { valid: false, error: 'Invalid evidence attachment format.' };
  }
  const obj = raw as Record<string, unknown>;
  const rawName = sanitizeSingleLineText(obj.filename, 140).replace(/[/\\]/g, '_');
  if (!rawName) {
    return { valid: false, error: 'Evidence filename is required.' };
  }

  const dotIdx = rawName.lastIndexOf('.');
  const ext = dotIdx >= 0 ? rawName.slice(dotIdx).toLowerCase() : '';
  if (!ALLOWED_EVIDENCE_EXTENSIONS.has(ext)) {
    return {
      valid: false,
      error: 'Only plain-text evidence files (.txt, .eml, .json, .csv, .log) are accepted.',
    };
  }

  const mimeType = typeof obj.mimeType === 'string' ? obj.mimeType.trim().toLowerCase().slice(0, 80) : 'text/plain';
  if (!ALLOWED_EVIDENCE_MIMES.has(mimeType)) {
    return {
      valid: false,
      error: 'Unsupported evidence MIME type. Upload plain-text evidence files only.',
    };
  }

  const content = typeof obj.content === 'string' ? obj.content : '';
  const byteSize = Buffer.byteLength(content, 'utf8');
  if (byteSize === 0 || byteSize > MAX_EVIDENCE_BYTES) {
    return {
      valid: false,
      error: 'Evidence file content must be between 1 byte and 256 KB.',
    };
  }

  // Reject binary/executable signatures or null bytes
  if (
    content.includes('\u0000') ||
    content.startsWith('MZ') ||
    content.startsWith('\u007fELF')
  ) {
    return {
      valid: false,
      error: 'Executable or binary files are blocked for security.',
    };
  }

  const safeExcerpt = sanitizeMultilineText(content, 2000);
  return {
    valid: true,
    attachment: {
      id: crypto.randomUUID(),
      filename: rawName,
      mimeType: mimeType || 'text/plain',
      sizeBytes: byteSize,
      excerpt: safeExcerpt,
      addedAt: new Date().toISOString(),
    },
  };
}

// ============================================================================
// 1. Cybersecurity Tools Lab Routes (Safe Server-Side Utilities)
// ============================================================================

const toolsLookupLimit = createRateLimiter({
  windowMs: 60 * 1000,
  maxRequests: 30,
  message: 'Too many tool lookup requests. Please wait a minute before trying again.',
});

workspaceRouter.post('/tools/headers', verifySameOrigin, toolsLookupLimit, async (req, res) => {
  try {
    const rawUrl = typeof req.body?.url === 'string' ? req.body.url : '';
    const analysis = await analyzeSecurityHeadersUrl(rawUrl);
    res.json({ result: analysis });
  } catch (err: unknown) {
    if (err instanceof ToolValidationError) {
      res.status(err.statusCode).json({ error: err.message });
      return;
    }
    console.error('[Tools Lab Headers]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Could not inspect HTTP security headers for this URL right now.' });
  }
});

workspaceRouter.post('/tools/dns', verifySameOrigin, toolsLookupLimit, async (req, res) => {
  try {
    const rawDomain = typeof req.body?.domain === 'string' ? req.body.domain : '';
    const result = await performDnsLookup(rawDomain);
    res.json({ result });
  } catch (err: unknown) {
    if (err instanceof ToolValidationError) {
      res.status(err.statusCode).json({ error: err.message });
      return;
    }
    console.error('[Tools Lab DNS]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Could not perform DNS lookup right now.' });
  }
});

workspaceRouter.post('/tools/reputation', verifySameOrigin, toolsLookupLimit, async (req, res) => {
  try {
    const rawTarget = typeof req.body?.target === 'string' ? req.body.target : '';
    const result = await checkIpOrDomainReputation(rawTarget);
    res.json({ result });
  } catch (err: unknown) {
    if (err instanceof ToolValidationError) {
      res.status(err.statusCode).json({ error: err.message });
      return;
    }
    console.error('[Tools Lab Reputation]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Could not check IP or domain reputation right now.' });
  }
});

// ============================================================================
// 2. Incident Response Workflow Routes (Strictly Private Per Authenticated User)
// ============================================================================

workspaceRouter.get('/incidents/guide', (_req, res) => {
  res.json({
    steps: INCIDENT_WORKFLOW_STEPS,
    playbooks: Object.values(INCIDENT_PLAYBOOKS),
  });
});

workspaceRouter.get('/incidents', requireAuth, async (req, res) => {
  try {
    const rawStatus = typeof req.query.status === 'string' ? req.query.status : 'all';
    const rawSeverity = typeof req.query.severity === 'string' ? req.query.severity : 'all';
    const rawSearch = typeof req.query.search === 'string' ? req.query.search.slice(0, 120) : '';

    const status = VALID_INCIDENT_STATUSES.has(rawStatus as IncidentStatus)
      ? (rawStatus as IncidentStatus)
      : 'all';
    const severity = VALID_INCIDENT_SEVERITIES.has(rawSeverity as IncidentSeverity)
      ? (rawSeverity as IncidentSeverity)
      : 'all';

    const incidents = await listUserIncidents(req.user!.id, {
      status,
      severity,
      search: rawSearch,
    });

    res.json({ incidents });
  } catch (err) {
    console.error('[Workspace Incidents GET]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Could not load your incident records right now.' });
  }
});

workspaceRouter.post('/incidents', verifySameOrigin, requireAuth, workspaceMutationLimit, async (req, res) => {
  try {
    const dbStatus = await getDatabaseStatus();
    if (!dbStatus.connected) {
      res.status(503).json({ error: 'Incident storage is temporarily unavailable.' });
      return;
    }

    const body = req.body ?? {};
    const title = sanitizeSingleLineText(body.title, 160);
    const category = typeof body.category === 'string' ? body.category.trim() : '';
    const severity = typeof body.severity === 'string' ? body.severity.trim() : '';
    const status = typeof body.status === 'string' ? body.status.trim() : 'reported';
    const occurredAt = sanitizeSingleLineText(body.occurredAt, 64) || new Date().toISOString();
    const affectedAsset = sanitizeSingleLineText(body.affectedAsset, 200);
    const description = sanitizeMultilineText(body.description, 4000);
    const evidenceNotes = sanitizeMultilineText(body.evidenceNotes, 4000);

    if (title.length < 3) {
      res.status(400).json({ error: 'Please provide an incident title (at least 3 characters).' });
      return;
    }
    if (!VALID_INCIDENT_CATEGORIES.has(category)) {
      res.status(400).json({ error: 'Please choose a valid incident category.' });
      return;
    }
    if (!VALID_INCIDENT_SEVERITIES.has(severity as IncidentSeverity)) {
      res.status(400).json({ error: 'Please select a valid severity (Low, Medium, High, or Critical).' });
      return;
    }
    if (!VALID_INCIDENT_STATUSES.has(status as IncidentStatus)) {
      res.status(400).json({ error: 'Invalid incident status selected.' });
      return;
    }
    if (!affectedAsset) {
      res.status(400).json({ error: 'Please note the affected account, link, email, or device.' });
      return;
    }
    if (description.length < 5) {
      res.status(400).json({ error: 'Please briefly describe what happened (at least 5 characters).' });
      return;
    }

    const evidenceFiles: IncidentEvidenceAttachment[] = [];
    if (Array.isArray(body.evidenceFiles)) {
      for (const rawFile of body.evidenceFiles.slice(0, 3)) {
        const check = validateEvidenceFileInput(rawFile);
        if (!check.valid || !check.attachment) {
          res.status(400).json({ error: check.error || 'Invalid evidence attachment.' });
          return;
        }
        evidenceFiles.push(check.attachment);
      }
    }

    const now = new Date().toISOString();
    const initialSteps: number[] = Array.isArray(body.completedSteps)
      ? Array.from(
          new Set<number>(
            body.completedSteps.filter(
              (n: unknown): n is number => typeof n === 'number' && Number.isInteger(n) && n >= 1 && n <= 8
            )
          )
        ).sort((a, b) => a - b)
      : [1];

    const timeline: IncidentTimelineEntry[] = [
      {
        id: crypto.randomUUID(),
        timestamp: now,
        actor: req.user!.fullName || req.user!.email,
        summary: `Incident reported (${severity.toUpperCase()} · ${INCIDENT_PLAYBOOKS[category as IncidentCategory].label}).`,
      },
    ];
    if (evidenceFiles.length > 0) {
      timeline.push({
        id: crypto.randomUUID(),
        timestamp: now,
        actor: req.user!.fullName || req.user!.email,
        summary: `Attached ${evidenceFiles.length} plain-text evidence reference(s).`,
      });
    }

    const newIncident: IncidentRecord = {
      id: crypto.randomUUID(),
      userId: req.user!.id,
      title,
      category: category as IncidentCategory,
      severity: severity as IncidentSeverity,
      status: status as IncidentStatus,
      occurredAt,
      affectedAsset,
      description,
      evidenceNotes,
      evidenceFiles,
      completedSteps: initialSteps,
      timeline,
      createdAt: now,
      updatedAt: now,
    };

    const created = await createIncidentRecord(newIncident);
    res.status(201).json({ incident: created });
  } catch (err) {
    console.error('[Workspace Incidents POST]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Could not save this incident report right now.' });
  }
});

workspaceRouter.get('/incidents/:id', requireAuth, async (req, res) => {
  try {
    const incident = await getUserIncidentById(req.params.id, req.user!.id);
    if (!incident) {
      res.status(404).json({ error: 'Incident record not found.' });
      return;
    }
    res.json({ incident });
  } catch (err) {
    console.error('[Workspace Incidents GET ID]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Could not retrieve this incident record.' });
  }
});

workspaceRouter.patch('/incidents/:id', verifySameOrigin, requireAuth, workspaceMutationLimit, async (req, res) => {
  try {
    const existing = await getUserIncidentById(req.params.id, req.user!.id);
    if (!existing) {
      res.status(404).json({ error: 'Incident record not found.' });
      return;
    }

    const body = req.body ?? {};
    const actor = req.user!.fullName || req.user!.email;
    const now = new Date().toISOString();
    const timeline = [...existing.timeline];
    const updates: Parameters<typeof updateIncidentRecord>[2] = {};

    if (body.severity !== undefined) {
      if (!VALID_INCIDENT_SEVERITIES.has(body.severity)) {
        res.status(400).json({ error: 'Invalid severity level.' });
        return;
      }
      if (body.severity !== existing.severity) {
        updates.severity = body.severity;
        timeline.unshift({
          id: crypto.randomUUID(),
          timestamp: now,
          actor,
          summary: `Severity updated from ${existing.severity} to ${body.severity}.`,
        });
      }
    }

    if (body.status !== undefined) {
      if (!VALID_INCIDENT_STATUSES.has(body.status)) {
        res.status(400).json({ error: 'Invalid status.' });
        return;
      }
      if (body.status !== existing.status) {
        updates.status = body.status;
        timeline.unshift({
          id: crypto.randomUUID(),
          timestamp: now,
          actor,
          summary: `Status changed from ${existing.status} to ${body.status}.`,
        });
      }
    }

    if (body.evidenceNotes !== undefined) {
      if (typeof body.evidenceNotes !== 'string') {
        res.status(400).json({ error: 'Invalid evidence notes.' });
        return;
      }
      const cleanNotes = sanitizeMultilineText(body.evidenceNotes, 4000);
      if (cleanNotes !== existing.evidenceNotes) {
        updates.evidenceNotes = cleanNotes;
        timeline.unshift({
          id: crypto.randomUUID(),
          timestamp: now,
          actor,
          summary: 'Updated evidence notes.',
        });
      }
    }

    if (body.completedSteps !== undefined) {
      if (!Array.isArray(body.completedSteps)) {
        res.status(400).json({ error: 'Invalid completed steps list.' });
        return;
      }
      const normalized: number[] = Array.from(
        new Set<number>(
          body.completedSteps.filter(
            (n: unknown): n is number => typeof n === 'number' && Number.isInteger(n) && n >= 1 && n <= 8
          )
        )
      ).sort((a, b) => a - b);
      updates.completedSteps = normalized;
    }

    const timelineNote = sanitizeSingleLineText(body.timelineNote, 400);
    if (timelineNote) {
      timeline.unshift({
        id: crypto.randomUUID(),
        timestamp: now,
        actor,
        summary: timelineNote,
      });
    }

    if (body.addEvidenceFile !== undefined) {
      if (existing.evidenceFiles.length >= 5) {
        res.status(400).json({ error: 'Maximum of 5 evidence files per incident reached.' });
        return;
      }
      const check = validateEvidenceFileInput(body.addEvidenceFile);
      if (!check.valid || !check.attachment) {
        res.status(400).json({ error: check.error || 'Invalid evidence file.' });
        return;
      }
      updates.evidenceFiles = [...existing.evidenceFiles, check.attachment];
      timeline.unshift({
        id: crypto.randomUUID(),
        timestamp: now,
        actor,
        summary: `Added plain-text evidence file: ${check.attachment.filename}.`,
      });
    }

    updates.timeline = timeline.slice(0, 50);
    const updated = await updateIncidentRecord(req.params.id, req.user!.id, updates);
    if (!updated) {
      res.status(404).json({ error: 'Incident record not found.' });
      return;
    }

    res.json({ incident: updated });
  } catch (err) {
    console.error('[Workspace Incidents PATCH]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Could not update this incident record right now.' });
  }
});

workspaceRouter.delete('/incidents/:id', verifySameOrigin, requireAuth, async (req, res) => {
  try {
    const deleted = await deleteIncidentRecord(req.params.id, req.user!.id);
    if (!deleted) {
      res.status(404).json({ error: 'Incident record not found.' });
      return;
    }
    res.json({ success: true });
  } catch (err) {
    console.error('[Workspace Incidents DELETE]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Could not delete this incident record right now.' });
  }
});

// ============================================================================
// 3. Cyber Awareness Center Routes (Open to Guests + Persisted for Signed-In Users)
// ============================================================================

workspaceRouter.get('/awareness', async (req, res) => {
  try {
    const progress = req.user ? await getUserAwarenessProgress(req.user.id) : null;
    res.json({
      dailyTip: getDailyCyberTip(),
      topics: AWARENESS_TOPICS,
      scenarios: AWARENESS_SCENARIOS,
      progress,
      persisted: !!req.user,
    });
  } catch (err) {
    console.error('[Workspace Awareness GET]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Could not load Cyber Awareness Center right now.' });
  }
});

workspaceRouter.post('/awareness/topic-complete', verifySameOrigin, async (req, res) => {
  try {
    const { topicId } = req.body ?? {};
    const topic = typeof topicId === 'string' ? getAwarenessTopicById(topicId) : undefined;
    if (!topic) {
      res.status(400).json({ error: 'Unknown learning topic.' });
      return;
    }

    if (!req.user) {
      res.json({ persisted: false, topicId: topic.id, progress: null });
      return;
    }

    const current = await getUserAwarenessProgress(req.user.id);
    const set = new Set<AwarenessTopicId>(current.completedTopicIds);
    set.add(topic.id);

    const saved = await saveUserAwarenessProgress(req.user.id, {
      ...current,
      completedTopicIds: Array.from(set),
    });

    res.json({ persisted: true, topicId: topic.id, progress: saved });
  } catch (err) {
    console.error('[Workspace Awareness Topic Complete]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Could not save topic completion right now.' });
  }
});

workspaceRouter.post('/awareness/quiz-submit', verifySameOrigin, async (req, res) => {
  try {
    const { topicId, answers } = req.body ?? {};
    const topic = typeof topicId === 'string' ? getAwarenessTopicById(topicId) : undefined;
    if (!topic) {
      res.status(400).json({ error: 'Unknown quiz topic.' });
      return;
    }
    if (!answers || typeof answers !== 'object' || Array.isArray(answers)) {
      res.status(400).json({ error: 'Please answer the quiz questions before submitting.' });
      return;
    }

    const cleanAnswers: Record<string, number> = {};
    for (const q of topic.quiz) {
      const rawChoice = (answers as Record<string, unknown>)[q.id];
      if (typeof rawChoice === 'number' && Number.isInteger(rawChoice) && rawChoice >= 0 && rawChoice < q.options.length) {
        cleanAnswers[q.id] = rawChoice;
      }
    }

    const grading = gradeTopicQuiz(topic, cleanAnswers);

    if (!req.user) {
      res.json({ persisted: false, grading, progress: null });
      return;
    }

    const current = await getUserAwarenessProgress(req.user.id);
    const topicSet = new Set<AwarenessTopicId>(current.completedTopicIds);
    if (grading.passed) {
      topicSet.add(topic.id);
    }

    const saved = await saveUserAwarenessProgress(req.user.id, {
      ...current,
      completedTopicIds: Array.from(topicSet),
      quizResults: {
        ...current.quizResults,
        [topic.id]: {
          score: grading.score,
          total: grading.total,
          passed: grading.passed,
          completedAt: new Date().toISOString(),
        },
      },
    });

    res.json({ persisted: true, grading, progress: saved });
  } catch (err) {
    console.error('[Workspace Awareness Quiz]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Could not grade quiz answers right now.' });
  }
});

workspaceRouter.post('/awareness/scenario-submit', verifySameOrigin, async (req, res) => {
  try {
    const { scenarioId, choiceId } = req.body ?? {};
    const scenario = typeof scenarioId === 'string' ? getAwarenessScenarioById(scenarioId) : undefined;
    if (!scenario) {
      res.status(400).json({ error: 'Unknown scenario challenge.' });
      return;
    }

    const selected = scenario.choices.find((c) => c.id === choiceId);
    if (!selected) {
      res.status(400).json({ error: 'Please select a valid action option.' });
      return;
    }

    const safeChoice = scenario.choices.find((c) => c.isSafe);

    if (!req.user) {
      res.json({
        persisted: false,
        isSafe: selected.isSafe,
        feedback: selected.feedback,
        safeChoiceId: safeChoice?.id,
        progress: null,
      });
      return;
    }

    const current = await getUserAwarenessProgress(req.user.id);
    const scenarioSet = new Set<string>(current.completedScenarioIds);
    if (selected.isSafe) {
      scenarioSet.add(scenario.id);
    }

    const saved = await saveUserAwarenessProgress(req.user.id, {
      ...current,
      completedScenarioIds: Array.from(scenarioSet),
    });

    res.json({
      persisted: true,
      isSafe: selected.isSafe,
      feedback: selected.feedback,
      safeChoiceId: safeChoice?.id,
      progress: saved,
    });
  } catch (err) {
    console.error('[Workspace Awareness Scenario]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Could not evaluate scenario response right now.' });
  }
});

workspaceRouter.use((_req, res) => {
  res.status(404).json({ error: 'Workspace endpoint not found.' });
});
