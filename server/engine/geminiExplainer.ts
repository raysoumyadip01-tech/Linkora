import { GoogleGenAI } from '@google/genai';
import type { UserExplanation, VerdictType, RiskLevel, SecurityCheckItem } from '../types/index.ts';

let aiClient: GoogleGenAI | null = null;
let rateLimitCooldownUntil = 0;

function getAiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey.trim() === '' || apiKey.includes('MY_GEMINI_API_KEY')) {
    return null;
  }
  if (!aiClient) {
    aiClient = new GoogleGenAI({
      apiKey: apiKey.trim(),
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });
  }
  return aiClient;
}

export interface EmailLanguageAnalysis {
  suspicious: boolean;
  indicators: string[];
  summary: string;
}

// Supplementary AI analysis of email wording & pretexting tricks.
// Never replaces deterministic checks or threat intelligence; fails silently to null.
export async function analyzeEmailLanguage(
  subject: string,
  bodyExcerpt: string
): Promise<EmailLanguageAnalysis | null> {
  if (process.env.NODE_ENV === 'test' || process.env.VITEST === 'true') {
    return null;
  }
  if (Date.now() < rateLimitCooldownUntil) {
    return null;
  }

  const ai = getAiClient();
  if (!ai) return null;

  const trimmedBody = bodyExcerpt.slice(0, 1800).trim();
  if (trimmedBody.length < 30) return null;

  const prompt = `Analyze the following email subject and message excerpt strictly for social-engineering, impersonation, pretexting, or urgency manipulation language aimed at ordinary consumers.
Do NOT invent technical header evidence or claim anything about URLs that is not stated in the text.

Subject: ${subject || '(No subject)'}
Message excerpt:
${trimmedBody}

Return JSON with:
- suspicious: boolean (true only if clear manipulation, impersonation, urgent financial/account pressure, or credential harvesting language appears)
- indicators: array of 0-3 short plain-English phrases describing observed language cues
- summary: 1 concise consumer-friendly sentence summarizing the language tone`;

  try {
    const interaction = await ai.interactions.create({
      model: 'gemini-3.5-flash-lite',
      input: prompt,
      system_instruction:
        'You are a consumer email safety analyzer. Report only observable social-engineering language cues objectively without exaggeration or technical jargon.',
      response_format: {
        type: 'text',
        mime_type: 'application/json',
        schema: {
          type: 'object',
          properties: {
            suspicious: { type: 'boolean' },
            indicators: { type: 'array', items: { type: 'string' } },
            summary: { type: 'string' },
          },
          required: ['suspicious', 'indicators', 'summary'],
        },
      },
      store: false,
    });

    const jsonText = interaction.output_text?.trim();
    if (!jsonText) return null;

    const parsed = JSON.parse(jsonText) as EmailLanguageAnalysis;
    if (typeof parsed.suspicious === 'boolean' && Array.isArray(parsed.indicators) && parsed.summary) {
      return {
        suspicious: parsed.suspicious,
        indicators: parsed.indicators.slice(0, 3),
        summary: parsed.summary,
      };
    }
    return null;
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.includes('429') || msg.toLowerCase().includes('rate limit')) {
      rateLimitCooldownUntil = Date.now() + 5 * 60 * 1000;
    }
    return null;
  }
}

export async function generateConsumerExplanation(
  targetType: string,
  sanitizedTarget: string,
  verdict: VerdictType,
  riskLevel: RiskLevel,
  checks: SecurityCheckItem[],
  fallbackExplanation: UserExplanation
): Promise<UserExplanation> {
  if (process.env.NODE_ENV === 'test' || process.env.VITEST === 'true') {
    return fallbackExplanation;
  }

  if (Date.now() < rateLimitCooldownUntil) {
    return fallbackExplanation;
  }

  const ai = getAiClient();
  if (!ai) {
    return fallbackExplanation;
  }

  const evidenceSummary = {
    verdictDeterminedByEngine: verdict,
    riskLevelDeterminedByEngine: riskLevel,
    targetType,
    sanitizedTarget,
    findings: checks.map((c) => ({
      title: c.title,
      status: c.status,
      type: c.evidenceType,
      summary: c.summary,
    })),
    verificationLimitations: fallbackExplanation.verificationLimitations,
  };

  const prompt = `Based ONLY on the verified cybersecurity scan evidence below, explain the result to an everyday internet user in calm, clear, non-technical English.

STRICT RULES:
1. NEVER change or override the verdict ("${verdict}").
2. NEVER mention API names, provider names, model names, HTTP error codes, or environment variables.
3. NEVER invent facts, domain ages, or detection percentages (e.g., never say "98% safe").
4. Clearly distinguish confirmed threat warnings from heuristic/structural observations.
5. Keep any verification limitations accurate and honest.

Evidence:
${JSON.stringify(evidenceSummary, null, 2)}

Return a JSON object with:
- overallAssessment: 1-2 clear sentences summarizing the overall security assessment.
- whyProduced: 1-2 clear sentences explaining why this verdict was produced based on the evidence.
- recommendedAction: 1-2 practical action sentences for the user.`;

  try {
    const interaction = await ai.interactions.create({
      model: 'gemini-3.5-flash-lite',
      input: prompt,
      system_instruction:
        'You are the consumer safety explainer for PhishGuard AI. Write clear, grounded, non-technical explanations strictly from provided scan evidence.',
      response_format: {
        type: 'text',
        mime_type: 'application/json',
        schema: {
          type: 'object',
          properties: {
            overallAssessment: { type: 'string' },
            whyProduced: { type: 'string' },
            recommendedAction: { type: 'string' },
          },
          required: ['overallAssessment', 'whyProduced', 'recommendedAction'],
        },
      },
      store: false,
    });

    const jsonText = interaction.output_text?.trim();
    if (!jsonText) return fallbackExplanation;

    const parsed = JSON.parse(jsonText) as {
      overallAssessment?: string;
      whyProduced?: string;
      recommendedAction?: string;
    };

    if (parsed.overallAssessment && parsed.whyProduced && parsed.recommendedAction) {
      return {
        ...fallbackExplanation,
        overallAssessment: parsed.overallAssessment,
        whyProduced: parsed.whyProduced,
        recommendedAction: parsed.recommendedAction,
        aiEnhanced: true,
      };
    }

    return fallbackExplanation;
  } catch (err: unknown) {
    const errMessage = err instanceof Error ? err.message : String(err);
    if (errMessage.includes('429') || errMessage.toLowerCase().includes('rate limit')) {
      rateLimitCooldownUntil = Date.now() + 5 * 60 * 1000;
      console.info('[PhishGuard AI Explainer] Gemini rate limit hit; using structured fallback.');
    } else {
      console.info('[PhishGuard AI Explainer] Falling back to structured deterministic explanation.');
    }
    return fallbackExplanation;
  }
}
