import React, { useState, useEffect, useCallback } from 'react';
import {
  AlertTriangle,
  Plus,
  Search,
  CheckCircle2,
  Clock,
  FileText,
  Download,
  Printer,
  Trash2,
  Loader2,
  LogIn,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import {
  INCIDENT_PLAYBOOKS,
  INCIDENT_WORKFLOW_STEPS,
} from '../../server/engine/incidentCatalog.ts';
import { generateIncidentPdfReport } from '../utils/pdfGenerator.ts';
import type {
  IncidentCategory,
  IncidentPlaybook,
  IncidentRecord,
  IncidentSeverity,
  IncidentStatus,
  UserProfile,
} from '../../server/types/index.ts';

interface IncidentResponsePageProps {
  user: UserProfile | null;
  onOpenAuth: () => void;
}

const SEVERITY_LABELS: Record<IncidentSeverity, string> = {
  low: 'Low',
  medium: 'Medium',
  high: 'High',
  critical: 'Critical',
};

const STATUS_LABELS: Record<IncidentStatus, string> = {
  reported: 'Reported',
  investigating: 'Investigating',
  contained: 'Contained',
  recovering: 'Recovering',
  resolved: 'Resolved',
};

const SEVERITY_TEXT_COLOR: Record<IncidentSeverity, string> = {
  low: 'text-[#166534] dark:text-[#86EFAC]',
  medium: 'text-[#76543B] dark:text-[#C69A6D]',
  high: 'text-[#92400E] dark:text-[#FCD34D]',
  critical: 'text-[#991B1B] dark:text-[#FCA5A5]',
};

const ALLOWED_EXTENSIONS = ['.txt', '.eml', '.json', '.csv', '.log'];

export const IncidentResponsePage: React.FC<IncidentResponsePageProps> = ({ user, onOpenAuth }) => {
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [updating, setUpdating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Filters
  const [statusFilter, setStatusFilter] = useState<IncidentStatus | 'all'>('all');
  const [severityFilter, setSeverityFilter] = useState<IncidentSeverity | 'all'>('all');
  const [searchQuery, setSearchQuery] = useState('');

  // Create Form State
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [title, setTitle] = useState('');
  const [category, setCategory] = useState<IncidentCategory>('phishing_email');
  const [severity, setSeverity] = useState<IncidentSeverity>('medium');
  const [occurredAt, setOccurredAt] = useState(() => new Date().toISOString().slice(0, 16));
  const [affectedAsset, setAffectedAsset] = useState('');
  const [description, setDescription] = useState('');
  const [evidenceNotes, setEvidenceNotes] = useState('');
  const [pendingFiles, setPendingFiles] = useState<
    Array<{ filename: string; mimeType: string; content: string }>
  >([]);

  // Detail Edit States
  const [evidenceDraft, setEvidenceDraft] = useState('');
  const [timelineNoteInput, setTimelineNoteInput] = useState('');
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [guestPreviewCategory, setGuestPreviewCategory] = useState<IncidentCategory>('phishing_email');

  const selectedIncident = incidents.find((i) => i.id === selectedId) || null;

  useEffect(() => {
    if (selectedIncident) {
      setEvidenceDraft(selectedIncident.evidenceNotes || '');
    }
  }, [selectedIncident]);

  const loadIncidents = useCallback(async () => {
    if (!user) {
      setIncidents([]);
      setSelectedId(null);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams();
      if (statusFilter !== 'all') params.set('status', statusFilter);
      if (severityFilter !== 'all') params.set('severity', severityFilter);
      if (searchQuery.trim()) params.set('search', searchQuery.trim());

      const resp = await fetch(`/api/workspace/incidents?${params.toString()}`);
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || 'Could not load incident reports.');
      }
      const list = Array.isArray(data.incidents) ? (data.incidents as IncidentRecord[]) : [];
      setIncidents(list);
      setSelectedId((prev) => {
        if (prev && list.some((i) => i.id === prev)) return prev;
        return list[0]?.id || null;
      });
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Could not load incident reports.');
    } finally {
      setLoading(false);
    }
  }, [user, statusFilter, severityFilter, searchQuery]);

  useEffect(() => {
    const timer = setTimeout(() => {
      loadIncidents();
    }, 150);
    return () => clearTimeout(timer);
  }, [loadIncidents]);

  const readValidatedTextFile = (
    file: File,
    onLoaded: (payload: { filename: string; mimeType: string; content: string }) => void
  ) => {
    const lowerName = file.name.toLowerCase();
    const hasAllowedExt = ALLOWED_EXTENSIONS.some((ext) => lowerName.endsWith(ext));
    if (!hasAllowedExt) {
      setError('Only plain-text evidence files (.txt, .eml, .json, .csv, .log) are allowed.');
      return;
    }
    if (file.size === 0 || file.size > 256 * 1024) {
      setError('Evidence file must be non-empty and under 256 KB.');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === 'string' ? reader.result : '';
      if (!text.trim()) {
        setError('Selected file appears empty or unreadable.');
        return;
      }
      onLoaded({
        filename: file.name,
        mimeType: file.type || 'text/plain',
        content: text,
      });
    };
    reader.readAsText(file);
  };

  const handleCreateIncident = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    setNotice(null);

    try {
      const resp = await fetch('/api/workspace/incidents', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title,
          category,
          severity,
          status: 'reported',
          occurredAt: occurredAt ? new Date(occurredAt).toISOString() : new Date().toISOString(),
          affectedAsset,
          description,
          evidenceNotes,
          evidenceFiles: pendingFiles,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || 'Could not log incident report.');
      }

      const created = data.incident as IncidentRecord;
      setIncidents((prev) => [created, ...prev]);
      setSelectedId(created.id);
      setShowCreateForm(false);
      setTitle('');
      setAffectedAsset('');
      setDescription('');
      setEvidenceNotes('');
      setPendingFiles([]);
      setNotice('Incident logged privately to your account.');
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Could not log incident report.');
    } finally {
      setSubmitting(false);
    }
  };

  const patchIncident = async (
    incidentId: string,
    payload: Record<string, unknown>,
    successMsg?: string
  ) => {
    setUpdating(true);
    setError(null);
    if (successMsg) setNotice(null);

    try {
      const resp = await fetch(`/api/workspace/incidents/${encodeURIComponent(incidentId)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || 'Could not update incident record.');
      }
      const updated = data.incident as IncidentRecord;
      setIncidents((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      if (successMsg) setNotice(successMsg);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Could not update incident record.');
    } finally {
      setUpdating(false);
    }
  };

  const handleToggleStep = (incident: IncidentRecord, stepNumber: number) => {
    const exists = incident.completedSteps.includes(stepNumber);
    const nextSteps = exists
      ? incident.completedSteps.filter((n) => n !== stepNumber)
      : [...incident.completedSteps, stepNumber].sort((a, b) => a - b);
    patchIncident(incident.id, { completedSteps: nextSteps });
  };

  const handleAddTimelineNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedIncident || !timelineNoteInput.trim()) return;
    await patchIncident(
      selectedIncident.id,
      { timelineNote: timelineNoteInput.trim() },
      'Timeline entry added.'
    );
    setTimelineNoteInput('');
  };

  const handleDeleteIncident = async (id: string) => {
    setUpdating(true);
    setError(null);
    try {
      const resp = await fetch(`/api/workspace/incidents/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        throw new Error(data.error || 'Could not delete incident record.');
      }
      const remaining = incidents.filter((i) => i.id !== id);
      setIncidents(remaining);
      setSelectedId(remaining[0]?.id || null);
      setConfirmDeleteId(null);
      setNotice('Incident record deleted.');
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Could not delete incident record.');
    } finally {
      setUpdating(false);
    }
  };

  // Guest View: Clear explanation + Sign In + Reference Guide
  if (!user) {
    const guidePlaybook = INCIDENT_PLAYBOOKS[guestPreviewCategory];
    return (
      <div className="space-y-6">
        <div className="p-6 sm:p-8 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] shadow-[0_2px_10px_rgba(56,41,31,0.04)] flex flex-col md:flex-row md:items-center justify-between gap-5">
          <div className="space-y-2 max-w-2xl">
            <h1 className="text-2xl sm:text-3xl font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
              Incident Response Workspace
            </h1>
            <p className="text-sm text-[#6F5A4B] dark:text-[#B8A596] leading-relaxed">
              Sign in to log private incidents, track step-by-step containment, save evidence references, and export incident PDF reports. Linkora guides your response—it does not automatically block attacks or notify external authorities.
            </p>
          </div>
          <button
            type="button"
            onClick={onOpenAuth}
            className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold rounded-[2px] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] hover:bg-[#5D422E] whitespace-nowrap shrink-0 cursor-pointer"
          >
            <LogIn className="w-4 h-4" />
            <span>Sign In to Log Incidents</span>
          </button>
        </div>

        {/* Public Emergency Reference Playbook for Guests */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-6 p-6 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] space-y-4">
            <h2 className="text-lg font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
              8-Step Response Workflow
            </h2>
            <ol className="space-y-3 text-xs">
              {INCIDENT_WORKFLOW_STEPS.map((step) => (
                <li key={step.stepNumber} className="pb-3 border-b border-[#E6D8C6]/70 dark:border-[#3D3027] last:border-b-0 last:pb-0">
                  <div className="font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                    {step.stepNumber}. {step.title}
                  </div>
                  <p className="text-[#6F5A4B] dark:text-[#B8A596] mt-0.5">{step.guidance}</p>
                </li>
              ))}
            </ol>
          </div>

          <div className="lg:col-span-6 p-6 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <h2 className="text-lg font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
                Category Guidance
              </h2>
              <select
                value={guestPreviewCategory}
                onChange={(e) => setGuestPreviewCategory(e.target.value as IncidentCategory)}
                aria-label="Choose incident type guidance"
                className="px-3 py-1.5 text-xs rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4]"
              >
                {Object.values(INCIDENT_PLAYBOOKS).map((pb) => (
                  <option key={pb.category} value={pb.category}>
                    {pb.label}
                  </option>
                ))}
              </select>
            </div>

            <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">{guidePlaybook.summary}</p>

            <div className="space-y-1.5 text-xs">
              <div className="font-semibold text-[#38291F] dark:text-[#F5EFE4]">Safe Immediate Actions</div>
              <ul className="list-disc pl-5 space-y-1 text-[#6F5A4B] dark:text-[#B8A596]">
                {guidePlaybook.safeContainmentActions.map((a, idx) => (
                  <li key={idx}>{a}</li>
                ))}
              </ul>
            </div>

            <div className="space-y-1.5 text-xs">
              <div className="font-semibold text-[#38291F] dark:text-[#F5EFE4]">When to Escalate</div>
              <p className="text-[#6F5A4B] dark:text-[#B8A596] leading-relaxed">
                {guidePlaybook.escalationGuidance}
              </p>
            </div>
          </div>
        </div>
      </div>
    );
  }

  const activePlaybook: IncidentPlaybook | null = selectedIncident
    ? INCIDENT_PLAYBOOKS[selectedIncident.category]
    : null;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 no-print">
        <div className="space-y-1">
          <h1 className="text-2xl sm:text-3xl font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
            Incident Response
          </h1>
          <p className="text-sm text-[#6F5A4B] dark:text-[#B8A596]">
            Private incident log, guided containment steps, evidence preservation, and printable reports.
          </p>
        </div>

        <button
          type="button"
          onClick={() => setShowCreateForm((v) => !v)}
          className="inline-flex items-center gap-1.5 px-4 py-2.5 text-xs font-semibold rounded-[2px] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] hover:bg-[#5D422E] whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Plus className="w-4 h-4" />
          <span>{showCreateForm ? 'Close Report Form' : 'Report Incident'}</span>
        </button>
      </div>

      {/* Honest Scope Disclaimer */}
      <div className="p-3.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-xs text-[#6F5A4B] dark:text-[#B8A596] flex items-start gap-2.5 no-print">
        <ShieldAlert className="w-4 h-4 text-[#76543B] dark:text-[#C69A6D] shrink-0 mt-0.5" />
        <span>
          Linkora organizes your investigation and response steps privately inside your account. It does not automatically stop active attacks or alert external banks, IT teams, or law enforcement—follow the escalation guidance on each incident when external reporting is needed.
        </span>
      </div>

      {error && (
        <div className="p-3.5 rounded-[2px] bg-[#FEF2F2] dark:bg-[#451A1A] border border-[#DC2626] dark:border-[#991B1B] text-[#991B1B] dark:text-[#FCA5A5] text-xs no-print">
          {error}
        </div>
      )}

      {notice && (
        <div className="p-3.5 rounded-[2px] bg-[#F0FDF4] dark:bg-[#143321] border border-[#16A34A]/50 dark:border-[#166534] text-[#166534] dark:text-[#86EFAC] text-xs no-print">
          {notice}
        </div>
      )}

      {/* Create Incident Form */}
      {showCreateForm && (
        <form
          onSubmit={handleCreateIncident}
          className="p-6 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] space-y-4 no-print"
        >
          <h2 className="text-lg font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
            Log New Security Incident
          </h2>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-1">
              <label className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                Incident Title
              </label>
              <input
                type="text"
                required
                minLength={3}
                maxLength={160}
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g., Suspicious payroll reset email targeting HR"
                className="w-full px-3 py-2 text-xs rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4]"
              />
            </div>

            <div className="space-y-1">
              <label className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                Category
              </label>
              <select
                value={category}
                onChange={(e) => setCategory(e.target.value as IncidentCategory)}
                className="w-full px-3 py-2 text-xs rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4]"
              >
                {Object.values(INCIDENT_PLAYBOOKS).map((pb) => (
                  <option key={pb.category} value={pb.category}>
                    {pb.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1">
              <label className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                Severity
              </label>
              <select
                value={severity}
                onChange={(e) => setSeverity(e.target.value as IncidentSeverity)}
                className="w-full px-3 py-2 text-xs rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4]"
              >
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </div>

            <div className="space-y-1">
              <label className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                Date & Time Noticed
              </label>
              <input
                type="datetime-local"
                value={occurredAt}
                onChange={(e) => setOccurredAt(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4]"
              />
            </div>
          </div>

          <div className="space-y-1">
            <label className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
              Affected Account, Device, Email, or Website
            </label>
            <input
              type="text"
              required
              maxLength={200}
              value={affectedAsset}
              onChange={(e) => setAffectedAsset(e.target.value)}
              placeholder="e.g., finance@company.example or Work Laptop #04"
              className="w-full px-3 py-2 text-xs rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4]"
            />
          </div>

          <div className="space-y-1">
            <label className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
              What Happened
            </label>
            <textarea
              required
              minLength={5}
              maxLength={4000}
              rows={3}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Describe how the issue was discovered and whether any links, codes, or files were interacted with."
              className="w-full px-3 py-2 text-xs rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4]"
            />
          </div>

          <div className="space-y-1">
            <label className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
              Initial Evidence References (Optional)
            </label>
            <textarea
              rows={2}
              maxLength={4000}
              value={evidenceNotes}
              onChange={(e) => setEvidenceNotes(e.target.value)}
              placeholder="Sender headers, alert timestamps, IP addresses, or Linkora scan IDs..."
              className="w-full px-3 py-2 text-xs rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4]"
            />
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
              Attach Plain-Text Evidence File (Optional · .txt, .eml, .json, .csv, .log · max 256 KB)
            </label>
            <input
              type="file"
              accept=".txt,.eml,.json,.csv,.log"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (!file) return;
                readValidatedTextFile(file, (payload) => {
                  setPendingFiles((prev) => [...prev.slice(0, 2), payload]);
                });
                e.target.value = '';
              }}
              className="text-xs text-[#6F5A4B] dark:text-[#B8A596]"
            />
            {pendingFiles.length > 0 && (
              <div className="flex flex-wrap gap-2 text-xs text-[#38291F] dark:text-[#F5EFE4]">
                {pendingFiles.map((f, idx) => (
                  <span key={idx} className="font-mono">
                    {f.filename}
                  </span>
                ))}
              </div>
            )}
          </div>

          <div className="flex items-center justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setShowCreateForm(false)}
              className="px-4 py-2 text-xs font-semibold rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-1.5 px-5 py-2 text-xs font-semibold rounded-[2px] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] hover:bg-[#5D422E] disabled:opacity-50 cursor-pointer"
            >
              {submitting && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              <span>Save Incident Report</span>
            </button>
          </div>
        </form>
      )}

      {/* Main Split Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left List */}
        <div className="lg:col-span-4 space-y-3 no-print">
          <div className="p-3.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] space-y-2.5">
            <div className="relative flex items-center">
              <Search className="w-3.5 h-3.5 text-[#6F5A4B] absolute left-2.5 pointer-events-none" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search incidents..."
                aria-label="Search incident reports"
                className="w-full pl-8 pr-3 py-1.5 text-xs rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4]"
              />
            </div>

            <div className="grid grid-cols-2 gap-2">
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value as IncidentStatus | 'all')}
                aria-label="Filter by incident status"
                className="px-2 py-1.5 text-xs rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4]"
              >
                <option value="all">All Statuses</option>
                {Object.entries(STATUS_LABELS).map(([k, label]) => (
                  <option key={k} value={k}>
                    {label}
                  </option>
                ))}
              </select>

              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as IncidentSeverity | 'all')}
                aria-label="Filter by incident severity"
                className="px-2 py-1.5 text-xs rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4]"
              >
                <option value="all">All Severities</option>
                {Object.entries(SEVERITY_LABELS).map(([k, label]) => (
                  <option key={k} value={k}>
                    {label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {loading ? (
            <div className="p-8 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-center">
              <Loader2 className="w-5 h-5 animate-spin mx-auto text-[#76543B]" />
            </div>
          ) : incidents.length === 0 ? (
            <div className="p-6 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-center space-y-2">
              <AlertTriangle className="w-8 h-8 text-[#C69A6D] mx-auto stroke-[1.5]" />
              <div className="text-sm font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
                No incident reports yet
              </div>
              <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">
                Log an incident if you suspect phishing, account takeover, malware, or lost devices.
              </p>
            </div>
          ) : (
            <div className="rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] divide-y divide-[#E6D8C6] dark:divide-[#3D3027]">
              {incidents.map((inc) => {
                const isSelected = inc.id === selectedId;
                return (
                  <button
                    key={inc.id}
                    type="button"
                    onClick={() => setSelectedId(inc.id)}
                    className={`w-full text-left p-4 space-y-1.5 transition-colors cursor-pointer ${
                      isSelected
                        ? 'bg-[#F5EFE4] dark:bg-[#1C1511]'
                        : 'hover:bg-[#F5EFE4]/50 dark:hover:bg-[#1C1511]/50'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className={`font-semibold ${SEVERITY_TEXT_COLOR[inc.severity]}`}>
                        {SEVERITY_LABELS[inc.severity]}
                      </span>
                      <span className="text-[#6F5A4B] dark:text-[#B8A596]">
                        {STATUS_LABELS[inc.status]}
                      </span>
                    </div>
                    <div className="text-sm font-display font-bold text-[#38291F] dark:text-[#F5EFE4] line-clamp-2">
                      {inc.title}
                    </div>
                    <div className="text-xs font-mono text-[#6F5A4B] dark:text-[#B8A596] truncate">
                      {inc.affectedAsset} · {inc.completedSteps.length}/8 steps
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Right Detail Workspace */}
        <div className="lg:col-span-8">
          {selectedIncident && activePlaybook ? (
            <div className="p-6 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] space-y-6">
              {/* Top Meta & Export Controls */}
              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4 pb-4 border-b border-[#E6D8C6] dark:border-[#3D3027]">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2 text-xs text-[#6F5A4B] dark:text-[#B8A596]">
                    <span className="font-semibold text-[#76543B] dark:text-[#C69A6D]">
                      {activePlaybook.label}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">
                      {new Date(selectedIncident.occurredAt).toLocaleString()}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono">{selectedIncident.affectedAsset}</span>
                  </div>
                  <h2 className="text-xl font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
                    {selectedIncident.title}
                  </h2>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0 no-print">
                  <button
                    type="button"
                    onClick={() =>
                      generateIncidentPdfReport(
                        selectedIncident,
                        activePlaybook.label,
                        activePlaybook.escalationGuidance,
                        INCIDENT_WORKFLOW_STEPS
                      )
                    }
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B] cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>PDF</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => window.print()}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B] cursor-pointer"
                  >
                    <Printer className="w-3.5 h-3.5" />
                    <span>Print</span>
                  </button>
                  {confirmDeleteId === selectedIncident.id ? (
                    <button
                      type="button"
                      disabled={updating}
                      onClick={() => handleDeleteIncident(selectedIncident.id)}
                      className="px-3 py-1.5 text-xs font-semibold rounded-[2px] bg-[#991B1B] text-white cursor-pointer"
                    >
                      Confirm Delete
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={() => setConfirmDeleteId(selectedIncident.id)}
                      className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-semibold rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-[#991B1B] dark:text-[#FCA5A5] hover:border-[#991B1B] cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      <span>Delete</span>
                    </button>
                  )}
                </div>
              </div>

              {/* Status & Severity Selectors */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1">
                  <label className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                    Incident Severity
                  </label>
                  <select
                    disabled={updating}
                    value={selectedIncident.severity}
                    onChange={(e) =>
                      patchIncident(selectedIncident.id, { severity: e.target.value }, 'Severity updated.')
                    }
                    className="w-full px-3 py-2 text-xs rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4]"
                  >
                    {Object.entries(SEVERITY_LABELS).map(([k, label]) => (
                      <option key={k} value={k}>
                        {label}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-1">
                  <label className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                    Response Status
                  </label>
                  <select
                    disabled={updating}
                    value={selectedIncident.status}
                    onChange={(e) =>
                      patchIncident(selectedIncident.id, { status: e.target.value }, 'Status updated.')
                    }
                    className="w-full px-3 py-2 text-xs rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4]"
                  >
                    {Object.entries(STATUS_LABELS).map(([k, label]) => (
                      <option key={k} value={k}>
                        {label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {/* Description */}
              <div className="space-y-1.5">
                <h3 className="text-sm font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
                  Incident Summary
                </h3>
                <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596] leading-relaxed whitespace-pre-line">
                  {selectedIncident.description}
                </p>
              </div>

              {/* Recommended Actions & Escalation */}
              <div className="p-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/35 dark:bg-[#1C1511] space-y-3 text-xs">
                <div className="font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                  Recommended Safe Actions ({activePlaybook.label})
                </div>
                <ul className="list-disc pl-5 space-y-1 text-[#6F5A4B] dark:text-[#B8A596]">
                  {activePlaybook.safeContainmentActions.map((act, i) => (
                    <li key={i}>{act}</li>
                  ))}
                </ul>

                <div className="font-semibold text-[#38291F] dark:text-[#F5EFE4] pt-1">
                  Evidence to Preserve Without Modifying
                </div>
                <ul className="list-disc pl-5 space-y-1 text-[#6F5A4B] dark:text-[#B8A596]">
                  {activePlaybook.evidenceToPreserve.map((ev, i) => (
                    <li key={i}>{ev}</li>
                  ))}
                </ul>

                <div className="pt-1 border-t border-[#E6D8C6] dark:border-[#3D3027]">
                  <span className="font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                    When to contact IT, bank, or authorities:{' '}
                  </span>
                  <span className="text-[#6F5A4B] dark:text-[#B8A596]">
                    {activePlaybook.escalationGuidance}
                  </span>
                </div>
              </div>

              {/* 8-Step Workflow Checklist */}
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
                    8-Step Incident Response Workflow
                  </h3>
                  <span className="text-xs font-mono tabular-nums text-[#6F5A4B] dark:text-[#B8A596]">
                    {selectedIncident.completedSteps.length}/8 completed
                  </span>
                </div>

                <div className="divide-y divide-[#E6D8C6] dark:divide-[#3D3027] border border-[#E6D8C6] dark:border-[#3D3027] rounded-[2px]">
                  {INCIDENT_WORKFLOW_STEPS.map((step) => {
                    const done = selectedIncident.completedSteps.includes(step.stepNumber);
                    return (
                      <label
                        key={step.stepNumber}
                        className="flex items-start gap-3 p-3.5 cursor-pointer hover:bg-[#F5EFE4]/30 dark:hover:bg-[#1C1511]/40"
                      >
                        <input
                          type="checkbox"
                          checked={done}
                          disabled={updating}
                          onChange={() => handleToggleStep(selectedIncident, step.stepNumber)}
                          className="mt-0.5 accent-[#76543B]"
                        />
                        <div className="space-y-0.5 text-xs">
                          <div
                            className={`font-semibold ${
                              done
                                ? 'text-[#166534] dark:text-[#86EFAC]'
                                : 'text-[#38291F] dark:text-[#F5EFE4]'
                            }`}
                          >
                            {step.stepNumber}. {step.title}
                          </div>
                          <p className="text-[#6F5A4B] dark:text-[#B8A596]">{step.guidance}</p>
                        </div>
                      </label>
                    );
                  })}
                </div>
              </div>

              {/* Evidence Notes & Plain-Text Attachments */}
              <div className="space-y-3">
                <h3 className="text-sm font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
                  Evidence Notes & Files
                </h3>

                <textarea
                  rows={3}
                  maxLength={4000}
                  value={evidenceDraft}
                  onChange={(e) => setEvidenceDraft(e.target.value)}
                  placeholder="Record untouched email headers, URLs, transaction IDs, or log lines..."
                  className="w-full px-3 py-2 text-xs rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4]"
                />

                <div className="flex flex-wrap items-center justify-between gap-2 no-print">
                  <label className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B] cursor-pointer">
                    <Upload className="w-3.5 h-3.5" />
                    <span>Attach Plain-Text Evidence (.txt, .eml, .log)</span>
                    <input
                      type="file"
                      accept=".txt,.eml,.json,.csv,.log"
                      className="hidden"
                      onChange={(e) => {
                        const file = e.target.files?.[0];
                        if (!file || !selectedIncident) return;
                        readValidatedTextFile(file, (payload) => {
                          patchIncident(
                            selectedIncident.id,
                            { addEvidenceFile: payload },
                            `Attached ${payload.filename}.`
                          );
                        });
                        e.target.value = '';
                      }}
                    />
                  </label>

                  <button
                    type="button"
                    disabled={updating}
                    onClick={() =>
                      patchIncident(
                        selectedIncident.id,
                        { evidenceNotes: evidenceDraft },
                        'Evidence notes saved.'
                      )
                    }
                    className="px-4 py-1.5 text-xs font-semibold rounded-[2px] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] hover:bg-[#5D422E] cursor-pointer"
                  >
                    Save Evidence Notes
                  </button>
                </div>

                {selectedIncident.evidenceFiles.length > 0 && (
                  <div className="space-y-2">
                    {selectedIncident.evidenceFiles.map((file) => (
                      <div
                        key={file.id}
                        className="p-3 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/30 dark:bg-[#1C1511] space-y-1.5 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2 font-mono">
                          <span className="inline-flex items-center gap-1.5 font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                            <FileText className="w-3.5 h-3.5 text-[#76543B] dark:text-[#C69A6D]" />
                            {file.filename}
                          </span>
                          <span className="text-[#6F5A4B] dark:text-[#B8A596]">
                            {Math.max(1, Math.round(file.sizeBytes / 1024))} KB
                          </span>
                        </div>
                        <pre className="text-[11px] font-mono text-[#6F5A4B] dark:text-[#B8A596] whitespace-pre-wrap break-all max-h-28 overflow-y-auto">
                          {file.excerpt}
                        </pre>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Incident Timeline */}
              <div className="space-y-3">
                <h3 className="text-sm font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
                  Incident Timeline
                </h3>

                <form onSubmit={handleAddTimelineNote} className="flex gap-2 no-print">
                  <input
                    type="text"
                    maxLength={400}
                    value={timelineNoteInput}
                    onChange={(e) => setTimelineNoteInput(e.target.value)}
                    placeholder="Add timeline update (e.g., Called bank fraud desk and froze card)"
                    className="flex-1 px-3 py-1.5 text-xs rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4]"
                  />
                  <button
                    type="submit"
                    disabled={updating || !timelineNoteInput.trim()}
                    className="px-3.5 py-1.5 text-xs font-semibold rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B] disabled:opacity-50 cursor-pointer"
                  >
                    Add Update
                  </button>
                </form>

                <div className="space-y-2">
                  {selectedIncident.timeline.map((entry) => (
                    <div
                      key={entry.id}
                      className="flex items-start gap-2.5 text-xs pb-2 border-b border-[#E6D8C6]/60 dark:border-[#3D3027] last:border-b-0"
                    >
                      <Clock className="w-3.5 h-3.5 text-[#76543B] dark:text-[#C69A6D] shrink-0 mt-0.5" />
                      <div className="space-y-0.5">
                        <div className="text-[#38291F] dark:text-[#F5EFE4]">{entry.summary}</div>
                        <div className="font-mono text-[11px] text-[#6F5A4B] dark:text-[#B8A596]">
                          {new Date(entry.timestamp).toLocaleString()} · {entry.actor}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <div className="p-10 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-center space-y-3">
              <CheckCircle2 className="w-8 h-8 text-[#C69A6D] mx-auto stroke-[1.5]" />
              <div className="space-y-1">
                <div className="text-base font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
                  Select or log an incident
                </div>
                <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">
                  Choose an existing incident on the left or click Report Incident to start a guided response record.
                </p>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
