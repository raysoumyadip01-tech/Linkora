import React, { useState, useEffect, useCallback } from 'react';
import {
  BookOpen,
  CheckCircle2,
  Lightbulb,
  ArrowLeft,
  ChevronRight,
  Search,
  ShieldCheck,
  XCircle,
  Loader2,
} from 'lucide-react';
import {
  AWARENESS_SCENARIOS,
  AWARENESS_TOPICS,
  getDailyCyberTip,
  gradeTopicQuiz,
} from '../../server/engine/awarenessCatalog.ts';
import type {
  AwarenessProgressState,
  AwarenessScenario,
  AwarenessTopic,
  AwarenessTopicId,
  UserProfile,
} from '../../server/types/index.ts';

interface CyberAwarenessPageProps {
  user: UserProfile | null;
}

const GUEST_AWARENESS_KEY = 'linkora_guest_awareness_v1';

const EMPTY_PROGRESS: AwarenessProgressState = {
  completedTopicIds: [],
  quizResults: {},
  completedScenarioIds: [],
};

function readGuestProgress(): AwarenessProgressState {
  try {
    const raw = localStorage.getItem(GUEST_AWARENESS_KEY);
    if (!raw) return EMPTY_PROGRESS;
    const parsed = JSON.parse(raw) as AwarenessProgressState;
    return {
      completedTopicIds: Array.isArray(parsed.completedTopicIds) ? parsed.completedTopicIds : [],
      quizResults: parsed.quizResults || {},
      completedScenarioIds: Array.isArray(parsed.completedScenarioIds)
        ? parsed.completedScenarioIds
        : [],
    };
  } catch {
    return EMPTY_PROGRESS;
  }
}

function writeGuestProgress(progress: AwarenessProgressState) {
  try {
    localStorage.setItem(GUEST_AWARENESS_KEY, JSON.stringify(progress));
  } catch {
    // Ignore storage issues
  }
}

export const CyberAwarenessPage: React.FC<CyberAwarenessPageProps> = ({ user }) => {
  const [topics, setTopics] = useState<AwarenessTopic[]>(AWARENESS_TOPICS);
  const [scenarios, setScenarios] = useState<AwarenessScenario[]>(AWARENESS_SCENARIOS);
  const [dailyTip, setDailyTip] = useState(() => getDailyCyberTip());
  const [progress, setProgress] = useState<AwarenessProgressState>(EMPTY_PROGRESS);
  const [loading, setLoading] = useState(true);

  const [activeTab, setActiveTab] = useState<'topics' | 'scenarios'>('topics');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedTopicId, setSelectedTopicId] = useState<AwarenessTopicId | null>(null);

  // Quiz state
  const [quizAnswers, setQuizAnswers] = useState<Record<string, number>>({});
  const [quizFeedback, setQuizFeedback] = useState<{
    score: number;
    total: number;
    passed: boolean;
    questionFeedback: Array<{
      questionId: string;
      selectedIndex: number;
      correctIndex: number;
      isCorrect: boolean;
      explanation: string;
    }>;
  } | null>(null);
  const [submittingQuiz, setSubmittingQuiz] = useState(false);

  // Scenario state
  const [scenarioResults, setScenarioResults] = useState<
    Record<string, { choiceId: string; isSafe: boolean; feedback: string }>
  >({});

  const loadAwareness = useCallback(async () => {
    setLoading(true);
    try {
      const resp = await fetch('/api/workspace/awareness');
      if (resp.ok) {
        const data = await resp.json();
        if (Array.isArray(data.topics)) setTopics(data.topics);
        if (Array.isArray(data.scenarios)) setScenarios(data.scenarios);
        if (data.dailyTip) setDailyTip(data.dailyTip);
        if (user && data.progress) {
          setProgress(data.progress);
        } else {
          setProgress(readGuestProgress());
        }
      } else {
        setProgress(readGuestProgress());
      }
    } catch {
      setProgress(readGuestProgress());
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    loadAwareness();
  }, [loadAwareness]);

  const selectedTopic = topics.find((t) => t.id === selectedTopicId) || null;

  const openTopic = (topicId: AwarenessTopicId) => {
    setSelectedTopicId(topicId);
    setQuizAnswers({});
    setQuizFeedback(null);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleMarkTopicReviewed = async (topicId: AwarenessTopicId) => {
    try {
      const resp = await fetch('/api/workspace/awareness/topic-complete', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ topicId }),
      });
      const data = await resp.json();
      if (resp.ok && data.progress) {
        setProgress(data.progress);
        return;
      }
    } catch {
      // Fall back to guest state below
    }

    const nextSet = new Set<AwarenessTopicId>(progress.completedTopicIds);
    nextSet.add(topicId);
    const updated: AwarenessProgressState = {
      ...progress,
      completedTopicIds: Array.from(nextSet),
    };
    setProgress(updated);
    if (!user) writeGuestProgress(updated);
  };

  const handleSubmitQuiz = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedTopic) return;
    setSubmittingQuiz(true);

    try {
      const resp = await fetch('/api/workspace/awareness/quiz-submit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          topicId: selectedTopic.id,
          answers: quizAnswers,
        }),
      });
      if (resp.ok) {
        const data = await resp.json();
        setQuizFeedback(data.grading);
        if (data.progress) {
          setProgress(data.progress);
        } else {
          const nextTopics = new Set<AwarenessTopicId>(progress.completedTopicIds);
          if (data.grading.passed) nextTopics.add(selectedTopic.id);
          const updated: AwarenessProgressState = {
            ...progress,
            completedTopicIds: Array.from(nextTopics),
            quizResults: {
              ...progress.quizResults,
              [selectedTopic.id]: {
                score: data.grading.score,
                total: data.grading.total,
                passed: data.grading.passed,
                completedAt: new Date().toISOString(),
              },
            },
          };
          setProgress(updated);
          if (!user) writeGuestProgress(updated);
        }
        return;
      }
    } catch {
      // Offline local fallback
    } finally {
      setSubmittingQuiz(false);
    }

    const localGrading = gradeTopicQuiz(selectedTopic, quizAnswers);
    setQuizFeedback(localGrading);
    const nextTopics = new Set<AwarenessTopicId>(progress.completedTopicIds);
    if (localGrading.passed) nextTopics.add(selectedTopic.id);
    const updated: AwarenessProgressState = {
      ...progress,
      completedTopicIds: Array.from(nextTopics),
      quizResults: {
        ...progress.quizResults,
        [selectedTopic.id]: {
          score: localGrading.score,
          total: localGrading.total,
          passed: localGrading.passed,
          completedAt: new Date().toISOString(),
        },
      },
    };
    setProgress(updated);
    if (!user) writeGuestProgress(updated);
  };

  const handleSelectScenarioChoice = async (scenarioId: string, choiceId: string) => {
    try {
      const resp = await fetch('/api/workspace/awareness/scenario-submit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenarioId, choiceId }),
      });
      if (resp.ok) {
        const data = await resp.json();
        setScenarioResults((prev) => ({
          ...prev,
          [scenarioId]: { choiceId, isSafe: data.isSafe, feedback: data.feedback },
        }));
        if (data.progress) {
          setProgress(data.progress);
        } else if (data.isSafe) {
          const nextSet = new Set(progress.completedScenarioIds);
          nextSet.add(scenarioId);
          const updated = { ...progress, completedScenarioIds: Array.from(nextSet) };
          setProgress(updated);
          if (!user) writeGuestProgress(updated);
        }
        return;
      }
    } catch {
      // Local fallback
    }

    const scn = scenarios.find((s) => s.id === scenarioId);
    const ch = scn?.choices.find((c) => c.id === choiceId);
    if (!ch) return;
    setScenarioResults((prev) => ({
      ...prev,
      [scenarioId]: { choiceId, isSafe: ch.isSafe, feedback: ch.feedback },
    }));
    if (ch.isSafe) {
      const nextSet = new Set(progress.completedScenarioIds);
      nextSet.add(scenarioId);
      const updated = { ...progress, completedScenarioIds: Array.from(nextSet) };
      setProgress(updated);
      if (!user) writeGuestProgress(updated);
    }
  };

  const filteredTopics = topics.filter((t) => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return true;
    return (
      t.title.toLowerCase().includes(q) ||
      t.shortDescription.toLowerCase().includes(q) ||
      t.explanation.toLowerCase().includes(q)
    );
  });

  const passedQuizCount = Object.values(progress.quizResults).filter((r) => r.passed).length;
  const totalMilestones = topics.length + scenarios.length;
  const earnedMilestones =
    progress.completedTopicIds.length + progress.completedScenarioIds.length;
  const learningPercent =
    totalMilestones > 0 ? Math.round((earnedMilestones / totalMilestones) * 100) : 0;

  if (loading) {
    return (
      <div className="p-12 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-center space-y-2">
        <Loader2 className="w-6 h-6 animate-spin mx-auto text-[#76543B] dark:text-[#C69A6D]" />
        <div className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">Loading Cyber Awareness Center...</div>
      </div>
    );
  }

  // Topic Reader + Quiz View
  if (selectedTopic) {
    const topicReviewed = progress.completedTopicIds.includes(selectedTopic.id);
    const savedQuiz = progress.quizResults[selectedTopic.id];
    const allAnswered = selectedTopic.quiz.every((q) => typeof quizAnswers[q.id] === 'number');

    return (
      <div className="space-y-6">
        <button
          type="button"
          onClick={() => setSelectedTopicId(null)}
          className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#76543B] dark:text-[#C69A6D] hover:underline underline-offset-4 cursor-pointer"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>Back to All Topics</span>
        </button>

        <article className="p-6 sm:p-8 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] space-y-6">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-[#E6D8C6] dark:border-[#3D3027]">
            <div className="space-y-1">
              <div className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">
                Cyber Awareness Guide {topicReviewed ? '· Reviewed' : ''}
              </div>
              <h1 className="text-2xl font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
                {selectedTopic.title}
              </h1>
            </div>

            <button
              type="button"
              onClick={() => handleMarkTopicReviewed(selectedTopic.id)}
              className={`inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-[2px] border whitespace-nowrap shrink-0 cursor-pointer ${
                topicReviewed
                  ? 'border-[#166534] text-[#166534] dark:border-[#86EFAC] dark:text-[#86EFAC]'
                  : 'border-[#76543B] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511]'
              }`}
            >
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>{topicReviewed ? 'Reviewed' : 'Mark Topic Reviewed'}</span>
            </button>
          </div>

          <div className="space-y-2">
            <h2 className="text-sm font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
              In Simple Terms
            </h2>
            <p className="text-sm text-[#6F5A4B] dark:text-[#B8A596] leading-relaxed">
              {selectedTopic.explanation}
            </p>
          </div>

          <div className="p-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] space-y-1">
            <div className="text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
              Realistic Example
            </div>
            <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596] leading-relaxed">
              {selectedTopic.realisticExample}
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-5 text-xs">
            <div className="space-y-2">
              <h3 className="font-semibold text-[#92400E] dark:text-[#FCD34D]">Warning Signs</h3>
              <ul className="list-disc pl-4 space-y-1.5 text-[#6F5A4B] dark:text-[#B8A596]">
                {selectedTopic.warningSigns.map((w, i) => (
                  <li key={i}>{w}</li>
                ))}
              </ul>
            </div>

            <div className="space-y-2">
              <h3 className="font-semibold text-[#166534] dark:text-[#86EFAC]">What to Do</h3>
              <ul className="list-disc pl-4 space-y-1.5 text-[#6F5A4B] dark:text-[#B8A596]">
                {selectedTopic.whatToDo.map((d, i) => (
                  <li key={i}>{d}</li>
                ))}
              </ul>
            </div>

            <div className="space-y-2">
              <h3 className="font-semibold text-[#991B1B] dark:text-[#FCA5A5]">What to Avoid</h3>
              <ul className="list-disc pl-4 space-y-1.5 text-[#6F5A4B] dark:text-[#B8A596]">
                {selectedTopic.whatToAvoid.map((a, i) => (
                  <li key={i}>{a}</li>
                ))}
              </ul>
            </div>
          </div>

          <div className="space-y-2 pt-2 border-t border-[#E6D8C6] dark:border-[#3D3027]">
            <h3 className="text-sm font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
              Practical Safety Checklist
            </h3>
            <ul className="space-y-1.5 text-xs text-[#6F5A4B] dark:text-[#B8A596]">
              {selectedTopic.safetyChecklist.map((item, i) => (
                <li key={i} className="flex items-center gap-2">
                  <ShieldCheck className="w-3.5 h-3.5 text-[#76543B] dark:text-[#C69A6D] shrink-0" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </div>
        </article>

        {/* Interactive Topic Quiz */}
        <section className="p-6 sm:p-8 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-lg font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
                Quick Knowledge Check
              </h2>
              <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">
                Answer the questions below for instant score and feedback.
              </p>
            </div>
            {savedQuiz && (
              <div className="text-xs font-mono tabular-nums font-semibold text-[#76543B] dark:text-[#C69A6D]">
                Last saved score: {savedQuiz.score}/{savedQuiz.total}
              </div>
            )}
          </div>

          <form onSubmit={handleSubmitQuiz} className="space-y-5">
            {selectedTopic.quiz.map((q, qIdx) => {
              const fb = quizFeedback?.questionFeedback.find((f) => f.questionId === q.id);
              return (
                <div
                  key={q.id}
                  className="p-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/30 dark:bg-[#1C1511] space-y-3"
                >
                  <div className="text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                    {qIdx + 1}. {q.prompt}
                  </div>
                  <div className="space-y-2">
                    {q.options.map((opt, optIdx) => (
                      <label
                        key={optIdx}
                        className="flex items-start gap-2.5 text-xs text-[#6F5A4B] dark:text-[#B8A596] cursor-pointer"
                      >
                        <input
                          type="radio"
                          name={q.id}
                          checked={quizAnswers[q.id] === optIdx}
                          onChange={() =>
                            setQuizAnswers((prev) => ({ ...prev, [q.id]: optIdx }))
                          }
                          className="mt-0.5 accent-[#76543B]"
                        />
                        <span>{opt}</span>
                      </label>
                    ))}
                  </div>
                  {fb && (
                    <div
                      className={`text-xs pt-2 border-t border-[#E6D8C6] dark:border-[#3D3027] flex items-start gap-2 ${
                        fb.isCorrect
                          ? 'text-[#166534] dark:text-[#86EFAC]'
                          : 'text-[#991B1B] dark:text-[#FCA5A5]'
                      }`}
                    >
                      {fb.isCorrect ? (
                        <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                      ) : (
                        <XCircle className="w-4 h-4 shrink-0 mt-0.5" />
                      )}
                      <span>{fb.explanation}</span>
                    </div>
                  )}
                </div>
              );
            })}

            <div className="flex flex-wrap items-center justify-between gap-3">
              {quizFeedback ? (
                <div className="text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4] font-mono tabular-nums">
                  Score: {quizFeedback.score}/{quizFeedback.total} ({quizFeedback.passed ? 'Passed' : 'Try again'})
                </div>
              ) : (
                <span className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">
                  Select one option for each question.
                </span>
              )}

              <button
                type="submit"
                disabled={submittingQuiz || !allAnswered}
                className="px-5 py-2 text-xs font-semibold rounded-[2px] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] hover:bg-[#5D422E] disabled:opacity-50 cursor-pointer"
              >
                {submittingQuiz ? 'Checking...' : 'Check Answers'}
              </button>
            </div>
          </form>
        </section>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="space-y-1">
        <h1 className="text-2xl sm:text-3xl font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
          Cyber Awareness Center
        </h1>
        <p className="text-sm text-[#6F5A4B] dark:text-[#B8A596]">
          Beginner-friendly guides, daily safety tips, scenario challenges, and quizzes open to everyone.
        </p>
      </div>

      {/* Daily Cyber Safety Tip + Learning Progress */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-7 p-5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-[#76543B] dark:text-[#C69A6D]">
            <Lightbulb className="w-4 h-4" />
            <span>Daily Cyber Safety Tip · {dailyTip.category}</span>
          </div>
          <h2 className="text-base font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
            {dailyTip.title}
          </h2>
          <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596] leading-relaxed">
            {dailyTip.tip}
          </p>
        </div>

        <div className="lg:col-span-5 p-5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] flex flex-col justify-between space-y-3">
          <div className="flex items-baseline justify-between gap-2">
            <h2 className="text-base font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
              Learning Progress
            </h2>
            <span className="text-lg font-mono font-bold tabular-nums text-[#76543B] dark:text-[#C69A6D]">
              {learningPercent}%
            </span>
          </div>

          <div className="w-full h-2 bg-[#EFE6D8] dark:bg-[#1C1511] rounded-[2px] overflow-hidden border border-[#E6D8C6] dark:border-[#3D3027]">
            <div
              className="h-full bg-[#76543B] dark:bg-[#C69A6D] transition-all duration-300"
              style={{ width: `${learningPercent}%` }}
            />
          </div>

          <div className="text-xs font-mono tabular-nums text-[#6F5A4B] dark:text-[#B8A596]">
            {progress.completedTopicIds.length}/{topics.length} topics · {passedQuizCount}/{topics.length} quizzes passed · {progress.completedScenarioIds.length}/{scenarios.length} scenarios solved
          </div>
        </div>
      </div>

      {/* Mode Switch Tabs & Search */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setActiveTab('topics')}
            className={`px-4 py-2 text-xs font-semibold rounded-[2px] border transition-colors whitespace-nowrap cursor-pointer ${
              activeTab === 'topics'
                ? 'border-[#76543B] dark:border-[#C69A6D] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511]'
                : 'border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-[#6F5A4B] dark:text-[#B8A596]'
            }`}
          >
            Learning Topics ({topics.length})
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('scenarios')}
            className={`px-4 py-2 text-xs font-semibold rounded-[2px] border transition-colors whitespace-nowrap cursor-pointer ${
              activeTab === 'scenarios'
                ? 'border-[#76543B] dark:border-[#C69A6D] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511]'
                : 'border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-[#6F5A4B] dark:text-[#B8A596]'
            }`}
          >
            Scenario Challenges ({scenarios.length})
          </button>
        </div>

        {activeTab === 'topics' && (
          <div className="relative flex items-center w-full sm:w-72">
            <Search className="w-3.5 h-3.5 text-[#6F5A4B] absolute left-3 pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter topics..."
              aria-label="Filter cyber awareness topics"
              className="w-full pl-8 pr-3 py-2 text-xs rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-[#38291F] dark:text-[#F5EFE4]"
            />
          </div>
        )}
      </div>

      {activeTab === 'topics' ? (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {filteredTopics.map((topic, idx) => {
            const reviewed = progress.completedTopicIds.includes(topic.id);
            const quiz = progress.quizResults[topic.id];
            return (
              <button
                key={topic.id}
                type="button"
                onClick={() => openTopic(topic.id)}
                className="text-left p-5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] hover:border-[#76543B] dark:hover:border-[#C69A6D] transition-colors flex flex-col justify-between gap-4 cursor-pointer group"
              >
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2 text-xs text-[#6F5A4B] dark:text-[#B8A596]">
                    <span className="font-mono tabular-nums">
                      {String(idx + 1).padStart(2, '0')}
                    </span>
                    <span
                      className={
                        reviewed
                          ? 'text-[#166534] dark:text-[#86EFAC] font-semibold'
                          : ''
                      }
                    >
                      {reviewed ? 'Completed' : 'Guide + Quiz'}
                      {quiz ? ` · ${quiz.score}/${quiz.total}` : ''}
                    </span>
                  </div>

                  <h2 className="text-base font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
                    {topic.title}
                  </h2>

                  <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596] leading-relaxed">
                    {topic.shortDescription}
                  </p>
                </div>

                <div className="text-xs font-semibold text-[#76543B] dark:text-[#C69A6D] flex items-center gap-1 group-hover:translate-x-0.5 transition-transform">
                  <BookOpen className="w-3.5 h-3.5" />
                  <span>Read & Take Quiz</span>
                  <ChevronRight className="w-3.5 h-3.5" />
                </div>
              </button>
            );
          })}
        </div>
      ) : (
        <div className="space-y-4">
          {scenarios.map((scenario, idx) => {
            const result = scenarioResults[scenario.id];
            const solved = progress.completedScenarioIds.includes(scenario.id);
            return (
              <div
                key={scenario.id}
                className="p-6 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] space-y-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-[#6F5A4B] dark:text-[#B8A596]">
                  <span className="font-mono">Scenario {idx + 1}</span>
                  {solved && (
                    <span className="inline-flex items-center gap-1 font-semibold text-[#166534] dark:text-[#86EFAC]">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      <span>Solved</span>
                    </span>
                  )}
                </div>

                <div className="space-y-1.5">
                  <h2 className="text-base font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
                    {scenario.title}
                  </h2>
                  <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">{scenario.context}</p>
                  <p className="text-sm font-medium text-[#38291F] dark:text-[#F5EFE4] pt-1">
                    {scenario.prompt}
                  </p>
                </div>

                <div className="space-y-2">
                  {scenario.choices.map((choice) => {
                    const selected = result?.choiceId === choice.id;
                    return (
                      <button
                        key={choice.id}
                        type="button"
                        onClick={() => handleSelectScenarioChoice(scenario.id, choice.id)}
                        className={`w-full text-left px-4 py-2.5 text-xs rounded-[2px] border transition-colors cursor-pointer ${
                          selected
                            ? choice.isSafe
                              ? 'border-[#16A34A] bg-[#F0FDF4] dark:bg-[#143321] text-[#166534] dark:text-[#86EFAC] font-semibold'
                              : 'border-[#DC2626] bg-[#FEF2F2] dark:bg-[#451A1A] text-[#991B1B] dark:text-[#FCA5A5] font-semibold'
                            : 'border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/35 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B]'
                        }`}
                      >
                        {choice.label}
                      </button>
                    );
                  })}
                </div>

                {result && (
                  <div
                    className={`p-3 rounded-[2px] border text-xs flex items-start gap-2 ${
                      result.isSafe
                        ? 'border-[#16A34A]/50 bg-[#F0FDF4] dark:bg-[#143321] text-[#166534] dark:text-[#86EFAC]'
                        : 'border-[#DC2626]/50 bg-[#FEF2F2] dark:bg-[#451A1A] text-[#991B1B] dark:text-[#FCA5A5]'
                    }`}
                  >
                    {result.isSafe ? (
                      <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                    ) : (
                      <XCircle className="w-4 h-4 shrink-0 mt-0.5" />
                    )}
                    <span>{result.feedback}</span>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
