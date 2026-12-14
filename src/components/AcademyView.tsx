import { useEffect, useState } from "react";
import {
  CheckCircle2,
  FlaskConical,
  GraduationCap,
  Lock,
  Play,
  ShieldAlert,
  XCircle,
} from "lucide-react";
import { netpathApi } from "../api/tauri";
import type { SimulationRunResult, SimulationScenarioInfo } from "../types/netpath";

export function AcademyView() {
  const [scenarios, setScenarios] = useState<SimulationScenarioInfo[]>([]);
  const [runningId, setRunningId] = useState<string | null>(null);
  const [result, setResult] = useState<SimulationRunResult | null>(null);
  const [selectedOption, setSelectedOption] = useState<number | null>(null);
  const [correctCount, setCorrectCount] = useState(0);
  const [answeredScenarios, setAnsweredScenarios] = useState<Set<string>>(new Set());
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void netpathApi
      .listSimulationScenarios()
      .then(setScenarios)
      .catch((err) => setError(String(err)));
  }, []);

  const handleRun = async (scenarioId: string) => {
    setRunningId(scenarioId);
    setSelectedOption(null);
    setError(null);
    try {
      const res = await netpathApi.runSimulationScenario(scenarioId);
      setResult(res);
    } catch (err) {
      setError(String(err));
    } finally {
      setRunningId(null);
    }
  };

  const handleSelectQuiz = (idx: number) => {
    if (!result || selectedOption !== null) return;
    setSelectedOption(idx);
    if (
      idx === result.quiz.correct_index &&
      !answeredScenarios.has(result.scenario.scenario_id)
    ) {
      setCorrectCount((c) => c + 1);
      setAnsweredScenarios((prev) => new Set(prev).add(result.scenario.scenario_id));
    }
  };

  return (
    <div className="flex h-full min-h-0 flex-col gap-3 overflow-y-auto pr-1">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#1E2B3A] bg-[#121923] px-3.5 py-2.5 text-xs">
        <div className="flex items-center gap-2">
          <GraduationCap className="h-4 w-4 text-teal-300" />
          <span className="font-semibold text-slate-100">Academy &amp; Sandbox Simulation Lab</span>
          <span className="rounded border border-amber-500/45 bg-amber-500/15 px-2 py-0.5 text-[10px] font-medium text-amber-200">
            SANDBOX ONLY — Never writes to live DB
          </span>
        </div>
        <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-0.5 font-mono-tabular text-[11px] text-emerald-200">
          Quiz Score: {correctCount} / {scenarios.length}
        </span>
      </div>

      {error && (
        <div className="rounded border border-rose-500/40 bg-rose-500/15 px-3 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      {/* Scenario Cards */}
      <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2 lg:grid-cols-3">
        {scenarios.map((s) => {
          const active = result?.scenario.scenario_id === s.scenario_id;
          return (
            <div
              key={s.scenario_id}
              className={`flex flex-col justify-between gap-2 rounded-lg border p-3 text-xs transition ${
                active
                  ? "border-cyan-500/55 bg-cyan-500/10"
                  : "border-[#1E2B3A] bg-[#0F151E] hover:border-[#2B3E54]"
              }`}
            >
              <div className="space-y-1">
                <div className="flex flex-wrap items-center justify-between gap-1">
                  <span className="rounded border border-[#243447] bg-[#0B1016] px-1.5 py-0.5 text-[10px] text-teal-200">
                    {s.category}
                  </span>
                  <span className="font-mono-tabular text-[10px] text-amber-200">{s.mitre_id}</span>
                </div>
                <h3 className="text-sm font-semibold text-slate-100">{s.title}</h3>
                <p className="text-[11px] text-slate-400">{s.summary}</p>
              </div>
              <div className="flex items-center justify-between pt-1">
                <span className="text-[10px] text-slate-500">{s.difficulty}</span>
                <button
                  type="button"
                  disabled={runningId !== null}
                  onClick={() => void handleRun(s.scenario_id)}
                  className="inline-flex items-center gap-1 rounded border border-cyan-500/45 bg-cyan-500/15 px-2.5 py-1 text-[11px] font-medium text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
                >
                  <Play className="h-3 w-3" />
                  {runningId === s.scenario_id ? "Running..." : "Run Sandbox"}
                </button>
              </div>
            </div>
          );
        })}
      </div>

      {/* Walkthrough + Real Engine Output + Quiz */}
      {result && (
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          {/* Learning Mode Steps */}
          <section className="space-y-2 rounded-lg border border-[#1E2B3A] bg-[#0F151E] p-3.5 text-xs">
            <h3 className="flex items-center gap-1.5 text-sm font-semibold text-slate-100">
              <FlaskConical className="h-4 w-4 text-cyan-300" />
              Learning Mode Walkthrough: {result.scenario.title}
            </h3>
            <ol className="space-y-2">
              {result.steps.map((step) => (
                <li
                  key={step.step_number}
                  className="rounded border border-[#1E2B3A] bg-[#121923] p-2.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-100">
                      Step {step.step_number}: {step.title}
                    </span>
                    <span className="rounded border border-teal-500/35 bg-teal-500/10 px-1.5 py-0.5 text-[10px] text-teal-200">
                      {step.layer}
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] text-slate-300">{step.explanation}</p>
                  <div className="mt-1.5 rounded bg-[#0B1016] px-2 py-1 font-mono-tabular text-[10px] text-cyan-200">
                    {step.indicator}
                  </div>
                </li>
              ))}
            </ol>
          </section>

          {/* Engine Output + Quiz */}
          <div className="space-y-3">
            <section className="space-y-2 rounded-lg border border-[#1E2B3A] bg-[#0F151E] p-3.5 text-xs">
              <h3 className="flex items-center gap-1.5 text-sm font-semibold text-slate-100">
                <ShieldAlert className="h-4 w-4 text-amber-300" />
                Live Rust Engine Output (Sandbox)
              </h3>
              {result.alerts.map((a) => (
                <div
                  key={a.alert_id}
                  className="rounded border border-amber-500/35 bg-amber-500/10 p-2.5"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-amber-100">{a.title}</span>
                    <span className="font-mono-tabular text-[10px] text-amber-200">
                      {a.mitre?.technique_id ?? a.rule_id}
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] text-amber-50/90">{a.description}</p>
                </div>
              ))}
              {result.anon_traces.map((t) => (
                <div
                  key={t.flow_id}
                  className="space-y-1.5 rounded border border-purple-500/35 bg-purple-500/10 p-2.5"
                >
                  <div className="font-semibold text-purple-100">
                    ANON TRACE: {t.last_observed_host}
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {t.hops.map((h, i) => (
                      <span
                        key={i}
                        className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] ${
                          h.is_opaque
                            ? "border-dashed border-amber-400/50 bg-amber-500/15 text-amber-200"
                            : "border-[#2A3B50] bg-[#0B1016] text-slate-200"
                        }`}
                      >
                        {h.is_opaque && <Lock className="h-2.5 w-2.5" />}
                        {h.label}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </section>

            {/* Quiz Check */}
            <section className="space-y-2 rounded-lg border border-[#1E2B3A] bg-[#0F151E] p-3.5 text-xs">
              <h3 className="font-semibold text-slate-100">Comprehension Check</h3>
              <p className="text-slate-200">{result.quiz.prompt}</p>
              <div className="space-y-1.5">
                {result.quiz.options.map((opt, idx) => {
                  const chosen = selectedOption === idx;
                  const isCorrect = idx === result.quiz.correct_index;
                  let cls =
                    "border-[#243447] bg-[#121923] text-slate-200 hover:border-cyan-500/50";
                  if (selectedOption !== null) {
                    if (isCorrect) {
                      cls = "border-emerald-500/50 bg-emerald-500/15 text-emerald-200";
                    } else if (chosen) {
                      cls = "border-rose-500/50 bg-rose-500/15 text-rose-200";
                    } else {
                      cls = "border-[#1E2B3A] bg-[#0B1016] text-slate-500";
                    }
                  }
                  return (
                    <button
                      key={idx}
                      type="button"
                      onClick={() => handleSelectQuiz(idx)}
                      className={`flex w-full items-center gap-2 rounded border px-3 py-2 text-left text-[11px] transition ${cls}`}
                    >
                      {selectedOption !== null && isCorrect && (
                        <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-300" />
                      )}
                      {selectedOption !== null && chosen && !isCorrect && (
                        <XCircle className="h-3.5 w-3.5 shrink-0 text-rose-300" />
                      )}
                      <span>{opt}</span>
                    </button>
                  );
                })}
              </div>
              {selectedOption !== null && (
                <div className="rounded border border-cyan-500/35 bg-cyan-500/10 p-2 text-[11px] text-cyan-100">
                  {result.quiz.explanation}
                </div>
              )}
            </section>
          </div>
        </div>
      )}
    </div>
  );
}
