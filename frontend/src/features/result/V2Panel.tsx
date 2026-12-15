import { Info, ShieldAlert, ShieldCheck } from "lucide-react";
import { useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { EmptyHint } from "../../components/EmptyHint";
import { GradeBadge } from "../../components/GradeBadge";
import { Modal } from "../../components/Modal";
import styles from "./V2Panel.module.css";

// Gravité v2 : les trousses du moteur v2 renvoient en majuscules, l'ancien scoreur
// renvoyait en minuscules — on garde l'ordre et les codes couleurs ici-même.
export type Severity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface V2Finding {
  module_id: string;
  finding_id: string;
  severity: Severity;
  title_fr?: string;
  title_en?: string;
  title?: { fr?: string; en?: string };
  score_impact: number;
  remediation?: V2Remediation;
}

interface V2Remediation {
  explanation_fr?: string;
  explanation_en?: string;
  steps_fr?: string[] | string;
  steps_en?: string[] | string;
  config_snippet?: string;
  doc_url?: string;
}

interface V2FamilyBlock {
  score: number | null;
  grade: string;
  measured: boolean;
  finding_count?: number;
  severity_counts?: Record<string, number>;
}

export interface V2Data {
  score: {
    global: { score: number; grade: string; unmeasured_families: string[] };
    per_family: Record<string, V2FamilyBlock>;
  };
  findings: V2Finding[];
  stealth: string;
}

export interface V2PanelProps {
  data: V2Data | null;
}

// Ordre de gravité pour le tri décroissant.
const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
};

const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

function pickTitle(f: V2Finding, lang: string): string {
  const fr = f.title?.fr ?? f.title_fr ?? "";
  const en = f.title?.en ?? f.title_en ?? "";
  if (lang.startsWith("fr")) return fr || en || f.finding_id;
  return en || fr || f.finding_id;
}

function pickText(fr: string | undefined, en: string | undefined, lang: string): string {
  if (lang.startsWith("fr")) return fr ?? en ?? "";
  return en ?? fr ?? "";
}

function pickSteps(fr: string[] | string | undefined, en: string[] | string | undefined, lang: string): string[] {
  const raw = lang.startsWith("fr") ? (fr ?? en) : (en ?? fr);
  if (!raw) return [];
  if (Array.isArray(raw)) return raw.filter((s) => typeof s === "string" && s.trim().length > 0);
  return raw
    .split(/\r?\n+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function V2Panel({ data }: V2PanelProps) {
  const { t, i18n } = useTranslation();
  const [openFinding, setOpenFinding] = useState<V2Finding | null>(null);
  const closeBtn = useRef<HTMLButtonElement>(null);

  const sortedFindings = useMemo(() => {
    if (!data) return [];
    return [...data.findings].sort((a, b) => {
      const ra = SEVERITY_RANK[a.severity] ?? 0;
      const rb = SEVERITY_RANK[b.severity] ?? 0;
      if (ra !== rb) return rb - ra;
      return (b.score_impact ?? 0) - (a.score_impact ?? 0);
    });
  }, [data]);

  if (!data) return null;

  const lang = i18n.language ?? "fr";
  const families = Object.entries(data.score.per_family);
  const totalFindings = sortedFindings.length;

  return (
    <section className={styles.panel} aria-labelledby="v2-panel-title">
      <h2 id="v2-panel-title" className={styles.srOnly}>
        {t("scanV2.title")}
      </h2>

      <div className={styles.header}>
        <GradeBadge grade={data.score.global.grade} size="xl" label={t("scanV2.globalGradeAria", { grade: data.score.global.grade })} />
        <div className={styles.headerBody}>
          <div className={styles.headerTop}>
            <p className={styles.scoreLine}>
              <span className={styles.scoreValue}>{Math.round(data.score.global.score)}</span>
              <span className={styles.scoreOver}>/ 100</span>
            </p>
            <span className={styles.stealthPill} data-level={data.stealth}>
              <ShieldCheck aria-hidden size={14} />
              {t("scanV2.stealth.label")}: {data.stealth}
            </span>
          </div>
          <p className={styles.headerCaption}>{t("scanV2.header.caption", { count: totalFindings })}</p>
          {data.score.global.unmeasured_families.length > 0 && (
            <p className={styles.unmeasured}>
              {t("scanV2.unmeasuredFamilies", {
                list: data.score.global.unmeasured_families.map((fam) => t(`scanV2.family.${fam}`, fam)).join(", "),
              })}
            </p>
          )}
        </div>
      </div>

      <div className={styles.familyGrid} role="list" aria-label={t("scanV2.families.aria")}>
        {families.map(([family, block]) => (
          <article key={family} role="listitem" className={styles.familyCard} data-measured={block.measured ? "yes" : "no"}>
            <header className={styles.familyHeader}>
              <h3 className={styles.familyTitle}>{t(`scanV2.family.${family}`, family)}</h3>
              <GradeBadge grade={block.grade} size="sm" />
            </header>
            <p className={styles.familyScore}>
              {block.measured && typeof block.score === "number"
                ? t("scanV2.familyScore", { value: Math.round(block.score) })
                : t("scanV2.notMeasured")}
            </p>
            {block.measured && (
              <div className={styles.severityStrip} aria-label={t("scanV2.severityBreakdownAria")}>
                {SEVERITIES.map((sev) => {
                  const count = block.severity_counts?.[sev] ?? 0;
                  if (!count) return null;
                  return (
                    <span key={sev} className={styles.sevChip} data-severity={sev} title={t(`scanV2.severity.${sev}`)}>
                      <span className={styles.sevDot} aria-hidden />
                      {t(`scanV2.severity.${sev}`)}
                      <span className={styles.sevCount}>{count}</span>
                    </span>
                  );
                })}
                {!block.severity_counts && typeof block.finding_count === "number" && (
                  <span className={styles.sevChip} data-severity="INFO">
                    {t("scanV2.findingCount", { count: block.finding_count })}
                  </span>
                )}
              </div>
            )}
          </article>
        ))}
      </div>

      <div className={styles.findingsWrap}>
        <div className={styles.findingsHeader}>
          <h3 className={styles.findingsTitle}>
            <ShieldAlert aria-hidden size={16} /> {t("scanV2.findings.title")}
          </h3>
          <span className={styles.findingsCount}>{t("scanV2.findings.count", { count: totalFindings })}</span>
        </div>

        {totalFindings === 0 ? (
          <EmptyHint icon={Info} title={t("scanV2.empty.title")} text={t("scanV2.empty.text")} />
        ) : (
          <div className={styles.tableScroll}>
            <table className={styles.table}>
              <thead>
                <tr>
                  <th scope="col">{t("scanV2.col.severity")}</th>
                  <th scope="col">{t("scanV2.col.module")}</th>
                  <th scope="col">{t("scanV2.col.title")}</th>
                  <th scope="col" className={styles.numCol}>
                    {t("scanV2.col.impact")}
                  </th>
                </tr>
              </thead>
              <tbody>
                {sortedFindings.map((f) => {
                  const title = pickTitle(f, lang);
                  return (
                    <tr
                      key={`${f.module_id}:${f.finding_id}`}
                      tabIndex={0}
                      role="button"
                      aria-label={t("scanV2.row.open", { title })}
                      onClick={() => setOpenFinding(f)}
                      onKeyDown={(ev) => {
                        if (ev.key === "Enter" || ev.key === " ") {
                          ev.preventDefault();
                          setOpenFinding(f);
                        }
                      }}
                    >
                      <td>
                        <span className={styles.sevChip} data-severity={f.severity}>
                          <span className={styles.sevDot} aria-hidden />
                          {t(`scanV2.severity.${f.severity}`)}
                        </span>
                      </td>
                      <td className={styles.monoCell}>{f.module_id}</td>
                      <td>{title}</td>
                      <td className={styles.numCol}>{f.score_impact.toFixed(1)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {openFinding && (
        <Modal
          open={openFinding !== null}
          labelledBy="v2-finding-title"
          describedBy="v2-finding-body"
          onCancel={() => setOpenFinding(null)}
          initialFocus={closeBtn}
        >
          <RemediationModalBody finding={openFinding} lang={lang} onClose={() => setOpenFinding(null)} closeRef={closeBtn} />
        </Modal>
      )}
    </section>
  );
}

interface RemediationBodyProps {
  finding: V2Finding;
  lang: string;
  onClose: () => void;
  closeRef: React.RefObject<HTMLButtonElement | null>;
}

function RemediationModalBody({ finding, lang, onClose, closeRef }: RemediationBodyProps) {
  const { t } = useTranslation();
  const title = pickTitle(finding, lang);
  const rem = finding.remediation ?? {};
  const explanation = pickText(rem.explanation_fr, rem.explanation_en, lang);
  const steps = pickSteps(rem.steps_fr, rem.steps_en, lang);

  return (
    <div className={styles.modal}>
      <header className={styles.modalHeader}>
        <span className={styles.sevChip} data-severity={finding.severity}>
          <span className={styles.sevDot} aria-hidden />
          {t(`scanV2.severity.${finding.severity}`)}
        </span>
        <h3 id="v2-finding-title" className={styles.modalTitle}>
          {title}
        </h3>
        <button ref={closeRef} type="button" className={styles.modalClose} onClick={onClose} aria-label={t("scanV2.modal.close")}>
          {t("scanV2.modal.close")}
        </button>
      </header>

      <dl className={styles.modalMeta}>
        <div>
          <dt>{t("scanV2.modal.module")}</dt>
          <dd className={styles.monoCell}>{finding.module_id}</dd>
        </div>
        <div>
          <dt>{t("scanV2.modal.findingId")}</dt>
          <dd className={styles.monoCell}>{finding.finding_id}</dd>
        </div>
        <div>
          <dt>{t("scanV2.modal.impact")}</dt>
          <dd>{finding.score_impact.toFixed(1)}</dd>
        </div>
      </dl>

      <div id="v2-finding-body" className={styles.modalBody}>
        {explanation && (
          <section>
            <h4 className={styles.modalSection}>{t("scanV2.modal.explanation")}</h4>
            <p className={styles.modalText}>{explanation}</p>
          </section>
        )}

        {steps.length > 0 && (
          <section>
            <h4 className={styles.modalSection}>{t("scanV2.modal.steps")}</h4>
            <ol className={styles.modalSteps}>
              {steps.map((step, i) => (
                <li key={i}>{step}</li>
              ))}
            </ol>
          </section>
        )}

        {rem.config_snippet && (
          <section>
            <h4 className={styles.modalSection}>{t("scanV2.modal.snippet")}</h4>
            <pre className={styles.snippet}>{rem.config_snippet}</pre>
          </section>
        )}

        {rem.doc_url && (
          <p className={styles.docLink}>
            <a href={rem.doc_url} target="_blank" rel="noreferrer noopener">
              {t("scanV2.modal.docLink")}
            </a>
          </p>
        )}

        {!explanation && steps.length === 0 && !rem.config_snippet && !rem.doc_url && (
          <p className={styles.modalText}>{t("scanV2.modal.noRemediation")}</p>
        )}
      </div>
    </div>
  );
}
