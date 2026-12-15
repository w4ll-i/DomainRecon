import { useId } from "react";
import { useTranslation } from "react-i18next";
import styles from "./StealthLevelSelect.module.css";

// Niveaux de furtivité du scan v2, du plus discret (F0, passif) au plus bruyant (F5, intrusif).
// Chaque palier remonte dans le CLI via DOMAINRECON_V2_STEALTH ou le body de scan.
export type StealthLevel = "F0" | "F1" | "F2" | "F3" | "F4" | "F5";

const LEVELS: readonly StealthLevel[] = ["F0", "F1", "F2", "F3", "F4", "F5"] as const;

export interface StealthLevelSelectProps {
  value: StealthLevel;
  onChange: (v: StealthLevel) => void;
  disabled?: boolean;
  name?: string;
}

// Groupe de radios segmenté. Les <input type="radio"> natifs portent la sémantique
// (role radiogroup implicite, navigation flèches gauche/droite gérée par le navigateur),
// les <label> stylés affichent les six paliers côte à côte. Le label joue aussi le
// rôle de surface cliquable : pas de bouton supplémentaire au-dessus.
export function StealthLevelSelect({ value, onChange, disabled, name }: StealthLevelSelectProps) {
  const { t } = useTranslation();
  const reactId = useId();
  const groupName = name ?? `stealth-${reactId}`;
  const labelText = t("scanV2.stealth.groupLabel");

  return (
    <div
      className={styles.root}
      role="radiogroup"
      aria-label={labelText}
      aria-disabled={disabled ? true : undefined}
      data-disabled={disabled ? "true" : undefined}
    >
      {LEVELS.map((level) => {
        const inputId = `${groupName}-${level}`;
        const label = t(`scanV2.stealth.${level}.label`);
        const desc = t(`scanV2.stealth.${level}.desc`);
        const title = `${label} — ${desc}`;
        const checked = value === level;
        return (
          <label
            key={level}
            htmlFor={inputId}
            className={styles.segment}
            data-checked={checked ? "true" : undefined}
            title={title}
          >
            <input
              id={inputId}
              className={styles.input}
              type="radio"
              name={groupName}
              value={level}
              checked={checked}
              disabled={disabled}
              onChange={() => onChange(level)}
            />
            <span className={styles.code}>{level}</span>
            <span className={styles.label}>{label}</span>
          </label>
        );
      })}
    </div>
  );
}
